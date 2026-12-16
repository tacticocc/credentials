//! HashiCorp Vault Transit. The control plane must not hold this token
//! when the token can decrypt secret-wrapping keys.
//!
//! The base URL must be https unless its host is loopback. The gateway does
//! not use this provider yet. Only the Vault integration test calls it.

use base64::Engine;
use credentials_crypto::{CryptoError, KekContext, RootKeyProvider, RootKeyState};
use reqwest::header::HeaderValue;
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};

#[derive(Serialize)]
struct VaultEncryptReq<'a> {
    plaintext: &'a str,
    context: &'a str,
}

#[derive(Deserialize)]
struct VaultEncryptResp {
    data: VaultEncryptData,
}

#[derive(Deserialize)]
struct VaultEncryptData {
    ciphertext: String,
}

#[derive(Serialize)]
struct VaultDecryptReq<'a> {
    ciphertext: &'a str,
    context: &'a str,
}

#[derive(Deserialize)]
struct VaultDecryptResp {
    data: VaultDecryptData,
}

#[derive(Deserialize)]
struct VaultDecryptData {
    plaintext: String,
}

impl Drop for VaultDecryptData {
    fn drop(&mut self) {
        self.plaintext.zeroize();
    }
}

fn sensitive_header(value: &str) -> Result<HeaderValue, CryptoError> {
    let mut hv = HeaderValue::from_str(value).map_err(|_| CryptoError::CorruptStore)?;
    hv.set_sensitive(true);
    Ok(hv)
}

/// Vault Transit client. The token is zeroized on drop and never printed.
pub struct VaultTransit {
    http: Option<reqwest::Client>,
    base: String,
    token: Zeroizing<String>,
}

impl std::fmt::Debug for VaultTransit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VaultTransit")
            .field("base", &self.base)
            .field("token", &"<redacted>")
            .finish()
    }
}

impl VaultTransit {
    pub fn new(base: impl Into<String>, token: impl Into<String>) -> Self {
        Self {
            http: crate::net::http_client(),
            base: base.into().trim_end_matches('/').to_owned(),
            token: Zeroizing::new(token.into()),
        }
    }

    fn key_name(workspace_id: Uuid) -> String {
        format!("cred-{workspace_id}")
    }

    /// URL for `/v1/transit/{action}/{key}`, with the key name encoded.
    fn url(&self, action: &str, key_ref: &str) -> Result<String, CryptoError> {
        if !crate::net::is_secure_url(&self.base) {
            return Err(CryptoError::RootKeyUnavailable);
        }
        Ok(format!(
            "{}/v1/transit/{action}/{}",
            self.base,
            crate::net::component(key_ref)
        ))
    }

    fn client(&self) -> Result<reqwest::Client, CryptoError> {
        self.http.clone().ok_or(CryptoError::Io)
    }

    fn block<T: Send>(
        fut: impl std::future::Future<Output = Result<T, CryptoError>> + Send,
    ) -> Result<T, CryptoError> {
        std::thread::scope(|scope| {
            scope
                .spawn(|| {
                    tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()
                        .map_err(|_| CryptoError::Io)?
                        .block_on(fut)
                })
                .join()
                .unwrap_or(Err(CryptoError::Io))
        })
    }
}

impl RootKeyProvider for VaultTransit {
    fn create_tenant_root(&self, workspace_id: Uuid) -> Result<String, CryptoError> {
        let name = Self::key_name(workspace_id);
        let url = self.url("keys", &name)?;
        let token_hdr = sensitive_header(self.token.as_str())?;
        let http = self.client()?;
        Self::block(async move {
            http.post(url)
                .header("X-Vault-Token", token_hdr)
                .json(&serde_json::json!({"type": "aes256-gcm96", "derived": true}))
                .send()
                .await
                .map_err(|_| CryptoError::Io)?
                .error_for_status()
                .map_err(|_| CryptoError::RootKeyUnavailable)
        })?;
        Ok(name)
    }

    fn encrypt(
        &self,
        key_ref: &str,
        plaintext: &[u8],
        context: &KekContext,
    ) -> Result<Vec<u8>, CryptoError> {
        let url = self.url("encrypt", key_ref)?;
        let encoded_plain =
            Zeroizing::new(base64::engine::general_purpose::STANDARD.encode(plaintext));
        let context_b64 = kek_context_b64(context);
        let req_body = VaultEncryptReq {
            plaintext: encoded_plain.as_str(),
            context: context_b64.as_str(),
        };
        let payload =
            Zeroizing::new(serde_json::to_vec(&req_body).map_err(|_| CryptoError::CorruptStore)?);
        let token_hdr = sensitive_header(self.token.as_str())?;
        let http = self.client()?;
        let text = Self::block(async move {
            let parsed: VaultEncryptResp = http
                .post(url)
                .header("X-Vault-Token", token_hdr)
                .header("Content-Type", "application/json")
                .body(payload.to_vec())
                .send()
                .await
                .map_err(|_| CryptoError::Io)?
                .error_for_status()
                .map_err(|_| CryptoError::RootKeyUnavailable)?
                .json()
                .await
                .map_err(|_| CryptoError::CorruptStore)?;
            Ok(parsed.data.ciphertext)
        })?;
        Ok(text.into_bytes())
    }

    fn decrypt(
        &self,
        key_ref: &str,
        blob: &[u8],
        context: &KekContext,
    ) -> Result<zeroize::Zeroizing<Vec<u8>>, CryptoError> {
        let ciphertext = std::str::from_utf8(blob).map_err(|_| CryptoError::CorruptStore)?;
        let url = self.url("decrypt", key_ref)?;
        let context_b64 = kek_context_b64(context);
        let req_body = VaultDecryptReq {
            ciphertext,
            context: context_b64.as_str(),
        };
        let payload = serde_json::to_vec(&req_body).map_err(|_| CryptoError::CorruptStore)?;
        let token_hdr = sensitive_header(self.token.as_str())?;
        let http = self.client()?;
        let plain = Self::block(async move {
            let raw = Zeroizing::new(
                http.post(url)
                    .header("X-Vault-Token", token_hdr)
                    .header("Content-Type", "application/json")
                    .body(payload)
                    .send()
                    .await
                    .map_err(|_| CryptoError::Io)?
                    .error_for_status()
                    .map_err(|_| CryptoError::RootKeyUnavailable)?
                    .bytes()
                    .await
                    .map_err(|_| CryptoError::CorruptStore)?
                    .to_vec(),
            );
            let parsed: VaultDecryptResp =
                serde_json::from_slice(&raw).map_err(|_| CryptoError::CorruptStore)?;
            base64::engine::general_purpose::STANDARD
                .decode(parsed.data.plaintext.as_str())
                .map_err(|_| CryptoError::CorruptStore)
        })?;
        Ok(zeroize::Zeroizing::new(plain))
    }

    fn schedule_destruction(
        &self,
        _key_ref: &str,
        _not_before_unix: u64,
    ) -> Result<(), CryptoError> {
        Err(CryptoError::RootKeyUnavailable)
    }

    fn cancel_destruction(&self, _key_ref: &str) -> Result<(), CryptoError> {
        Err(CryptoError::RootKeyUnavailable)
    }

    fn root_key_state(&self, key_ref: &str) -> Result<RootKeyState, CryptoError> {
        let url = self.url("keys", key_ref)?;
        let token_hdr = sensitive_header(self.token.as_str())?;
        let http = self.client()?;
        Self::block(async move {
            let response = http
                .get(url)
                .header("X-Vault-Token", token_hdr)
                .send()
                .await
                .map_err(|_| CryptoError::Io)?;
            if response.status() == reqwest::StatusCode::NOT_FOUND {
                return Ok(RootKeyState::Destroyed);
            }
            if response.status().is_success() {
                return Ok(RootKeyState::Active);
            }
            Err(CryptoError::RootKeyUnavailable)
        })
    }

    fn destroy_if_due(&self, _key_ref: &str, _now_unix: u64) -> Result<bool, CryptoError> {
        Err(CryptoError::RootKeyUnavailable)
    }
}

fn kek_context_b64(context: &KekContext) -> String {
    let mut raw = Vec::with_capacity(20 + 16 + 16 + 4);
    raw.extend_from_slice(b"credentials.kek.v1\0");
    raw.extend_from_slice(context.workspace_id.as_bytes());
    raw.extend_from_slice(context.kek_id.as_bytes());
    raw.extend_from_slice(&context.kek_version.to_be_bytes());
    base64::engine::general_purpose::STANDARD.encode(&raw)
}

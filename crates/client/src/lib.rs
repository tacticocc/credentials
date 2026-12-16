//! Small HTTP client for the Credentials gateway.
//!
//! The client holds a workspace credential or an agent token. Agent calls
//! attach a DPoP proof signed with `ed25519-dalek`. Secret values are base64
//! on the wire and are not written to logs by this crate.

mod tls;

pub use tls::{hybrid_config, hybrid_http, hybrid_http_https_only, HYBRID_GROUP};

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use ed25519_dalek::{Signer, SigningKey};
use reqwest::header::{HeaderMap, HeaderValue, AUTHORIZATION};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use uuid::Uuid;
use zeroize::Zeroizing;

#[derive(Debug, Error)]
pub enum ClientError {
    #[error("the gateway returned {status}: {body}")]
    Http { status: u16, body: String },
    #[error("the http client failed")]
    Transport,
    #[error("the response could not be decoded")]
    Decode,
}

pub struct CredentialsClient {
    http: reqwest::Client,
    base: String,
    credential: Option<String>,
}

pub struct DpopKey {
    signing: SigningKey,
    x_b64: String,
}

impl DpopKey {
    pub fn generate() -> Self {
        let mut seed = Zeroizing::new([0u8; 32]);
        getrandom::fill(&mut *seed).expect("os randomness");
        let signing = SigningKey::from_bytes(&seed);
        let x_b64 = b64url(&signing.verifying_key().to_bytes());
        Self { signing, x_b64 }
    }

    pub fn public_b64(&self) -> &str {
        &self.x_b64
    }

    pub fn proof(&self, htm: &str, htu: &str, access_token: &str) -> String {
        let header = format!(
            r#"{{"alg":"EdDSA","jwk":{{"crv":"Ed25519","kty":"OKP","x":"{}"}},"typ":"dpop+jwt"}}"#,
            self.x_b64
        );
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let payload = serde_json::json!({
            "htm": htm,
            "htu": htu,
            "iat": now,
            "ath": b64url(&Sha256::digest(access_token.as_bytes())),
            "jti": Uuid::now_v7().to_string(),
        });
        let payload_bytes = serde_json::to_vec(&payload).expect("dpop payload");
        let signing_input = format!("{}.{}", b64url(header.as_bytes()), b64url(&payload_bytes));
        let signature = self.signing.sign(signing_input.as_bytes());
        format!("{signing_input}.{}", b64url(&signature.to_bytes()))
    }
}

impl CredentialsClient {
    /// Build a client for `base`.
    ///
    /// Non-loopback or `https://` targets enforce HTTPS-only TLS 1.3 with
    /// post-quantum `X25519MLKEM768`, no redirects, and no environment proxy.
    /// Loopback `http://` targets (local dev/tests) still disable redirects
    /// and proxies.
    pub fn new(base: impl Into<String>) -> Self {
        let base = base.into().trim_end_matches('/').to_owned();
        let http = if is_loopback_http(&base) {
            tls::hybrid_http(false)
        } else {
            tls::hybrid_http_https_only(true)
        };
        Self {
            http,
            base,
            credential: None,
        }
    }

    /// Build a strict HTTPS-only client requiring hybrid PQ TLS 1.3
    /// (`X25519MLKEM768`).
    pub fn new_hybrid(base: impl Into<String>) -> Self {
        Self {
            http: tls::hybrid_http_https_only(true),
            base: base.into().trim_end_matches('/').to_owned(),
            credential: None,
        }
    }

    /// Build a client with a caller-supplied [`reqwest::Client`].
    pub fn with_http(base: impl Into<String>, http: reqwest::Client) -> Self {
        Self {
            http,
            base: base.into().trim_end_matches('/').to_owned(),
            credential: None,
        }
    }

    pub fn with_credential(mut self, credential: impl Into<String>) -> Self {
        self.credential = Some(credential.into());
        self
    }

    pub async fn create_workspace(&self) -> Result<WorkspaceCreated, ClientError> {
        self.send(self.http.post(format!("{}/v1/workspaces", self.base)), None)
            .await
    }

    pub async fn create_secret(
        &self,
        name: &str,
        value: &[u8],
        hosts: &[&str],
    ) -> Result<VersionCreated, ClientError> {
        let body = serde_json::json!({
            "name": name,
            "value": STANDARD.encode(value),
            "policy": {
                "header_name": "Authorization",
                "header_format": "Bearer {value}",
                "hosts": hosts,
                "allow_proxy": true
            }
        });
        self.send(
            self.http
                .post(format!("{}/v1/secrets", self.base))
                .json(&body),
            self.auth(),
        )
        .await
    }

    pub async fn create_version(
        &self,
        name: &str,
        value: &[u8],
    ) -> Result<VersionCreated, ClientError> {
        let body = serde_json::json!({ "value": STANDARD.encode(value) });
        self.send(
            self.http
                .post(format!("{}/v1/secrets/{name}/versions", self.base))
                .json(&body),
            self.auth(),
        )
        .await
    }

    pub async fn disable_secret(&self, name: &str) -> Result<(), ClientError> {
        self.send_empty(
            self.http
                .post(format!("{}/v1/secrets/{name}/disable", self.base))
                .json(&serde_json::json!({})),
            self.auth(),
        )
        .await
    }

    pub async fn revoke_session(&self, session_id: Uuid) -> Result<(), ClientError> {
        self.send_empty(
            self.http.post(format!(
                "{}/v1/agent-sessions/{session_id}/revoke",
                self.base
            )),
            self.auth(),
        )
        .await
    }

    pub async fn delete_workspace(&self, id: Uuid) -> Result<(), ClientError> {
        let body = serde_json::json!({ "confirm": id });
        self.send_empty(
            self.http
                .post(format!("{}/v1/workspaces/{id}/deletion", self.base))
                .json(&body),
            self.auth(),
        )
        .await
    }

    pub async fn cancel_deletion(&self, id: Uuid) -> Result<(), ClientError> {
        self.send_empty(
            self.http
                .post(format!("{}/v1/workspaces/{id}/deletion/cancel", self.base))
                .json(&serde_json::json!({})),
            self.auth(),
        )
        .await
    }

    pub async fn list_sessions(&self) -> Result<SessionList, ClientError> {
        self.send(
            self.http.get(format!("{}/v1/agent-sessions", self.base)),
            self.auth(),
        )
        .await
    }

    pub async fn audit(&self, agent_id: Option<Uuid>) -> Result<AuditPage, ClientError> {
        let mut url = format!("{}/v1/audit", self.base);
        if let Some(agent_id) = agent_id {
            url.push_str(&format!("?agent_id={agent_id}"));
        }
        self.send(self.http.get(url), self.auth()).await
    }

    pub async fn create_agent(&self, display_name: &str) -> Result<AgentCreated, ClientError> {
        let body = serde_json::json!({ "display_name": display_name });
        self.send(
            self.http
                .post(format!("{}/v1/agents", self.base))
                .json(&body),
            self.auth(),
        )
        .await
    }

    pub async fn create_session(
        &self,
        agent_id: Uuid,
        scopes: &[&str],
        dpop_public_b64: &str,
    ) -> Result<SessionCreated, ClientError> {
        let body = serde_json::json!({
            "agent_id": agent_id,
            "scopes": scopes,
            "ttl_seconds": 300,
            "dpop_public_b64": dpop_public_b64,
        });
        self.send(
            self.http
                .post(format!("{}/v1/agent-sessions", self.base))
                .json(&body),
            self.auth(),
        )
        .await
    }

    /// Proxy injection: `POST` to `url` with an empty body. `content_type`, when
    /// given, is sent as the inject body's `content_type` field. The gateway
    /// derives DPoP `htu` from the request it receives.
    ///
    /// For an end-to-end secret, `InjectResult::body` is the base64 of the
    /// signed grant that `credentials-injector deliver` consumes after it
    /// matches independently managed customer delivery intent.
    pub async fn inject(
        &self,
        token: &str,
        dpop: &str,
        secret: &str,
        url: &str,
        content_type: Option<&str>,
    ) -> Result<InjectResult, ClientError> {
        let mut body = serde_json::json!({
            "secret": secret,
            "delivery": "proxy",
            "request": { "method": "POST", "url": url, "body": "" }
        });
        if let Some(content_type) = content_type {
            body["content_type"] = serde_json::Value::from(content_type);
        }
        let mut headers = HeaderMap::new();
        let mut auth_val =
            HeaderValue::from_str(&format!("Bearer {token}")).map_err(|_| ClientError::Decode)?;
        auth_val.set_sensitive(true);
        headers.insert(AUTHORIZATION, auth_val);
        let mut dpop_val = HeaderValue::from_str(dpop).map_err(|_| ClientError::Decode)?;
        dpop_val.set_sensitive(true);
        headers.insert("dpop", dpop_val);
        self.send(
            self.http
                .post(format!("{}/v1/inject", self.base))
                .json(&body),
            Some(headers),
        )
        .await
    }

    /// `GET /v1/keys`: the control-plane keys that sign end-to-end grants.
    pub async fn control_plane_keys(&self) -> Result<ControlPlaneKeys, ClientError> {
        self.send(self.http.get(format!("{}/v1/keys", self.base)), self.auth())
            .await
    }

    /// `POST /v1/workspace-keys`: register the workspace X-Wing encapsulation key.
    pub async fn register_workspace_key(
        &self,
        encapsulation_key: &[u8],
    ) -> Result<WorkspaceKey, ClientError> {
        self.register_workspace_key_with_suite(encapsulation_key, "xwing-768")
            .await
    }

    /// `POST /v1/workspace-keys`: register a workspace encapsulation key for
    /// an explicit KEM suite (`xwing-768`, `x25519-mlkem1024`, or
    /// `x25519-mlkem768-hqc192`).
    pub async fn register_workspace_key_with_suite(
        &self,
        encapsulation_key: &[u8],
        kem_suite: &str,
    ) -> Result<WorkspaceKey, ClientError> {
        let body = serde_json::json!({
            "encapsulation_key": STANDARD.encode(encapsulation_key),
            "kem_suite": kem_suite,
        });
        self.send(
            self.http
                .post(format!("{}/v1/workspace-keys", self.base))
                .json(&body),
            self.auth(),
        )
        .await
    }

    /// `POST /v1/workspace-keys/rotate`: rotate the active workspace
    /// encapsulation key (for example, upgrading from CRD2 to CRD3).
    pub async fn rotate_workspace_key(
        &self,
        encapsulation_key: &[u8],
        kem_suite: &str,
    ) -> Result<WorkspaceKey, ClientError> {
        let body = serde_json::json!({
            "encapsulation_key": STANDARD.encode(encapsulation_key),
            "kem_suite": kem_suite,
        });
        self.send(
            self.http
                .post(format!("{}/v1/workspace-keys/rotate", self.base))
                .json(&body),
            self.auth(),
        )
        .await
    }

    /// `GET /v1/workspace-keys`: the registered encapsulation key.
    pub async fn workspace_key(&self) -> Result<WorkspaceKey, ClientError> {
        self.send(
            self.http.get(format!("{}/v1/workspace-keys", self.base)),
            self.auth(),
        )
        .await
    }

    /// `POST /v1/e2e-secrets`: store a value the caller already sealed.
    /// The request carries ciphertext only.
    pub async fn store_e2e_secret(
        &self,
        upload: &E2eSecretUpload<'_>,
    ) -> Result<VersionCreated, ClientError> {
        self.store_e2e_secret_with_alg(upload, None).await
    }

    /// `POST /v1/e2e-secrets`: store a CRD3-sealed secret with an explicit
    /// `dek_wrap_alg` (e.g. `crd3-x25519-mlkem768-hqc192-aes-256-gcm-v1`).
    pub async fn store_crd3_secret(
        &self,
        upload: &E2eSecretUpload<'_>,
        dek_wrap_alg: &str,
    ) -> Result<VersionCreated, ClientError> {
        self.store_e2e_secret_with_alg(upload, Some(dek_wrap_alg))
            .await
    }

    async fn store_e2e_secret_with_alg(
        &self,
        upload: &E2eSecretUpload<'_>,
        dek_wrap_alg: Option<&str>,
    ) -> Result<VersionCreated, ClientError> {
        let mut body = serde_json::json!({
            "name": upload.name,
            "secret_id": upload.secret_id,
            "version_id": upload.version_id,
            "workspace_key_id": upload.workspace_key_id,
            "payload_nonce": STANDARD.encode(upload.payload_nonce),
            "payload_ciphertext": STANDARD.encode(upload.payload_ciphertext),
            "dek_wrap_nonce": STANDARD.encode(upload.dek_wrap_nonce),
            "dek_wrapped": STANDARD.encode(upload.dek_wrapped),
            "e2e_encapsulation": STANDARD.encode(upload.encapsulation),
            "plaintext_len": upload.plaintext_len,
            "policy": upload.policy,
        });
        if let Some(alg) = dek_wrap_alg {
            body["dek_wrap_alg"] = serde_json::Value::from(alg);
        }
        self.send(
            self.http
                .post(format!("{}/v1/e2e-secrets", self.base))
                .json(&body),
            self.auth(),
        )
        .await
    }

    fn auth(&self) -> Option<HeaderMap> {
        let credential = self.credential.as_ref()?;
        let mut headers = HeaderMap::new();
        let mut auth_val = HeaderValue::from_str(&format!("Bearer {credential}")).ok()?;
        auth_val.set_sensitive(true);
        headers.insert(AUTHORIZATION, auth_val);
        Some(headers)
    }

    async fn send<T: for<'de> Deserialize<'de>>(
        &self,
        mut request: reqwest::RequestBuilder,
        headers: Option<HeaderMap>,
    ) -> Result<T, ClientError> {
        if let Some(headers) = headers {
            request = request.headers(headers);
        }
        let response = request.send().await.map_err(|_| ClientError::Transport)?;
        let status = response.status().as_u16();
        let body = response.text().await.map_err(|_| ClientError::Transport)?;
        if !(200..300).contains(&status) {
            return Err(ClientError::Http { status, body });
        }
        if body.is_empty() {
            serde_json::from_str("null").map_err(|_| ClientError::Decode)
        } else {
            serde_json::from_str(&body).map_err(|_| ClientError::Decode)
        }
    }

    async fn send_empty(
        &self,
        request: reqwest::RequestBuilder,
        headers: Option<HeaderMap>,
    ) -> Result<(), ClientError> {
        let _: serde_json::Value = self.send(request, headers).await?;
        Ok(())
    }
}

#[derive(Deserialize)]
pub struct WorkspaceCreated {
    pub id: Uuid,
    pub credential: String,
}

impl std::fmt::Debug for WorkspaceCreated {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("WorkspaceCreated")
            .field("id", &self.id)
            .field("credential", &"<redacted>")
            .finish()
    }
}

#[derive(Debug, Deserialize)]
pub struct VersionCreated {
    pub secret_id: Uuid,
    pub version_id: Uuid,
    pub version: u32,
}

#[derive(Debug, Deserialize)]
pub struct AgentCreated {
    pub id: Uuid,
}

#[derive(Deserialize)]
pub struct SessionCreated {
    pub session_id: Uuid,
    pub token: String,
    pub expires_at: u64,
}

impl std::fmt::Debug for SessionCreated {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SessionCreated")
            .field("session_id", &self.session_id)
            .field("token", &"<redacted>")
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

#[derive(Deserialize, Serialize)]
pub struct InjectResult {
    pub upstream_status: u16,
    pub body: String,
}

impl std::fmt::Debug for InjectResult {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("InjectResult")
            .field("upstream_status", &self.upstream_status)
            .field("body_len", &self.body.len())
            .finish()
    }
}

/// Response of `GET /v1/keys`.
#[derive(Debug, Deserialize)]
pub struct ControlPlaneKeys {
    pub keys: Vec<ControlPlaneKey>,
}

impl ControlPlaneKeys {
    /// Locate the hybrid `Ed25519+ML-DSA-65` key used for release grants and
    /// hybrid session tokens.
    pub fn hybrid_grant_key(&self) -> Option<&ControlPlaneKey> {
        self.keys.iter().find(|k| k.alg == "Ed25519+ML-DSA-65")
    }

    /// Locate the hash-based hybrid `Ed25519+SLH-DSA-SHAKE-128f` key used for
    /// long-lived audit checkpoints.
    pub fn root_checkpoint_key(&self) -> Option<&ControlPlaneKey> {
        self.keys
            .iter()
            .find(|k| k.alg == "Ed25519+SLH-DSA-SHAKE-128f")
    }
}

#[derive(Debug, Deserialize)]
pub struct ControlPlaneKey {
    pub kid: String,
    pub alg: String,
    #[serde(default)]
    pub purpose: Option<String>,
    /// Standard base64 of the public key bytes.
    pub public_key: String,
}

impl ControlPlaneKey {
    /// The raw Ed25519 key. Fails unless `alg` is `EdDSA` and the key is 32 bytes.
    pub fn public_key_bytes(&self) -> Result<[u8; 32], ClientError> {
        if self.alg != "EdDSA" {
            return Err(ClientError::Decode);
        }
        STANDARD
            .decode(&self.public_key)
            .ok()
            .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
            .ok_or(ClientError::Decode)
    }

    /// Decode variable-length public key bytes (e.g. `Ed25519+ML-DSA-65` or
    /// `Ed25519+SLH-DSA-SHAKE-128f`).
    pub fn raw_public_key_bytes(&self) -> Result<Vec<u8>, ClientError> {
        STANDARD
            .decode(&self.public_key)
            .map_err(|_| ClientError::Decode)
    }
}

/// Response of `GET`, `POST /v1/workspace-keys`, and `POST /v1/workspace-keys/rotate`.
/// `encapsulation_key` is base64.
#[derive(Debug, Deserialize)]
pub struct WorkspaceKey {
    pub id: Uuid,
    pub encapsulation_key: String,
    #[serde(default)]
    pub kem_suite: Option<String>,
}

/// Delivery policy as the gateway accepts it.
#[derive(Clone, Debug, Default, Serialize)]
pub struct DeliveryPolicy {
    pub header_name: Option<String>,
    pub header_format: Option<String>,
    pub env_name: Option<String>,
    pub hosts: Vec<String>,
    pub allow_proxy: bool,
    pub allow_header: bool,
    pub allow_env: bool,
}

/// Ciphertext columns for one sealed secret. There is no plaintext field.
#[derive(Clone, Debug)]
pub struct E2eSecretUpload<'a> {
    pub name: &'a str,
    pub secret_id: Uuid,
    pub version_id: Uuid,
    pub workspace_key_id: Uuid,
    pub payload_nonce: [u8; 12],
    pub payload_ciphertext: &'a [u8],
    pub dek_wrap_nonce: [u8; 12],
    pub dek_wrapped: &'a [u8],
    pub encapsulation: &'a [u8],
    pub plaintext_len: usize,
    pub policy: &'a DeliveryPolicy,
}

#[derive(Debug, Deserialize)]
pub struct SessionList {
    pub sessions: Vec<SessionItem>,
}

#[derive(Debug, Deserialize)]
pub struct SessionItem {
    pub session_id: Uuid,
    pub agent_id: Uuid,
    pub expires_at: u64,
    pub revoked_at: Option<u64>,
}

#[derive(Debug, Deserialize)]
pub struct AuditPage {
    pub events: Vec<AuditEvent>,
}

#[derive(Debug, Deserialize)]
pub struct AuditEvent {
    pub seq: u64,
    pub event_type: String,
    pub hash_hex: String,
    pub prev_hash_hex: String,
}

fn is_loopback_http(base: &str) -> bool {
    let Ok(url) = reqwest::Url::parse(base) else {
        return false;
    };
    url.scheme() == "http"
        && matches!(
            url.host_str(),
            Some("127.0.0.1" | "::1" | "[::1]" | "localhost")
        )
}

fn b64url(bytes: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn control_plane_key_decodes_only_32_byte_eddsa_keys() {
        let key = ControlPlaneKey {
            kid: "cp-1".into(),
            alg: "EdDSA".into(),
            purpose: Some("legacy_grant_and_token".into()),
            public_key: STANDARD.encode([5u8; 32]),
        };
        assert_eq!(key.public_key_bytes().unwrap(), [5u8; 32]);
        let short = ControlPlaneKey {
            public_key: STANDARD.encode([5u8; 31]),
            ..key
        };
        assert!(short.public_key_bytes().is_err());
        let other_alg = ControlPlaneKey {
            alg: "ES256".into(),
            purpose: None,
            public_key: STANDARD.encode([5u8; 32]),
            kid: "cp-2".into(),
        };
        assert!(other_alg.public_key_bytes().is_err());
    }

    #[test]
    fn default_client_enforces_https_for_non_loopback_and_allows_loopback() {
        assert!(!is_loopback_http("http://api.example.com"));
        assert!(!is_loopback_http("https://api.example.com"));
        assert!(is_loopback_http("http://127.0.0.1:8080"));
        assert!(is_loopback_http("http://localhost:8080"));
        assert!(is_loopback_http("http://[::1]:8080"));

        // Non-loopback http builds an https_only client that refuses plain HTTP at request time.
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let client = CredentialsClient::new("http://example.com");
            let err = client.create_workspace().await.unwrap_err();
            assert!(
                matches!(err, ClientError::Transport),
                "expected Transport error from https_only client on plain http, got {err:?}"
            );
        });
    }

    #[test]
    fn debug_redacts_workspace_session_and_inject_secrets() {
        let ws = WorkspaceCreated {
            id: Uuid::nil(),
            credential: "cred-super-secret-ws-key".into(),
        };
        let ws_dbg = format!("{ws:?}");
        assert!(!ws_dbg.contains("cred-super-secret-ws-key"));
        assert!(ws_dbg.contains("<redacted>"));

        let sess = SessionCreated {
            session_id: Uuid::nil(),
            token: "eyJhbGciOiJFZDI1NTE5In0.super-secret-jwt".into(),
            expires_at: 12345,
        };
        let sess_dbg = format!("{sess:?}");
        assert!(!sess_dbg.contains("super-secret-jwt"));
        assert!(sess_dbg.contains("<redacted>"));

        let inj = InjectResult {
            upstream_status: 200,
            body: "sensitive-body-bytes".into(),
        };
        let inj_dbg = format!("{inj:?}");
        assert!(!inj_dbg.contains("sensitive-body-bytes"));
        assert!(inj_dbg.contains("body_len"));
    }
}

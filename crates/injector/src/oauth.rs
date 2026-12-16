//! Customer-side zero-knowledge OAuth token renewal for BYOS seats.
//!
//! The control plane never sees plaintext OAuth access or refresh tokens.
//! Instead, a customer-run injector acquires the single-writer renewal lease
//! (`POST /v1/byos/seats/{id}/renewal/acquire`), opens the seat's sealed
//! [`OAuthBundle`] locally with its X-Wing decapsulation key, exchanges the
//! refresh token directly with the provider's HTTPS token endpoint, re-seals
//! the rotated bundle with X-Wing + AES-256-GCM, and commits the new CRD2
//! ciphertext version under the lease's fencing token.

use std::fmt;
use std::future::Future;
use std::time::Duration;

use credentials_crypto::{
    open_crd3, open_e2e, seal_crd3, seal_e2e, Crd3Sealed, E2eSealed, KemSuiteId, VersionIds,
    DEFAULT_MAX_SECRET_BYTES,
};
use serde::{Deserialize, Serialize};
use url::{form_urlencoded, Url};
use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};

use crate::deliver::{CONNECT_TIMEOUT_SECS, TOTAL_TIMEOUT_SECS};
use crate::grant::proxy_url;
use crate::intent::public_hostname;
use crate::net::PublicOnlyResolver;
use crate::InjectorError;

const MAX_OAUTH_RESPONSE_BYTES: usize = 1024 * 1024;
/// Minimum remaining lease seconds required before calling a provider's
/// refresh endpoint (exceeds [`TOTAL_TIMEOUT_SECS`] so a renewal never burns
/// a rotating refresh token on an about-to-expire lease).
pub const MIN_LEASE_REMAINING_SECS: u64 = TOTAL_TIMEOUT_SECS + 5;

#[derive(Deserialize)]
struct WireOAuthBundle {
    access_token: String,
    refresh_token: String,
    token_url: String,
    client_id: String,
    #[serde(default)]
    scope: Option<String>,
}

impl Drop for WireOAuthBundle {
    fn drop(&mut self) {
        self.access_token.zeroize();
        self.refresh_token.zeroize();
    }
}

#[derive(Serialize)]
struct WireOAuthBundleOut<'a> {
    access_token: &'a str,
    refresh_token: &'a str,
    token_url: &'a str,
    client_id: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    scope: Option<&'a str>,
}

#[derive(Deserialize)]
struct WireTokenResponse {
    access_token: Option<String>,
    refresh_token: Option<String>,
    expires_in: Option<u64>,
}

impl Drop for WireTokenResponse {
    fn drop(&mut self) {
        if let Some(tok) = &mut self.access_token {
            tok.zeroize();
        }
        if let Some(tok) = &mut self.refresh_token {
            tok.zeroize();
        }
    }
}

/// Decrypted OAuth token bundle stored inside an E2E BYOS seat secret.
///
/// Sensitive token strings are wiped on drop via [`Zeroizing`].
#[derive(Clone)]
pub struct OAuthBundle {
    pub access_token: Zeroizing<String>,
    pub refresh_token: Zeroizing<String>,
    pub token_url: String,
    pub client_id: String,
    pub scope: Option<String>,
}

impl OAuthBundle {
    /// Parse from JSON bytes inside a decrypted E2E secret.
    pub fn from_json_bytes(bytes: &[u8]) -> Result<Self, InjectorError> {
        let mut wire: WireOAuthBundle =
            serde_json::from_slice(bytes).map_err(|_| InjectorError::OAuthRenewal)?;
        let scope = match wire.scope.take() {
            None => None,
            Some(s) if !s.is_empty() => Some(s),
            Some(_) => return Err(InjectorError::OAuthRenewal),
        };
        Ok(Self {
            access_token: Zeroizing::new(std::mem::take(&mut wire.access_token)),
            refresh_token: Zeroizing::new(std::mem::take(&mut wire.refresh_token)),
            token_url: std::mem::take(&mut wire.token_url),
            client_id: std::mem::take(&mut wire.client_id),
            scope,
        })
    }

    /// Encode to JSON bytes in a zeroizing buffer ready for `seal_e2e` / `seal_crd3`.
    pub fn to_json_bytes(&self) -> Result<Zeroizing<Vec<u8>>, InjectorError> {
        let out = WireOAuthBundleOut {
            access_token: self.access_token.as_str(),
            refresh_token: self.refresh_token.as_str(),
            token_url: &self.token_url,
            client_id: &self.client_id,
            scope: self.scope.as_deref(),
        };
        serde_json::to_vec(&out)
            .map(Zeroizing::new)
            .map_err(|_| InjectorError::OAuthRenewal)
    }
}

impl fmt::Debug for OAuthBundle {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("OAuthBundle")
            .field("access_token", &"<redacted>")
            .field("refresh_token", &"<redacted>")
            .field("token_url", &self.token_url)
            .field("client_id", &self.client_id)
            .field("scope", &self.scope)
            .finish()
    }
}

/// Provider response from an OAuth 2.0 `refresh_token` grant exchange.
pub struct OAuthTokenResponse {
    pub access_token: Zeroizing<String>,
    pub refresh_token: Option<Zeroizing<String>>,
    pub expires_in: u64,
}

impl fmt::Debug for OAuthTokenResponse {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("OAuthTokenResponse")
            .field("access_token", &"<redacted>")
            .field(
                "refresh_token",
                &self.refresh_token.as_ref().map(|_| "<redacted>"),
            )
            .field("expires_in", &self.expires_in)
            .finish()
    }
}

/// Sends an OAuth 2.0 `refresh_token` form POST to the provider token endpoint.
pub trait OAuthTokenTransport {
    fn exchange_refresh(
        &self,
        token_url: &Url,
        form: &[(String, String)],
    ) -> impl Future<Output = Result<OAuthTokenResponse, InjectorError>> + Send;
}

/// HTTPS OAuth token transport: no redirects, no environment proxy, timeouts,
/// and 1 MiB response cap.
pub struct ReqwestOAuthTransport {
    client: reqwest::Client,
}

impl ReqwestOAuthTransport {
    pub fn new() -> Result<Self, InjectorError> {
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .https_only(true)
            .dns_resolver(PublicOnlyResolver)
            .connect_timeout(Duration::from_secs(CONNECT_TIMEOUT_SECS))
            .timeout(Duration::from_secs(TOTAL_TIMEOUT_SECS))
            .build()
            .map_err(|_| InjectorError::Transport)?;
        Ok(Self { client })
    }
}

impl OAuthTokenTransport for ReqwestOAuthTransport {
    async fn exchange_refresh(
        &self,
        token_url: &Url,
        form: &[(String, String)],
    ) -> Result<OAuthTokenResponse, InjectorError> {
        let encoded_bytes = {
            let mut encoded = form_urlencoded::Serializer::new(String::new());
            for (key, value) in form {
                encoded.append_pair(key, value);
            }
            let encoded_body = Zeroizing::new(encoded.finish());
            encoded_body.as_bytes().to_vec()
        };
        let mut response = self
            .client
            .post(token_url.clone())
            .header(
                reqwest::header::CONTENT_TYPE,
                "application/x-www-form-urlencoded",
            )
            .body(encoded_bytes)
            .send()
            .await
            .map_err(|_| InjectorError::Transport)?;
        if !response.status().is_success() {
            return Err(InjectorError::OAuthRenewal);
        }
        let mut body = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|_| InjectorError::Transport)?
        {
            if body.len().saturating_add(chunk.len()) > MAX_OAUTH_RESPONSE_BYTES {
                body.zeroize();
                return Err(InjectorError::ResponseTooLarge);
            }
            body.extend_from_slice(&chunk);
        }
        let mut parsed: WireTokenResponse = serde_json::from_slice(&body).map_err(|_| {
            body.zeroize();
            InjectorError::OAuthRenewal
        })?;
        body.zeroize();
        let access_token = parsed
            .access_token
            .take()
            .filter(|s| !s.is_empty())
            .ok_or(InjectorError::OAuthRenewal)?;
        let expires_in = parsed
            .expires_in
            .filter(|&v| v > 0)
            .ok_or(InjectorError::OAuthRenewal)?;
        let refresh_token = parsed
            .refresh_token
            .take()
            .filter(|s| !s.is_empty())
            .map(Zeroizing::new);
        Ok(OAuthTokenResponse {
            access_token: Zeroizing::new(access_token),
            refresh_token,
            expires_in,
        })
    }
}

/// Newly sealed CRD2 version ready for `POST /v1/byos/seats/{id}/renewal/commit`.
pub struct RenewedSeatVersion {
    pub secret_id: Uuid,
    pub version_id: Uuid,
    pub workspace_key_id: Uuid,
    pub sealed: E2eSealed,
    pub token_expires_at: u64,
}

/// Validate a bare `https://` public DNS OAuth token URL (refuses loopback,
/// private networks, IP literals, userinfo, and explicit ports).
fn validate_token_url(raw: &str) -> Result<Url, InjectorError> {
    let parsed = Url::parse(raw).map_err(|_| InjectorError::Url)?;
    let host = parsed.host_str().ok_or(InjectorError::Url)?;
    if !public_hostname(host) {
        return Err(InjectorError::Url);
    }
    proxy_url(raw, host)
}

/// Open a sealed E2E OAuth seat bundle, exchange its refresh token with the
/// provider, and re-seal the rotated bundle under a fresh version id.
#[allow(clippy::too_many_arguments)]
pub async fn renew_e2e_oauth_seat<T: OAuthTokenTransport>(
    decapsulation_key: &[u8; 32],
    encapsulation_key: &[u8],
    workspace_key_id: Uuid,
    current_ids: VersionIds,
    current_sealed: &E2eSealed,
    transport: &T,
    now_unix: u64,
) -> Result<RenewedSeatVersion, InjectorError> {
    let plaintext = open_e2e(decapsulation_key, current_sealed, current_ids)
        .map_err(|_| InjectorError::Open)?;
    let bundle = OAuthBundle::from_json_bytes(&plaintext)?;
    drop(plaintext);
    if bundle.refresh_token.is_empty() || bundle.client_id.is_empty() {
        return Err(InjectorError::OAuthRenewal);
    }
    let token_url = validate_token_url(&bundle.token_url)?;

    let mut form = vec![
        ("grant_type".to_owned(), "refresh_token".to_owned()),
        ("refresh_token".to_owned(), bundle.refresh_token.to_string()),
        ("client_id".to_owned(), bundle.client_id.clone()),
    ];
    if let Some(scope) = &bundle.scope {
        form.push(("scope".to_owned(), scope.clone()));
    }
    let exchanged = transport.exchange_refresh(&token_url, &form).await;
    for (_, value) in &mut form {
        value.zeroize();
    }
    let exchanged = exchanged?;
    if exchanged.access_token.is_empty() || exchanged.expires_in == 0 {
        return Err(InjectorError::OAuthRenewal);
    }

    let rotated = OAuthBundle {
        access_token: exchanged.access_token,
        refresh_token: exchanged.refresh_token.unwrap_or(bundle.refresh_token),
        token_url: bundle.token_url,
        client_id: bundle.client_id,
        scope: bundle.scope,
    };
    let encoded = rotated.to_json_bytes()?;
    let new_version_id = Uuid::now_v7();
    let new_ids = VersionIds {
        workspace_id: current_ids.workspace_id,
        secret_id: current_ids.secret_id,
        version_id: new_version_id,
    };
    let sealed = seal_e2e(
        encapsulation_key,
        workspace_key_id,
        new_ids,
        &encoded,
        DEFAULT_MAX_SECRET_BYTES,
    )
    .map_err(|_| InjectorError::Seal)?;

    Ok(RenewedSeatVersion {
        secret_id: current_ids.secret_id,
        version_id: new_version_id,
        workspace_key_id,
        sealed,
        token_expires_at: now_unix.saturating_add(exchanged.expires_in),
    })
}

/// Newly sealed CRD3 version ready for `POST /v1/byos/seats/{id}/renewal/commit`.
pub struct RenewedCrd3SeatVersion {
    pub secret_id: Uuid,
    pub version_id: Uuid,
    pub workspace_key_id: Uuid,
    pub sealed: Crd3Sealed,
    pub token_expires_at: u64,
}

/// Verify that an acquired BYOS renewal lease has at least
/// [`MIN_LEASE_REMAINING_SECS`] left before calling the upstream provider.
pub fn ensure_lease_remaining(lease_until: u64, now_unix: u64) -> Result<(), InjectorError> {
    if lease_until.saturating_sub(now_unix) < MIN_LEASE_REMAINING_SECS {
        return Err(InjectorError::OAuthRenewal);
    }
    Ok(())
}

/// Same as [`renew_crd3_oauth_seat`], but checks [`ensure_lease_remaining`]
/// before calling the upstream provider so a nearly expired lease never burns
/// a rotating refresh token.
#[allow(clippy::too_many_arguments)]
pub async fn renew_crd3_oauth_seat_with_lease<T: OAuthTokenTransport>(
    suite: KemSuiteId,
    decapsulation_key: &[u8],
    encapsulation_key: &[u8],
    workspace_key_id: Uuid,
    current_ids: VersionIds,
    current_sealed: &Crd3Sealed,
    transport: &T,
    now_unix: u64,
    lease_until: u64,
) -> Result<RenewedCrd3SeatVersion, InjectorError> {
    ensure_lease_remaining(lease_until, now_unix)?;
    renew_crd3_oauth_seat(
        suite,
        decapsulation_key,
        encapsulation_key,
        workspace_key_id,
        current_ids,
        current_sealed,
        transport,
        now_unix,
    )
    .await
}

/// Open a sealed CRD3 OAuth seat bundle, exchange its refresh token with the
/// provider, and re-seal the rotated bundle under a fresh CRD3 version id.
#[allow(clippy::too_many_arguments)]
pub async fn renew_crd3_oauth_seat<T: OAuthTokenTransport>(
    suite: KemSuiteId,
    decapsulation_key: &[u8],
    encapsulation_key: &[u8],
    workspace_key_id: Uuid,
    current_ids: VersionIds,
    current_sealed: &Crd3Sealed,
    transport: &T,
    now_unix: u64,
) -> Result<RenewedCrd3SeatVersion, InjectorError> {
    let plaintext = open_crd3(decapsulation_key, current_sealed, current_ids)
        .map_err(|_| InjectorError::Open)?;
    let bundle = OAuthBundle::from_json_bytes(&plaintext)?;
    drop(plaintext);
    if bundle.refresh_token.is_empty() || bundle.client_id.is_empty() {
        return Err(InjectorError::OAuthRenewal);
    }
    let token_url = validate_token_url(&bundle.token_url)?;

    let mut form = vec![
        ("grant_type".to_owned(), "refresh_token".to_owned()),
        ("refresh_token".to_owned(), bundle.refresh_token.to_string()),
        ("client_id".to_owned(), bundle.client_id.clone()),
    ];
    if let Some(scope) = &bundle.scope {
        form.push(("scope".to_owned(), scope.clone()));
    }
    let exchanged = transport.exchange_refresh(&token_url, &form).await;
    for (_, value) in &mut form {
        value.zeroize();
    }
    let exchanged = exchanged?;
    if exchanged.access_token.is_empty() || exchanged.expires_in == 0 {
        return Err(InjectorError::OAuthRenewal);
    }

    let rotated = OAuthBundle {
        access_token: exchanged.access_token,
        refresh_token: exchanged.refresh_token.unwrap_or(bundle.refresh_token),
        token_url: bundle.token_url,
        client_id: bundle.client_id,
        scope: bundle.scope,
    };
    let encoded = rotated.to_json_bytes()?;
    let new_version_id = Uuid::now_v7();
    let new_ids = VersionIds {
        workspace_id: current_ids.workspace_id,
        secret_id: current_ids.secret_id,
        version_id: new_version_id,
    };
    let sealed = seal_crd3(
        suite,
        encapsulation_key,
        workspace_key_id,
        new_ids,
        &encoded,
        DEFAULT_MAX_SECRET_BYTES,
    )
    .map_err(|_| InjectorError::Seal)?;

    Ok(RenewedCrd3SeatVersion {
        secret_id: current_ids.secret_id,
        version_id: new_version_id,
        workspace_key_id,
        sealed,
        token_expires_at: now_unix.saturating_add(exchanged.expires_in),
    })
}

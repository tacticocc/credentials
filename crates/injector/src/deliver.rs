//! Delivery of an opened secret under a verified grant.

use std::fmt;
use std::future::Future;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use url::Url;
use zeroize::{Zeroize, Zeroizing};

use crate::grant::{safe_header_text, GrantDelivery, HttpMethod, SecretFormat, VerifiedGrant};
use crate::intent::AuthorizedGrant;
use crate::json::{handoff_json, sha256_hex};
use crate::net::PublicOnlyResolver;
use crate::oauth::OAuthBundle;
use crate::{InjectorError, ReplayCache};

/// Largest upstream response body the injector returns.
pub const MAX_RESPONSE_BYTES: usize = 8 * 1024 * 1024;
pub const CONNECT_TIMEOUT_SECS: u64 = 5;
pub const TOTAL_TIMEOUT_SECS: u64 = 30;

/// The one request a proxy grant allows. `header_value` holds the secret.
pub struct Outbound {
    pub method: HttpMethod,
    pub url: Url,
    pub header_name: String,
    pub header_value: Zeroizing<String>,
    pub content_type: Option<String>,
    pub body: Vec<u8>,
}

impl fmt::Debug for Outbound {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Outbound")
            .field("method", &self.method)
            .field("url", &self.url.as_str())
            .field("header_name", &self.header_name)
            .field("header_value", &"<redacted>")
            .field("content_type", &self.content_type)
            .field("body_len", &self.body.len())
            .finish()
    }
}

/// Status and body from the upstream.
pub struct UpstreamResponse {
    pub status: u16,
    pub body: Vec<u8>,
}

/// Sends the proxy request. Tests substitute a recorder.
///
/// An implementation must not follow redirects and should stop reading the
/// body once it passes [`MAX_RESPONSE_BYTES`]. [`deliver`] checks the cap again.
pub trait Transport {
    fn send(
        &self,
        request: Outbound,
    ) -> impl Future<Output = Result<UpstreamResponse, InjectorError>> + Send;
}

/// HTTPS transport: no redirects, 5 s connect timeout, 30 s total timeout,
/// and a streamed body capped at [`MAX_RESPONSE_BYTES`].
pub struct ReqwestTransport {
    client: reqwest::Client,
}

impl ReqwestTransport {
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

impl Transport for ReqwestTransport {
    async fn send(&self, request: Outbound) -> Result<UpstreamResponse, InjectorError> {
        if request.url.scheme() != "https"
            || !matches!(request.url.host(), Some(url::Host::Domain(_)))
        {
            return Err(InjectorError::Url);
        }
        let method = match request.method {
            HttpMethod::Get => reqwest::Method::GET,
            HttpMethod::Head => reqwest::Method::HEAD,
            HttpMethod::Post => reqwest::Method::POST,
            HttpMethod::Put => reqwest::Method::PUT,
            HttpMethod::Patch => reqwest::Method::PATCH,
            HttpMethod::Delete => reqwest::Method::DELETE,
        };
        let name = reqwest::header::HeaderName::from_bytes(request.header_name.as_bytes())
            .map_err(|_| InjectorError::HeaderValue)?;
        let mut value = reqwest::header::HeaderValue::from_bytes(request.header_value.as_bytes())
            .map_err(|_| InjectorError::HeaderValue)?;
        value.set_sensitive(true);
        let mut builder = self.client.request(method, request.url).header(name, value);
        if let Some(content_type) = &request.content_type {
            let content_type = reqwest::header::HeaderValue::from_str(content_type)
                .map_err(|_| InjectorError::HeaderValue)?;
            builder = builder.header(reqwest::header::CONTENT_TYPE, content_type);
        }
        let mut response = builder
            .body(request.body)
            .send()
            .await
            .map_err(|_| InjectorError::Transport)?;
        let status = response.status().as_u16();
        let mut body = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|_| InjectorError::Transport)?
        {
            if body.len().saturating_add(chunk.len()) > MAX_RESPONSE_BYTES {
                body.zeroize();
                return Err(InjectorError::ResponseTooLarge);
            }
            body.extend_from_slice(&chunk);
        }
        Ok(UpstreamResponse { status, body })
    }
}

/// Upstream result of a proxy delivery. The secret is not in it.
pub struct ProxyResponse {
    pub status: u16,
    pub body: Vec<u8>,
}

impl fmt::Debug for ProxyResponse {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ProxyResponse")
            .field("status", &self.status)
            .field("body_len", &self.body.len())
            .finish()
    }
}

/// A formatted header for a local runner. Holds plaintext.
pub struct HeaderHandoff {
    pub header_name: String,
    pub value: Zeroizing<String>,
}

impl HeaderHandoff {
    /// `{"header_name":...,"value":...}` in a buffer wiped on drop.
    pub fn to_json(&self) -> Zeroizing<String> {
        handoff_json("header_name", &self.header_name, &self.value)
    }
}

impl fmt::Debug for HeaderHandoff {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("HeaderHandoff")
            .field("header_name", &self.header_name)
            .field("value", &"<redacted>")
            .finish()
    }
}

/// An environment variable for a local runner. Holds plaintext.
pub struct EnvHandoff {
    pub env_name: String,
    pub value: Zeroizing<String>,
}

impl EnvHandoff {
    /// `{"env_name":...,"value":...}` in a buffer wiped on drop.
    pub fn to_json(&self) -> Zeroizing<String> {
        handoff_json("env_name", &self.env_name, &self.value)
    }
}

impl fmt::Debug for EnvHandoff {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("EnvHandoff")
            .field("env_name", &self.env_name)
            .field("value", &"<redacted>")
            .finish()
    }
}

/// Result of [`deliver`].
#[derive(Debug)]
pub enum Delivered {
    Proxy(ProxyResponse),
    Header(HeaderHandoff),
    Env(EnvHandoff),
}

/// Consume an independently authorized grant, durably claim it, and perform
/// the delivery it authorises.
///
/// Proxy: the injector sends the one request the grant names, with the secret
/// in one header, and returns only the upstream status and body. `body` must
/// hash to the grant's `body_sha256`. A response that contains the secret or
/// the formatted header is refused.
///
/// Header and env: the plaintext is returned to the caller for a local
/// hand-off. These are the only paths where plaintext leaves this function.
/// `body` must be empty for them. The claim is recorded before decryption or
/// transport, so every failure after that point consumes the grant. Callers
/// must request a new grant instead of retrying an ambiguous delivery.
pub async fn deliver<T: Transport>(
    authorized: AuthorizedGrant,
    decapsulation_key: impl AsRef<[u8]>,
    body: &[u8],
    transport: &T,
    replay_cache: &ReplayCache,
) -> Result<Delivered, InjectorError> {
    let grant = authorized.into_grant();
    validate_request(&grant, body)?;
    claim_grant(&grant, replay_cache, unix_time()?)?;
    grant.ensure_fresh(unix_time()?)?;
    perform_delivery(grant, decapsulation_key.as_ref(), body, transport).await
}

#[cfg(test)]
pub(crate) async fn deliver_at<T: Transport>(
    authorized: AuthorizedGrant,
    decapsulation_key: impl AsRef<[u8]>,
    body: &[u8],
    transport: &T,
    replay_cache: &ReplayCache,
    now_unix: u64,
) -> Result<Delivered, InjectorError> {
    let grant = authorized.into_grant();
    validate_request(&grant, body)?;
    claim_grant(&grant, replay_cache, now_unix)?;
    grant.ensure_fresh(now_unix)?;
    perform_delivery(grant, decapsulation_key.as_ref(), body, transport).await
}

fn unix_time() -> Result<u64, InjectorError> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| InjectorError::Clock)
        .map(|duration| duration.as_secs())
}

fn validate_request(grant: &VerifiedGrant, body: &[u8]) -> Result<(), InjectorError> {
    match grant.delivery() {
        GrantDelivery::Proxy(policy) if sha256_hex(body) != policy.body_sha256 => {
            return Err(InjectorError::BodyMismatch)
        }
        GrantDelivery::Header { .. } | GrantDelivery::Env { .. } if !body.is_empty() => {
            return Err(InjectorError::Policy)
        }
        _ => {}
    }
    Ok(())
}

fn claim_grant(
    grant: &VerifiedGrant,
    replay_cache: &ReplayCache,
    now_unix: u64,
) -> Result<(), InjectorError> {
    grant.ensure_fresh(now_unix)?;
    replay_cache.claim(grant.jti(), grant.expires_at(), now_unix)
}

async fn perform_delivery<T: Transport>(
    grant: VerifiedGrant,
    decapsulation_key: &[u8],
    body: &[u8],
    transport: &T,
) -> Result<Delivered, InjectorError> {
    // Freshness was checked again immediately before this function. The
    // durable claim is already synchronized, so every path below is consumed.
    let secret_format = grant.secret_format();
    match grant.delivery() {
        GrantDelivery::Proxy(policy) => {
            let secret = grant.open(decapsulation_key)?;
            let oauth_bundle = match secret_format {
                SecretFormat::Raw => None,
                SecretFormat::OAuthBundleV1 => {
                    let bundle = OAuthBundle::from_json_bytes(&secret)?;
                    if bundle.access_token.is_empty() {
                        return Err(InjectorError::OAuthRenewal);
                    }
                    Some(bundle)
                }
            };
            let inject_slice = match &oauth_bundle {
                Some(bundle) => bundle.access_token.as_bytes(),
                None => secret.as_slice(),
            };
            let header_value = format_header(&policy.header_format, inject_slice)?;
            let outbound = Outbound {
                method: policy.method,
                url: policy.url.clone(),
                header_name: policy.header_name.clone(),
                header_value: header_value.clone(),
                content_type: policy.content_type.clone(),
                body: body.to_vec(),
            };
            let mut response = transport.send(outbound).await?;
            if response.body.len() > MAX_RESPONSE_BYTES {
                response.body.zeroize();
                return Err(InjectorError::ResponseTooLarge);
            }
            let reflected = contains(&response.body, &secret)
                || contains(&response.body, header_value.as_bytes())
                || oauth_bundle.as_ref().is_some_and(|bundle| {
                    contains(&response.body, bundle.access_token.as_bytes())
                        || contains(&response.body, bundle.refresh_token.as_bytes())
                });
            if reflected {
                response.body.zeroize();
                return Err(InjectorError::Reflected);
            }
            Ok(Delivered::Proxy(ProxyResponse {
                status: response.status,
                body: response.body,
            }))
        }
        GrantDelivery::Header {
            header_name,
            header_format,
        } => {
            let secret = grant.open(decapsulation_key)?;
            let value = match secret_format {
                SecretFormat::Raw => format_header(header_format, &secret)?,
                SecretFormat::OAuthBundleV1 => {
                    let bundle = OAuthBundle::from_json_bytes(&secret)?;
                    if bundle.access_token.is_empty() {
                        return Err(InjectorError::OAuthRenewal);
                    }
                    format_header(header_format, bundle.access_token.as_bytes())?
                }
            };
            Ok(Delivered::Header(HeaderHandoff {
                header_name: header_name.clone(),
                value,
            }))
        }
        GrantDelivery::Env { env_name } => {
            let secret = grant.open(decapsulation_key)?;
            let text_owned = match secret_format {
                SecretFormat::Raw => {
                    let text =
                        std::str::from_utf8(&secret).map_err(|_| InjectorError::HeaderValue)?;
                    Zeroizing::new(text.to_owned())
                }
                SecretFormat::OAuthBundleV1 => {
                    let bundle = OAuthBundle::from_json_bytes(&secret)?;
                    if bundle.access_token.is_empty() {
                        return Err(InjectorError::OAuthRenewal);
                    }
                    bundle.access_token
                }
            };
            if text_owned.contains('\0') {
                return Err(InjectorError::HeaderValue);
            }
            Ok(Delivered::Env(EnvHandoff {
                env_name: env_name.clone(),
                value: text_owned,
            }))
        }
    }
}

/// Replace `{value}` once. The secret must be UTF-8 and the result must not
/// contain CR, LF, NUL, or another control character except tab.
fn format_header(format: &str, secret: &[u8]) -> Result<Zeroizing<String>, InjectorError> {
    let secret = std::str::from_utf8(secret).map_err(|_| InjectorError::HeaderValue)?;
    if !safe_header_text(secret) || !safe_header_text(format) {
        return Err(InjectorError::HeaderValue);
    }
    let (head, tail) = format
        .split_once("{value}")
        .ok_or(InjectorError::HeaderValue)?;
    if tail.contains("{value}") {
        return Err(InjectorError::HeaderValue);
    }
    let mut out = Zeroizing::new(String::with_capacity(
        head.len() + secret.len() + tail.len(),
    ));
    out.push_str(head);
    out.push_str(secret);
    out.push_str(tail);
    Ok(out)
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty()
        && haystack.len() >= needle.len()
        && haystack
            .windows(needle.len())
            .any(|window| window == needle)
}

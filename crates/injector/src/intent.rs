//! Customer-controlled delivery intent and grant authorization.
//!
//! A control-plane signature proves where a grant came from. It does not prove
//! that the customer asked for the named ciphertext or delivery. The intent is
//! therefore loaded from customer-controlled configuration and compared with
//! the verified grant before the ciphertext can be opened.

use serde_json::{Map, Value};
use url::Url;
use uuid::Uuid;

use crate::grant::{
    content_type, env_name, header_format, header_name, proxy_url, GrantDelivery, HttpMethod,
    SecretFormat, VerifiedGrant,
};
use crate::json::{str_field, u64_field, uuid_field};
use crate::InjectorError;

/// Suffixes that name hosts on a private network.
const INTERNAL_SUFFIXES: &[&str] = &[".localhost", ".local", ".internal", ".lan", ".home.arpa"];

/// Optional `Content-Type` constraint for a proxy intent.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ContentTypeRule {
    /// Any valid `Content-Type` (or none) is accepted.
    Any,
    /// `Content-Type` must be absent (`null`).
    Absent,
    /// `Content-Type` must match this exact header value.
    Exact(String),
}

/// Customer-pinned policy for a proxy delivery.
///
/// `hosts`, `header_name`, and `header_format` are always required so a
/// compromised control plane cannot redirect plaintext to another host or
/// header. `methods`, `url`, and `content_type` are optional tighter pins for
/// single-endpoint workflows.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProxyIntent {
    pub hosts: Vec<String>,
    pub methods: Option<Vec<HttpMethod>>,
    pub url: Option<Url>,
    pub content_type: ContentTypeRule,
    pub header_name: String,
    pub header_format: String,
}

/// The delivery operation the customer expects.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ExpectedDelivery {
    Proxy(ProxyIntent),
    Header {
        header_name: String,
        header_format: String,
    },
    Env {
        env_name: String,
    },
}

/// Immutable customer intent for one secret and delivery operation.
///
/// The file that produces this value must be managed independently from the
/// control plane. In particular, callers must not derive it from the grant.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DeliveryIntent {
    pub workspace_id: Uuid,
    pub secret_id: Uuid,
    pub secret_name: String,
    pub secret_format: SecretFormat,
    pub delivery: ExpectedDelivery,
}

/// A verified grant that also matches customer-controlled delivery intent.
/// Only [`authorize_grant`] can construct this type.
#[derive(Debug)]
pub struct AuthorizedGrant {
    grant: VerifiedGrant,
}

impl AuthorizedGrant {
    pub fn grant(&self) -> &VerifiedGrant {
        &self.grant
    }

    pub(crate) fn into_grant(self) -> VerifiedGrant {
        self.grant
    }
}

/// Parse a strict version-one customer delivery intent.
///
/// Proxy intent deliberately omits a body hash: the customer supplies the
/// current body separately, and [`crate::deliver`] checks it against the
/// signed grant before opening the secret.
pub fn parse_delivery_intent(bytes: &[u8]) -> Result<DeliveryIntent, InjectorError> {
    let value: Value = serde_json::from_slice(bytes).map_err(|_| InjectorError::Intent)?;
    parse_intent(&value).map_err(|_| InjectorError::Intent)
}

fn parse_intent(value: &Value) -> Result<DeliveryIntent, InjectorError> {
    let object = value.as_object().ok_or(InjectorError::Intent)?;
    if u64_field(value, "v")? != 1 {
        return Err(InjectorError::Intent);
    }
    let workspace_id = uuid_field(value, "workspace_id")?;
    let secret_id = uuid_field(value, "secret_id")?;
    let secret_name = str_field(value, "secret_name")?;
    if secret_name.is_empty() {
        return Err(InjectorError::Intent);
    }

    let secret_format = match object.get("secret_format") {
        None => SecretFormat::Raw,
        Some(raw) => raw
            .as_str()
            .and_then(SecretFormat::parse)
            .ok_or(InjectorError::Intent)?,
    };

    let delivery = match str_field(value, "delivery")? {
        "proxy" => {
            allowed_fields(
                object,
                &[
                    "v",
                    "workspace_id",
                    "secret_id",
                    "secret_name",
                    "delivery",
                    "hosts",
                    "header_name",
                    "header_format",
                ],
                &["methods", "url", "content_type", "secret_format"],
            )?;
            let hosts = parse_hosts(object.get("hosts").ok_or(InjectorError::Intent)?)?;
            let methods = match object.get("methods") {
                Some(raw) => Some(parse_methods(raw)?),
                None => None,
            };
            let url = match object.get("url") {
                Some(raw) => {
                    let raw_url = raw.as_str().ok_or(InjectorError::Intent)?;
                    let parsed = Url::parse(raw_url).map_err(|_| InjectorError::Intent)?;
                    let host = parsed.host_str().ok_or(InjectorError::Intent)?;
                    if !hosts
                        .iter()
                        .any(|allowed| allowed.eq_ignore_ascii_case(host))
                    {
                        return Err(InjectorError::Intent);
                    }
                    Some(proxy_url(raw_url, host)?)
                }
                None => None,
            };
            let content_type_rule = if object.contains_key("content_type") {
                match content_type(value)? {
                    Some(exact) => ContentTypeRule::Exact(exact),
                    None => ContentTypeRule::Absent,
                }
            } else {
                ContentTypeRule::Any
            };
            ExpectedDelivery::Proxy(ProxyIntent {
                hosts,
                methods,
                url,
                content_type: content_type_rule,
                header_name: header_name(value)?,
                header_format: header_format(value)?,
            })
        }
        "header" => {
            allowed_fields(
                object,
                &[
                    "v",
                    "workspace_id",
                    "secret_id",
                    "secret_name",
                    "delivery",
                    "header_name",
                    "header_format",
                ],
                &["secret_format"],
            )?;
            ExpectedDelivery::Header {
                header_name: header_name(value)?,
                header_format: header_format(value)?,
            }
        }
        "env" => {
            allowed_fields(
                object,
                &[
                    "v",
                    "workspace_id",
                    "secret_id",
                    "secret_name",
                    "delivery",
                    "env_name",
                ],
                &["secret_format"],
            )?;
            ExpectedDelivery::Env {
                env_name: env_name(value)?,
            }
        }
        _ => return Err(InjectorError::Intent),
    };

    Ok(DeliveryIntent {
        workspace_id,
        secret_id,
        secret_name: secret_name.to_owned(),
        secret_format,
        delivery,
    })
}

fn allowed_fields(
    object: &Map<String, Value>,
    required: &[&str],
    optional: &[&str],
) -> Result<(), InjectorError> {
    let has_required = required.iter().all(|name| object.contains_key(*name));
    let only_known = object
        .keys()
        .all(|key| required.contains(&key.as_str()) || optional.contains(&key.as_str()));
    if has_required && only_known {
        Ok(())
    } else {
        Err(InjectorError::Intent)
    }
}

fn parse_hosts(value: &Value) -> Result<Vec<String>, InjectorError> {
    let items = value.as_array().ok_or(InjectorError::Intent)?;
    if items.is_empty() {
        return Err(InjectorError::Intent);
    }
    let mut hosts = Vec::with_capacity(items.len());
    for item in items {
        let host = item.as_str().ok_or(InjectorError::Intent)?;
        if host.is_empty()
            || host.contains(':')
            || host.contains('/')
            || host.chars().any(char::is_whitespace)
            || !public_hostname(host)
        {
            return Err(InjectorError::Intent);
        }
        hosts.push(host.to_ascii_lowercase());
    }
    Ok(hosts)
}

fn parse_methods(value: &Value) -> Result<Vec<HttpMethod>, InjectorError> {
    let items = value.as_array().ok_or(InjectorError::Intent)?;
    if items.is_empty() {
        return Err(InjectorError::Intent);
    }
    let mut methods = Vec::with_capacity(items.len());
    for item in items {
        let raw = item.as_str().ok_or(InjectorError::Intent)?;
        let method = HttpMethod::parse(raw).ok_or(InjectorError::Intent)?;
        methods.push(method);
    }
    Ok(methods)
}

/// True for a multi-label public DNS name (matching the gateway's policy rule).
pub(crate) fn public_hostname(host: &str) -> bool {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() || host.starts_with('[') || host.parse::<std::net::IpAddr>().is_ok() {
        return false;
    }
    let is_domain = match Url::parse(&format!("https://{host}/")) {
        Ok(url) => matches!(url.host(), Some(url::Host::Domain(_))),
        Err(_) => false,
    };
    if !is_domain || host == "localhost" || !host.contains('.') {
        return false;
    }
    !INTERNAL_SUFFIXES
        .iter()
        .any(|suffix| host.ends_with(suffix))
}

/// Require a verified grant to match independently supplied customer intent.
///
/// This comparison checks secret identity, delivery mode, and every
/// egress-controlling field pinned by the customer. The proxy body remains
/// dynamic, and is checked against the grant by [`crate::deliver`] before
/// decryption.
pub fn authorize_grant(
    grant: VerifiedGrant,
    intent: &DeliveryIntent,
) -> Result<AuthorizedGrant, InjectorError> {
    let ids = grant.ids();
    let identity_matches = ids.workspace_id == intent.workspace_id
        && ids.secret_id == intent.secret_id
        && grant.secret_name() == intent.secret_name
        && grant.secret_format() == intent.secret_format;
    let delivery_matches = match (grant.delivery(), &intent.delivery) {
        (GrantDelivery::Proxy(granted), ExpectedDelivery::Proxy(expected)) => {
            let host_allowed = expected
                .hosts
                .iter()
                .any(|allowed| allowed.eq_ignore_ascii_case(&granted.host))
                && granted.url.host_str().is_some_and(|url_host| {
                    expected
                        .hosts
                        .iter()
                        .any(|allowed| allowed.eq_ignore_ascii_case(url_host))
                });
            let method_allowed = expected
                .methods
                .as_ref()
                .is_none_or(|methods| methods.contains(&granted.method));
            let url_allowed = expected
                .url
                .as_ref()
                .is_none_or(|pinned| *pinned == granted.url);
            let content_type_allowed = match &expected.content_type {
                ContentTypeRule::Any => true,
                ContentTypeRule::Absent => granted.content_type.is_none(),
                ContentTypeRule::Exact(expected_ct) => {
                    granted.content_type.as_deref() == Some(expected_ct.as_str())
                }
            };
            host_allowed
                && method_allowed
                && url_allowed
                && content_type_allowed
                && granted
                    .header_name
                    .eq_ignore_ascii_case(&expected.header_name)
                && granted.header_format == expected.header_format
        }
        (
            GrantDelivery::Header {
                header_name: granted_name,
                header_format: granted_format,
            },
            ExpectedDelivery::Header {
                header_name: expected_name,
                header_format: expected_format,
            },
        ) => granted_name.eq_ignore_ascii_case(expected_name) && granted_format == expected_format,
        (
            GrantDelivery::Env {
                env_name: granted_name,
            },
            ExpectedDelivery::Env {
                env_name: expected_name,
            },
        ) => granted_name == expected_name,
        _ => false,
    };
    if !identity_matches || !delivery_matches {
        return Err(InjectorError::IntentMismatch);
    }
    Ok(AuthorizedGrant { grant })
}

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
    VerifiedGrant,
};
use crate::json::{str_field, u64_field, uuid_field};
use crate::InjectorError;

/// Customer-pinned fields for a proxy delivery.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProxyIntent {
    pub method: HttpMethod,
    pub url: Url,
    pub content_type: Option<String>,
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
    pub delivery: ExpectedDelivery,
}

/// A verified grant that also matches customer-controlled delivery intent.
/// Only [`authorize_grant`] can construct this type.
#[derive(Debug)]
pub struct AuthorizedGrant<'grant> {
    pub(crate) grant: &'grant VerifiedGrant,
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

    let delivery = match str_field(value, "delivery")? {
        "proxy" => {
            exact_fields(
                object,
                &[
                    "v",
                    "workspace_id",
                    "secret_id",
                    "secret_name",
                    "delivery",
                    "method",
                    "url",
                    "content_type",
                    "header_name",
                    "header_format",
                ],
            )?;
            let method = HttpMethod::parse(str_field(value, "method")?)
                .ok_or(InjectorError::Intent)?;
            let raw_url = str_field(value, "url")?;
            let parsed = Url::parse(raw_url).map_err(|_| InjectorError::Intent)?;
            let host = parsed.host_str().ok_or(InjectorError::Intent)?.to_owned();
            ExpectedDelivery::Proxy(ProxyIntent {
                method,
                url: proxy_url(raw_url, &host)?,
                content_type: content_type(value)?,
                header_name: header_name(value)?,
                header_format: header_format(value)?,
            })
        }
        "header" => {
            exact_fields(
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
            )?;
            ExpectedDelivery::Header {
                header_name: header_name(value)?,
                header_format: header_format(value)?,
            }
        }
        "env" => {
            exact_fields(
                object,
                &[
                    "v",
                    "workspace_id",
                    "secret_id",
                    "secret_name",
                    "delivery",
                    "env_name",
                ],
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
        delivery,
    })
}

fn exact_fields(object: &Map<String, Value>, expected: &[&str]) -> Result<(), InjectorError> {
    if object.len() == expected.len() && expected.iter().all(|name| object.contains_key(*name)) {
        Ok(())
    } else {
        Err(InjectorError::Intent)
    }
}

/// Require a verified grant to match independently supplied customer intent.
///
/// This comparison is intentionally complete for every field that selects a
/// secret or controls plaintext delivery. The proxy body remains dynamic, but
/// is checked against the grant by [`crate::deliver`] before decryption.
pub fn authorize_grant<'grant>(
    grant: &'grant VerifiedGrant,
    intent: &DeliveryIntent,
) -> Result<AuthorizedGrant<'grant>, InjectorError> {
    let identity_matches = grant.ids.workspace_id == intent.workspace_id
        && grant.ids.secret_id == intent.secret_id
        && grant.secret_name == intent.secret_name;
    let delivery_matches = match (&grant.delivery, &intent.delivery) {
        (GrantDelivery::Proxy(granted), ExpectedDelivery::Proxy(expected)) => {
            granted.method == expected.method
                && granted.url == expected.url
                && granted.content_type == expected.content_type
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
        ) => {
            granted_name.eq_ignore_ascii_case(expected_name) && granted_format == expected_format
        }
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

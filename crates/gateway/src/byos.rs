//! BYOS stacked subscription seat pooling and single-writer OAuth renewal helpers.
//!
//! Seat rows hold metadata, failover order, cooldown state, and monotonic
//! renewal fencing tokens only. The production control plane never sees
//! plaintext OAuth access tokens, refresh tokens, or API keys.

use crate::store::ByosSeatRow;
use crate::ApiError;

/// Providers that must stay strictly sandbox-local (e.g. Antigravity personal
/// Google sign-in over official ACP) and are never permitted to route through
/// cloud egress credential injection.
pub const LOCAL_ONLY_PROVIDERS: &[&str] =
    &["antigravity", "agy", "google-antigravity", "acp", "local"];

pub const RENEWAL_LEASE_MIN_SECS: u64 = 45;
pub const RENEWAL_LEASE_DEFAULT_SECS: u64 = 60;
pub const RENEWAL_LEASE_MAX_SECS: u64 = 300;
pub const RENEWAL_RECOMMEND_LEAD_SECS: u64 = 300;
pub const DEFAULT_RATE_LIMIT_COOLDOWN_SECS: u64 = 60;
pub const AGENT_MAX_COOLDOWN_SECS: u64 = 300;
pub const MAX_COOLDOWN_SECS: u64 = 86_400;

pub const SECRET_FORMAT_RAW: &str = "raw";
pub const SECRET_FORMAT_OAUTH_BUNDLE_V1: &str = "oauth_bundle_v1";

pub fn validate_secret_format(raw: &str) -> Result<String, ApiError> {
    match raw {
        SECRET_FORMAT_RAW | SECRET_FORMAT_OAUTH_BUNDLE_V1 => Ok(raw.to_owned()),
        _ => Err(ApiError::BadRequest),
    }
}

/// Normalize and validate a cloud BYOS provider identifier.
///
/// Rejects empty, over-long, non-slug, and local-only providers (`antigravity`,
/// `agy`, `google-antigravity`, `acp`, `local`).
pub fn validate_byos_provider(raw: &str) -> Result<String, ApiError> {
    let normalized = raw.trim().to_ascii_lowercase();
    if normalized.is_empty() || normalized.len() > 64 {
        return Err(ApiError::BadRequest);
    }
    let mut bytes = normalized.bytes();
    let Some(first) = bytes.next() else {
        return Err(ApiError::BadRequest);
    };
    if !first.is_ascii_alphanumeric()
        || !bytes.all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(ApiError::BadRequest);
    }
    if LOCAL_ONLY_PROVIDERS.contains(&normalized.as_str())
        || normalized.starts_with("antigravity-")
        || normalized.starts_with("antigravity_")
        || normalized.starts_with("agy-")
        || normalized.starts_with("agy_")
    {
        return Err(ApiError::BadRequest);
    }
    Ok(normalized)
}

/// Validate a non-secret metadata field (`label`, `plan`, `account_hint`,
/// `owner`, `cooldown_reason`).
pub fn validate_metadata_field(raw: &str, max_len: usize) -> Result<String, ApiError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > max_len || trimmed.chars().any(char::is_control) {
        return Err(ApiError::BadRequest);
    }
    Ok(trimmed.to_owned())
}

/// Compute the metadata-only status reported by `GET /v1/byos/seats`.
pub fn seat_status(seat: &ByosSeatRow, now: u64) -> &'static str {
    if !seat.enabled {
        "disabled"
    } else if seat.cooldown_until.is_some_and(|until| until > now) {
        "cooldown"
    } else if seat.token_expires_at.is_some_and(|exp| exp <= now) {
        "renewal_required"
    } else {
        "ready"
    }
}

/// True when a seat's OAuth token is expired or within the renewal lead window.
pub fn renewal_recommended(seat: &ByosSeatRow, now: u64) -> bool {
    seat.token_expires_at
        .is_some_and(|exp| exp <= now.saturating_add(RENEWAL_RECOMMEND_LEAD_SECS))
}

/// True when a single-writer renewal lease is currently active.
pub fn renewal_in_progress(seat: &ByosSeatRow, now: u64) -> bool {
    seat.renewal_lease_until.is_some_and(|until| until > now)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_local_only_and_antigravity_providers() {
        for bad in [
            "",
            "   ",
            "antigravity",
            "Antigravity",
            "AGY",
            "agy",
            "google-antigravity",
            "antigravity-pro",
            "agy_local",
            "acp",
            "local",
            "bad/provider",
            "bad provider",
        ] {
            assert!(
                matches!(validate_byos_provider(bad), Err(ApiError::BadRequest)),
                "expected rejection for {bad:?}"
            );
        }
        assert_eq!(validate_byos_provider("Anthropic").unwrap(), "anthropic");
        assert_eq!(validate_byos_provider("openai").unwrap(), "openai");
        assert_eq!(validate_byos_provider("google").unwrap(), "google");
    }
}

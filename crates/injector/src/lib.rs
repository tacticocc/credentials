//! Customer-run injector for end-to-end secrets.
//!
//! The control plane never links this crate. `POST /v1/inject` returns a
//! signed grant for `wrap_mode = e2e`. This crate checks the grant signature,
//! requires it to match customer-controlled delivery intent, opens the
//! ciphertext with the workspace decapsulation key, and performs only that
//! delivery. This process does not accept a tenant KEK.

#![forbid(unsafe_code)]

mod deliver;
mod dotenv;
mod error;
mod grant;
mod intent;
mod json;
mod net;
mod oauth;
mod replay;
#[cfg(test)]
mod tests;

pub use deliver::{
    deliver, Delivered, EnvHandoff, HeaderHandoff, Outbound, ProxyResponse, ReqwestTransport,
    Transport, UpstreamResponse, CONNECT_TIMEOUT_SECS, MAX_RESPONSE_BYTES, TOTAL_TIMEOUT_SECS,
};
pub use dotenv::{
    import_dotenv, import_pairs, parse_dotenv, secret_name_for, submission_json, Imported,
    SubmissionPolicy,
};
pub use error::InjectorError;
pub use grant::{
    grant_from_inject_response, verify_grant, verify_grant_hybrid, GrantDelivery, HttpMethod,
    ProxyPolicy, SecretFormat, VerifiedGrant, GRANT_SIGNING_PREFIX, MAX_CLOCK_SKEW_SECS,
    MAX_GRANT_LIFETIME_SECS,
};
pub use intent::{
    authorize_grant, parse_delivery_intent, AuthorizedGrant, ContentTypeRule, DeliveryIntent,
    ExpectedDelivery, ProxyIntent,
};
pub use net::is_public_ip;
pub use oauth::{
    ensure_lease_remaining, renew_crd3_oauth_seat, renew_crd3_oauth_seat_with_lease,
    renew_e2e_oauth_seat, OAuthBundle, OAuthTokenResponse, OAuthTokenTransport,
    RenewedCrd3SeatVersion, RenewedSeatVersion, ReqwestOAuthTransport, MIN_LEASE_REMAINING_SECS,
};
pub use replay::ReplayCache;

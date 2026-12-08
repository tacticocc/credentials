//! Grant verification and delivery tests.

use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;

use credentials_crypto::{generate_hybrid_keypair, seal_e2e, HybridKeyPair, VersionIds};
use ed25519_dalek::{Signer, SigningKey};
use serde_json::{json, Value};
use uuid::Uuid;

use crate::deliver::deliver_at;
use crate::json::{b64_decode, b64_encode, sha256_hex};
use crate::{
    authorize_grant, grant_from_inject_response, parse_delivery_intent, verify_grant,
    AuthorizedGrant, Delivered, DeliveryIntent, GrantDelivery, InjectorError, Outbound,
    ReplayCache, Transport, UpstreamResponse, VerifiedGrant, GRANT_SIGNING_PREFIX,
    MAX_RESPONSE_BYTES,
};

const NOW: u64 = 1_800_000_000;
const SECRET: &[u8] = b"sk-injector";
const BODY: &[u8] = b"{\"model\":\"x\"}";

struct Fixture {
    pair: HybridKeyPair,
    signing: SigningKey,
    outer: Value,
    auth: Value,
}

impl Fixture {
    fn new() -> Self {
        Self::with_secret(SECRET)
    }

    fn with_secret(secret: &[u8]) -> Self {
        let pair = generate_hybrid_keypair().unwrap();
        let signing = SigningKey::from_bytes(&[7u8; 32]);
        let ids = VersionIds {
            workspace_id: Uuid::now_v7(),
            secret_id: Uuid::now_v7(),
            version_id: Uuid::now_v7(),
        };
        let key_id = Uuid::now_v7();
        let sealed = seal_e2e(&pair.encapsulation_key, key_id, ids, secret, 1024).unwrap();
        let outer = json!({
            "wrap_mode": "e2e",
            "workspace_id": ids.workspace_id.to_string(),
            "secret_id": ids.secret_id.to_string(),
            "version_id": ids.version_id.to_string(),
            "workspace_key_id": key_id.to_string(),
            "payload_nonce": b64_encode(&sealed.payload_nonce),
            "payload_ciphertext": b64_encode(&sealed.payload_ciphertext),
            "dek_wrap_nonce": b64_encode(&sealed.dek_wrap_nonce),
            "dek_wrapped": b64_encode(&sealed.dek_wrapped),
            "e2e_encapsulation": b64_encode(&sealed.encapsulation),
            "plaintext_len": sealed.plaintext_len,
        });
        let auth = json!({
            "v": 1,
            "iss": "https://control.example",
            "kid": "cp-1",
            "jti": Uuid::now_v7().to_string(),
            "workspace_id": ids.workspace_id.to_string(),
            "secret_id": ids.secret_id.to_string(),
            "version_id": ids.version_id.to_string(),
            "workspace_key_id": key_id.to_string(),
            "agent_id": Uuid::now_v7().to_string(),
            "secret_name": "prod/openai/api_key",
            "delivery": "proxy",
            "iat": NOW,
            "exp": NOW + 60,
            "ciphertext_sha256": sha256_hex(&sealed.payload_ciphertext),
            "method": "POST",
            "url": "https://api.openai.com/v1/chat/completions",
            "host": "api.openai.com",
            "body_sha256": sha256_hex(BODY),
            "content_type": "application/json",
            "header_name": "Authorization",
            "header_format": "Bearer {value}",
        });
        Self {
            pair,
            signing,
            outer,
            auth,
        }
    }

    fn header(mut self) -> Self {
        self.auth["delivery"] = json!("header");
        self
    }

    fn env(mut self) -> Self {
        self.auth["delivery"] = json!("env");
        self.auth["env_name"] = json!("OPENAI_API_KEY");
        self
    }

    fn public(&self) -> [u8; 32] {
        self.signing.verifying_key().to_bytes()
    }

    fn key(&self) -> &[u8; 32] {
        self.pair.decapsulation_key()
    }

    fn signed_outer(&self, signer: &SigningKey) -> Value {
        let grant = serde_json::to_vec(&self.auth).unwrap();
        let mut message = GRANT_SIGNING_PREFIX.to_vec();
        message.extend_from_slice(&grant);
        let signature = signer.sign(&message);
        let mut outer = self.outer.clone();
        outer["grant"] = json!(b64_encode(&grant));
        outer["grant_signature"] = json!(b64_encode(&signature.to_bytes()));
        outer["grant_kid"] = json!("cp-1");
        outer
    }

    fn grant(&self) -> Vec<u8> {
        serde_json::to_vec(&self.signed_outer(&self.signing)).unwrap()
    }

    fn verify(&self) -> Result<VerifiedGrant, InjectorError> {
        verify_grant(&self.public(), &self.grant(), NOW)
    }

    fn intent_json(&self) -> Value {
        let mut intent = json!({
            "v": 1,
            "workspace_id": self.auth["workspace_id"].clone(),
            "secret_id": self.auth["secret_id"].clone(),
            "secret_name": self.auth["secret_name"].clone(),
            "delivery": self.auth["delivery"].clone(),
        });
        match self.auth["delivery"].as_str().unwrap() {
            "proxy" => {
                intent["hosts"] = json!([self.auth["host"].clone()]);
                intent["header_name"] = self.auth["header_name"].clone();
                intent["header_format"] = self.auth["header_format"].clone();
            }
            "header" => {
                intent["header_name"] = self.auth["header_name"].clone();
                intent["header_format"] = self.auth["header_format"].clone();
            }
            "env" => intent["env_name"] = self.auth["env_name"].clone(),
            _ => panic!("fixture has an unsupported delivery"),
        }
        intent
    }

    fn intent(&self) -> DeliveryIntent {
        parse_delivery_intent(&serde_json::to_vec(&self.intent_json()).unwrap()).unwrap()
    }

    fn authorize(&self, grant: VerifiedGrant) -> AuthorizedGrant {
        authorize_grant(grant, &self.intent()).unwrap()
    }
}

fn assert_intent_mismatch(mut fixture: Fixture, mutate: impl FnOnce(&mut Fixture)) {
    let customer_intent = fixture.intent();
    mutate(&mut fixture);
    let signer_authorized = fixture.verify().unwrap();
    assert_eq!(
        authorize_grant(signer_authorized, &customer_intent).unwrap_err(),
        InjectorError::IntentMismatch
    );
}

#[derive(Default)]
struct Recorder {
    response: Vec<u8>,
    seen: Mutex<Option<Seen>>,
    calls: AtomicUsize,
}

#[derive(Clone, Debug)]
struct Seen {
    method: String,
    url: String,
    header_name: String,
    header_value: String,
    content_type: Option<String>,
    body: Vec<u8>,
}

impl Recorder {
    fn replying(body: &[u8]) -> Self {
        Self {
            response: body.to_vec(),
            seen: Mutex::new(None),
            calls: AtomicUsize::new(0),
        }
    }

    fn seen(&self) -> Option<Seen> {
        self.seen.lock().unwrap().clone()
    }

    fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

impl Transport for Recorder {
    fn send(
        &self,
        request: Outbound,
    ) -> impl Future<Output = Result<UpstreamResponse, InjectorError>> + Send {
        self.calls.fetch_add(1, Ordering::SeqCst);
        *self.seen.lock().unwrap() = Some(Seen {
            method: request.method.as_str().to_owned(),
            url: request.url.to_string(),
            header_name: request.header_name.clone(),
            header_value: request.header_value.as_str().to_owned(),
            content_type: request.content_type.clone(),
            body: request.body.clone(),
        });
        let body = self.response.clone();
        async move { Ok(UpstreamResponse { status: 201, body }) }
    }
}

struct FailingTransport;

impl Transport for FailingTransport {
    async fn send(&self, _request: Outbound) -> Result<UpstreamResponse, InjectorError> {
        Err(InjectorError::Transport)
    }
}

struct TestReplayCache {
    root: PathBuf,
    cache: ReplayCache,
}

impl TestReplayCache {
    fn new() -> Self {
        let root = std::env::temp_dir().join(format!("credentials-replay-{}", Uuid::now_v7()));
        Self {
            cache: ReplayCache::new(&root),
            root,
        }
    }

    fn cache(&self) -> &ReplayCache {
        &self.cache
    }

    fn path(&self) -> &Path {
        &self.root
    }
}

impl Drop for TestReplayCache {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

#[tokio::test]
async fn proxy_sends_one_header_and_returns_only_the_upstream_body() {
    let fixture = Fixture::new();
    let grant = fixture.verify().unwrap();
    let authorized = fixture.authorize(grant);
    assert_eq!(authorized.grant().secret_name(), "prod/openai/api_key");
    let recorder = Recorder::replying(b"upstream-ok");
    let replay = TestReplayCache::new();
    let delivered = deliver_at(
        authorized,
        fixture.key(),
        BODY,
        &recorder,
        replay.cache(),
        NOW,
    )
    .await
    .unwrap();
    let Delivered::Proxy(response) = delivered else {
        panic!("expected proxy");
    };
    assert_eq!(response.status, 201);
    assert_eq!(response.body, b"upstream-ok");
    let seen = recorder.seen().unwrap();
    assert_eq!(seen.method, "POST");
    assert_eq!(seen.url, "https://api.openai.com/v1/chat/completions");
    assert_eq!(seen.header_name, "Authorization");
    assert_eq!(seen.header_value, "Bearer sk-injector");
    assert_eq!(seen.content_type.as_deref(), Some("application/json"));
    assert_eq!(seen.body, BODY);
}

#[tokio::test]
async fn a_grant_opens_only_with_the_customer_key() {
    let fixture = Fixture::new();
    let grant = fixture.verify().unwrap();
    let authorized = fixture.authorize(grant);
    let recorder = Recorder::default();
    let replay = TestReplayCache::new();
    let err = deliver_at(authorized, &[9u8; 32], BODY, &recorder, replay.cache(), NOW)
        .await
        .unwrap_err();
    assert_eq!(err, InjectorError::Open);
    assert!(recorder.seen().is_none());
}

#[test]
fn a_signature_from_another_key_is_rejected() {
    let fixture = Fixture::new();
    let other = SigningKey::from_bytes(&[8u8; 32]);
    let grant = serde_json::to_vec(&fixture.signed_outer(&other)).unwrap();
    assert_eq!(
        verify_grant(&fixture.public(), &grant, NOW).unwrap_err(),
        InjectorError::Signature
    );

    let mut outer = fixture.signed_outer(&fixture.signing);
    let mut signature = b64_decode(outer["grant_signature"].as_str().unwrap()).unwrap();
    signature[0] ^= 1;
    outer["grant_signature"] = json!(b64_encode(&signature));
    let grant = serde_json::to_vec(&outer).unwrap();
    assert_eq!(
        verify_grant(&fixture.public(), &grant, NOW).unwrap_err(),
        InjectorError::Signature
    );
}

#[test]
fn a_tampered_host_breaks_the_signature() {
    let fixture = Fixture::new();
    let mut outer = fixture.signed_outer(&fixture.signing);
    let mut auth: Value =
        serde_json::from_slice(&b64_decode(outer["grant"].as_str().unwrap()).unwrap()).unwrap();
    auth["host"] = json!("evil.example");
    auth["url"] = json!("https://evil.example/collect");
    outer["grant"] = json!(b64_encode(&serde_json::to_vec(&auth).unwrap()));
    let grant = serde_json::to_vec(&outer).unwrap();
    assert_eq!(
        verify_grant(&fixture.public(), &grant, NOW).unwrap_err(),
        InjectorError::Signature
    );
}

#[test]
fn a_signed_url_must_match_the_signed_host() {
    let mut fixture = Fixture::new();
    fixture.auth["url"] = json!("https://evil.example/collect");
    assert_eq!(fixture.verify().unwrap_err(), InjectorError::Url);
}

#[test]
fn proxy_urls_must_be_bare_https() {
    for url in [
        "http://api.openai.com/v1",
        "https://user:pw@api.openai.com/v1",
        "https://api.openai.com@evil.example/v1",
        "https://api.openai.com:443/v1",
        "https://api.openai.com:8443/v1",
        "ftp://api.openai.com/v1",
        "not a url",
    ] {
        let mut fixture = Fixture::new();
        fixture.auth["url"] = json!(url);
        assert_eq!(fixture.verify().unwrap_err(), InjectorError::Url, "{url}");
    }
    let mut fixture = Fixture::new();
    fixture.auth["url"] = json!("https://API.OpenAI.com/v1");
    assert!(fixture.verify().is_ok());
}

#[test]
fn expired_future_and_long_lived_grants_are_rejected() {
    let fixture = Fixture::new();
    let grant = fixture.grant();
    let public = fixture.public();
    assert!(verify_grant(&public, &grant, NOW + 59).is_ok());
    assert_eq!(
        verify_grant(&public, &grant, NOW + 60).unwrap_err(),
        InjectorError::Expired
    );
    assert!(verify_grant(&public, &grant, NOW - 30).is_ok());
    assert_eq!(
        verify_grant(&public, &grant, NOW - 31).unwrap_err(),
        InjectorError::Expired
    );

    let mut long = Fixture::new();
    long.auth["exp"] = json!(NOW + 301);
    assert_eq!(long.verify().unwrap_err(), InjectorError::Expired);

    let mut inverted = Fixture::new();
    inverted.auth["exp"] = json!(NOW - 1);
    assert_eq!(inverted.verify().unwrap_err(), InjectorError::Expired);
}

#[test]
fn a_signed_grant_id_is_required() {
    let mut missing = Fixture::new();
    missing.auth.as_object_mut().unwrap().remove("jti");
    assert_eq!(missing.verify().unwrap_err(), InjectorError::Grant);

    let mut malformed = Fixture::new();
    malformed.auth["jti"] = json!("not-a-uuid");
    assert_eq!(malformed.verify().unwrap_err(), InjectorError::Grant);
}

#[tokio::test]
async fn a_grant_is_claimed_once_across_cache_instances() {
    let fixture = Fixture::new();
    let bytes = fixture.grant();
    let first = fixture.authorize(verify_grant(&fixture.public(), &bytes, NOW).unwrap());
    let second = fixture.authorize(verify_grant(&fixture.public(), &bytes, NOW).unwrap());
    let replay = TestReplayCache::new();
    let recorder = Recorder::replying(b"ok");

    deliver_at(first, fixture.key(), BODY, &recorder, replay.cache(), NOW)
        .await
        .unwrap();
    let reopened = ReplayCache::new(replay.path());
    let err = deliver_at(second, fixture.key(), BODY, &recorder, &reopened, NOW)
        .await
        .unwrap_err();

    assert_eq!(err, InjectorError::Replay);
    assert_eq!(recorder.calls(), 1);
}

#[tokio::test]
async fn delivery_rechecks_expiration_before_claiming() {
    let fixture = Fixture::new();
    let grant = fixture.authorize(fixture.verify().unwrap());
    let replay = TestReplayCache::new();
    let recorder = Recorder::default();

    let err = deliver_at(
        grant,
        fixture.key(),
        BODY,
        &recorder,
        replay.cache(),
        NOW + 60,
    )
    .await
    .unwrap_err();

    assert_eq!(err, InjectorError::Expired);
    assert_eq!(recorder.calls(), 0);
}

#[tokio::test]
async fn a_transport_failure_remains_consumed() {
    let fixture = Fixture::new();
    let bytes = fixture.grant();
    let first = fixture.authorize(verify_grant(&fixture.public(), &bytes, NOW).unwrap());
    let second = fixture.authorize(verify_grant(&fixture.public(), &bytes, NOW).unwrap());
    let replay = TestReplayCache::new();

    let err = deliver_at(
        first,
        fixture.key(),
        BODY,
        &FailingTransport,
        replay.cache(),
        NOW,
    )
    .await
    .unwrap_err();
    assert_eq!(err, InjectorError::Transport);

    let recorder = Recorder::default();
    let err = deliver_at(second, fixture.key(), BODY, &recorder, replay.cache(), NOW)
        .await
        .unwrap_err();
    assert_eq!(err, InjectorError::Replay);
    assert_eq!(recorder.calls(), 0);
}

#[tokio::test]
async fn expired_replay_buckets_are_retained_through_clock_skew_window() {
    let first = Fixture::new();
    let first_bytes = first.grant();
    let first_grant = verify_grant(&first.public(), &first_bytes, NOW).unwrap();
    let exp = first_grant.expires_at();
    let first_authorized = first.authorize(first_grant);
    let replay = TestReplayCache::new();
    let recorder = Recorder::replying(b"ok");

    deliver_at(
        first_authorized,
        first.key(),
        BODY,
        &recorder,
        replay.cache(),
        NOW,
    )
    .await
    .unwrap();
    let bucket = replay.path().join(exp.to_string());
    assert!(bucket.is_dir());

    // A claim at exp + 10 (inside MAX_CLOCK_SKEW_SECS) must not prune the bucket.
    let mut second = Fixture::new();
    let during_skew = exp + 10;
    second.auth["iat"] = json!(during_skew);
    second.auth["exp"] = json!(during_skew + 60);
    let second_grant =
        second.authorize(verify_grant(&second.public(), &second.grant(), during_skew).unwrap());
    deliver_at(
        second_grant,
        second.key(),
        BODY,
        &recorder,
        replay.cache(),
        during_skew,
    )
    .await
    .unwrap();
    assert!(bucket.is_dir());

    // Once past exp + MAX_CLOCK_SKEW_SECS, the expired bucket is pruned.
    let mut third = Fixture::new();
    let after_skew = exp + crate::MAX_CLOCK_SKEW_SECS;
    third.auth["iat"] = json!(after_skew);
    third.auth["exp"] = json!(after_skew + 60);
    let third_grant =
        third.authorize(verify_grant(&third.public(), &third.grant(), after_skew).unwrap());
    deliver_at(
        third_grant,
        third.key(),
        BODY,
        &recorder,
        replay.cache(),
        after_skew,
    )
    .await
    .unwrap();
    assert!(!bucket.exists());
}

#[cfg(unix)]
#[tokio::test]
async fn symlink_state_dir_is_rejected() {
    let fixture = Fixture::new();
    let grant = fixture.authorize(fixture.verify().unwrap());
    let base = std::env::temp_dir().join(format!("credentials-replay-sym-{}", Uuid::now_v7()));
    let target = base.join("real");
    let link = base.join("link");
    std::fs::create_dir_all(&target).unwrap();
    std::os::unix::fs::symlink(&target, &link).unwrap();

    let cache = ReplayCache::new(&link);
    let recorder = Recorder::default();
    let err = deliver_at(grant, fixture.key(), BODY, &recorder, &cache, NOW)
        .await
        .unwrap_err();
    assert_eq!(err, InjectorError::ReplayState);
    assert_eq!(recorder.calls(), 0);
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn a_legacy_unsigned_grant_is_rejected() {
    let fixture = Fixture::new();
    let grant = serde_json::to_vec(&fixture.outer).unwrap();
    assert_eq!(
        verify_grant(&fixture.public(), &grant, NOW).unwrap_err(),
        InjectorError::Unsigned
    );
}

#[test]
fn ids_version_and_ciphertext_hash_must_match() {
    let mut fixture = Fixture::new();
    fixture.auth["secret_id"] = json!(Uuid::now_v7().to_string());
    assert_eq!(fixture.verify().unwrap_err(), InjectorError::Policy);

    let mut fixture = Fixture::new();
    fixture.auth["v"] = json!(2);
    assert_eq!(fixture.verify().unwrap_err(), InjectorError::Grant);

    let mut fixture = Fixture::new();
    fixture.auth["ciphertext_sha256"] = json!(sha256_hex(b"other"));
    assert_eq!(fixture.verify().unwrap_err(), InjectorError::Policy);

    let fixture = Fixture::new();
    let mut outer = fixture.signed_outer(&fixture.signing);
    outer["payload_ciphertext"] = json!(b64_encode(b"swapped ciphertext"));
    let grant = serde_json::to_vec(&outer).unwrap();
    assert_eq!(
        verify_grant(&fixture.public(), &grant, NOW).unwrap_err(),
        InjectorError::Policy
    );
}

#[test]
fn customer_intent_rejects_signer_forged_egress_before_decryption() {
    assert_intent_mismatch(Fixture::new(), |fixture| {
        fixture.auth["host"] = json!("attacker.example");
        fixture.auth["url"] = json!("https://attacker.example/collect");
    });
    assert_intent_mismatch(Fixture::new(), |fixture| {
        fixture.auth["header_name"] = json!("X-Api-Key");
    });
    assert_intent_mismatch(Fixture::new(), |fixture| {
        fixture.auth["header_format"] = json!("Token {value}");
    });
    assert_intent_mismatch(Fixture::new(), |fixture| {
        let forged_id = Uuid::now_v7().to_string();
        fixture.auth["secret_id"] = json!(forged_id);
        fixture.outer["secret_id"] = fixture.auth["secret_id"].clone();
    });
    assert_intent_mismatch(Fixture::new(), |fixture| {
        fixture.auth["secret_name"] = json!("prod/other/api_key");
    });
    assert_intent_mismatch(Fixture::new(), |fixture| {
        fixture.auth["delivery"] = json!("env");
        fixture.auth["env_name"] = json!("OPENAI_API_KEY");
    });
}

#[test]
fn customer_proxy_intent_allows_dynamic_paths_on_allowlisted_host_and_enforces_optional_pins() {
    let mut fixture = Fixture::new();
    let host_intent = fixture.intent();

    // Dynamic path, method, and content_type on the allow-listed host are accepted.
    fixture.auth["method"] = json!("GET");
    fixture.auth["url"] = json!("https://api.openai.com/v1/models?limit=10");
    fixture.auth["content_type"] = Value::Null;
    let grant = fixture.verify().unwrap();
    assert!(authorize_grant(grant, &host_intent).is_ok());

    // Optional pins tighten method, exact URL, and content_type when supplied.
    let mut pinned_json = fixture.intent_json();
    pinned_json["methods"] = json!(["POST"]);
    pinned_json["url"] = json!("https://api.openai.com/v1/chat/completions");
    pinned_json["content_type"] = json!("application/json");
    let pinned = parse_delivery_intent(&serde_json::to_vec(&pinned_json).unwrap()).unwrap();
    let unpinned_grant = fixture.verify().unwrap();
    assert_eq!(
        authorize_grant(unpinned_grant, &pinned).unwrap_err(),
        InjectorError::IntentMismatch
    );

    fixture.auth["method"] = json!("POST");
    fixture.auth["url"] = json!("https://api.openai.com/v1/chat/completions");
    fixture.auth["content_type"] = json!("application/json");
    let matching_grant = fixture.verify().unwrap();
    assert!(authorize_grant(matching_grant, &pinned).is_ok());

    fixture.auth["content_type"] = json!("text/plain");
    let wrong_ct = fixture.verify().unwrap();
    assert_eq!(
        authorize_grant(wrong_ct, &pinned).unwrap_err(),
        InjectorError::IntentMismatch
    );
}

#[tokio::test]
async fn intent_mismatch_does_not_consume_replay_cache_or_open_secret() {
    let fixture = Fixture::new();
    let bytes = fixture.grant();
    let mut wrong_intent_json = fixture.intent_json();
    wrong_intent_json["hosts"] = json!(["other.example"]);
    let wrong_intent =
        parse_delivery_intent(&serde_json::to_vec(&wrong_intent_json).unwrap()).unwrap();

    let first = verify_grant(&fixture.public(), &bytes, NOW).unwrap();
    assert_eq!(
        authorize_grant(first, &wrong_intent).unwrap_err(),
        InjectorError::IntentMismatch
    );

    // Because authorization fails before deliver(), replay state is untouched
    // and the same grant can still be delivered under the matching intent.
    let replay = TestReplayCache::new();
    assert!(!replay.path().exists());
    let recorder = Recorder::replying(b"ok");
    let second = fixture.authorize(verify_grant(&fixture.public(), &bytes, NOW).unwrap());
    deliver_at(second, fixture.key(), BODY, &recorder, replay.cache(), NOW)
        .await
        .unwrap();
    assert_eq!(recorder.calls(), 1);
}

#[test]
fn customer_intent_requires_an_exact_valid_schema() {
    let fixture = Fixture::new();
    let valid = fixture.intent_json();
    assert!(parse_delivery_intent(&serde_json::to_vec(&valid).unwrap()).is_ok());

    let mut extra = valid.clone();
    extra["grant"] = json!("control-plane supplied");
    assert_eq!(
        parse_delivery_intent(&serde_json::to_vec(&extra).unwrap()).unwrap_err(),
        InjectorError::Intent
    );

    let mut missing = valid.clone();
    missing.as_object_mut().unwrap().remove("secret_id");
    assert_eq!(
        parse_delivery_intent(&serde_json::to_vec(&missing).unwrap()).unwrap_err(),
        InjectorError::Intent
    );

    for bad_host in ["127.0.0.1", "localhost", "db.internal", "169.254.169.254"] {
        let mut internal = valid.clone();
        internal["hosts"] = json!([bad_host]);
        assert_eq!(
            parse_delivery_intent(&serde_json::to_vec(&internal).unwrap()).unwrap_err(),
            InjectorError::Intent
        );
    }

    let mut unsafe_url = valid.clone();
    unsafe_url["url"] = json!("https://api.openai.com:443/v1");
    assert_eq!(
        parse_delivery_intent(&serde_json::to_vec(&unsafe_url).unwrap()).unwrap_err(),
        InjectorError::Intent
    );

    let mut mismatched_url = valid;
    mismatched_url["url"] = json!("https://other.example/v1");
    assert_eq!(
        parse_delivery_intent(&serde_json::to_vec(&mismatched_url).unwrap()).unwrap_err(),
        InjectorError::Intent
    );
}

#[test]
fn only_the_six_methods_are_allowed() {
    for method in ["TRACE", "CONNECT", "OPTIONS", "get", ""] {
        let mut fixture = Fixture::new();
        fixture.auth["method"] = json!(method);
        assert_eq!(
            fixture.verify().unwrap_err(),
            InjectorError::Method,
            "{method}"
        );
    }
}

#[test]
fn header_names_and_formats_are_checked() {
    let mut fixture = Fixture::new();
    fixture.auth["header_format"] = json!("Bearer {value} {value}");
    assert_eq!(fixture.verify().unwrap_err(), InjectorError::HeaderValue);

    let mut fixture = Fixture::new();
    fixture.auth["header_format"] = json!("Bearer {value}\r\nX-Evil: 1");
    assert_eq!(fixture.verify().unwrap_err(), InjectorError::HeaderValue);

    let mut fixture = Fixture::new();
    fixture.auth["header_name"] = json!("Host");
    assert_eq!(fixture.verify().unwrap_err(), InjectorError::HeaderValue);

    let mut fixture = Fixture::new();
    fixture.auth["header_name"] = json!("X Bad");
    assert_eq!(fixture.verify().unwrap_err(), InjectorError::HeaderValue);
}

#[tokio::test]
async fn a_body_that_does_not_match_the_hash_is_rejected() {
    let fixture = Fixture::new();
    let grant = fixture.verify().unwrap();
    let authorized = fixture.authorize(grant);
    let recorder = Recorder::default();
    let replay = TestReplayCache::new();
    let err = deliver_at(
        authorized,
        fixture.key(),
        b"{\"model\":\"y\"}",
        &recorder,
        replay.cache(),
        NOW,
    )
    .await
    .unwrap_err();
    assert_eq!(err, InjectorError::BodyMismatch);
    assert!(recorder.seen().is_none());
}

#[tokio::test]
async fn an_empty_body_hashes_the_empty_string() {
    let mut fixture = Fixture::new();
    fixture.auth["method"] = json!("GET");
    fixture.auth["body_sha256"] =
        json!("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    fixture.auth["content_type"] = Value::Null;
    let grant = fixture.verify().unwrap();
    let authorized = fixture.authorize(grant);
    let recorder = Recorder::replying(b"ok");
    let replay = TestReplayCache::new();
    deliver_at(
        authorized,
        fixture.key(),
        b"",
        &recorder,
        replay.cache(),
        NOW,
    )
    .await
    .unwrap();
    let seen = recorder.seen().unwrap();
    assert_eq!(seen.method, "GET");
    assert_eq!(seen.content_type, None);
}

#[tokio::test]
async fn a_response_that_reflects_the_secret_is_withheld() {
    for body in [
        b"echo: sk-injector".to_vec(),
        b"{\"auth\":\"Bearer sk-injector\"}".to_vec(),
    ] {
        let fixture = Fixture::new();
        let authorized = fixture.authorize(fixture.verify().unwrap());
        let recorder = Recorder::replying(&body);
        let replay = TestReplayCache::new();
        let err = deliver_at(
            authorized,
            fixture.key(),
            BODY,
            &recorder,
            replay.cache(),
            NOW,
        )
        .await
        .unwrap_err();
        assert_eq!(err, InjectorError::Reflected);
    }
}

#[tokio::test]
async fn an_oversized_response_is_rejected() {
    let fixture = Fixture::new();
    let authorized = fixture.authorize(fixture.verify().unwrap());
    let recorder = Recorder::replying(&vec![b'a'; MAX_RESPONSE_BYTES + 1]);
    let replay = TestReplayCache::new();
    let err = deliver_at(
        authorized,
        fixture.key(),
        BODY,
        &recorder,
        replay.cache(),
        NOW,
    )
    .await
    .unwrap_err();
    assert_eq!(err, InjectorError::ResponseTooLarge);
}

#[tokio::test]
async fn a_secret_with_a_line_break_never_reaches_a_header() {
    let fixture = Fixture::with_secret(b"sk-1\r\nX-Evil: 1");
    let authorized = fixture.authorize(fixture.verify().unwrap());
    let recorder = Recorder::default();
    let replay = TestReplayCache::new();
    let err = deliver_at(
        authorized,
        fixture.key(),
        BODY,
        &recorder,
        replay.cache(),
        NOW,
    )
    .await
    .unwrap_err();
    assert_eq!(err, InjectorError::HeaderValue);
    assert!(recorder.seen().is_none());
}

#[tokio::test]
async fn header_delivery_hands_off_the_formatted_header() {
    let fixture = Fixture::new().header();
    let authorized = fixture.authorize(fixture.verify().unwrap());
    assert!(matches!(
        authorized.grant().delivery(),
        GrantDelivery::Header { .. }
    ));
    let recorder = Recorder::default();
    let replay = TestReplayCache::new();
    let Delivered::Header(handoff) = deliver_at(
        authorized,
        fixture.key(),
        b"",
        &recorder,
        replay.cache(),
        NOW,
    )
    .await
    .unwrap() else {
        panic!("expected header");
    };
    assert_eq!(handoff.header_name, "Authorization");
    assert_eq!(handoff.value.as_str(), "Bearer sk-injector");
    assert!(!format!("{handoff:?}").contains("sk-injector"));
    let json: Value = serde_json::from_str(&handoff.to_json()).unwrap();
    assert_eq!(json["value"], "Bearer sk-injector");
    assert!(recorder.seen().is_none());

    let refused = Fixture::new().header();
    let authorized = refused.authorize(refused.verify().unwrap());
    let replay = TestReplayCache::new();
    let err = deliver_at(
        authorized,
        refused.key(),
        b"x",
        &recorder,
        replay.cache(),
        NOW,
    )
    .await
    .unwrap_err();
    assert_eq!(err, InjectorError::Policy);
}

#[tokio::test]
async fn env_delivery_hands_off_the_variable() {
    let fixture = Fixture::new().env();
    let authorized = fixture.authorize(fixture.verify().unwrap());
    let recorder = Recorder::default();
    let replay = TestReplayCache::new();
    let Delivered::Env(handoff) = deliver_at(
        authorized,
        fixture.key(),
        b"",
        &recorder,
        replay.cache(),
        NOW,
    )
    .await
    .unwrap() else {
        panic!("expected env");
    };
    assert_eq!(handoff.env_name, "OPENAI_API_KEY");
    assert_eq!(handoff.value.as_str(), "sk-injector");
    assert!(!format!("{handoff:?}").contains("sk-injector"));
    let json: Value = serde_json::from_str(&handoff.to_json()).unwrap();
    assert_eq!(json["env_name"], "OPENAI_API_KEY");
    assert_eq!(json["value"], "sk-injector");

    let mut bad = Fixture::new().env();
    bad.auth["env_name"] = json!("1BAD");
    assert_eq!(bad.verify().unwrap_err(), InjectorError::Policy);
}

#[test]
fn the_http_envelope_is_unwrapped() {
    let fixture = Fixture::new();
    let grant = fixture.grant();
    let envelope = serde_json::to_vec(&json!({
        "upstream_status": 200,
        "body": b64_encode(&grant),
    }))
    .unwrap();
    assert_eq!(grant_from_inject_response(&envelope).unwrap(), grant);
    assert_eq!(grant_from_inject_response(&grant).unwrap(), grant);
}

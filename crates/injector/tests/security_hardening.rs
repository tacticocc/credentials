//! End-to-end injector + gateway regression tests for C-P0-04, C-P1-01, and C-P1-07.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use credentials_crypto::{
    generate_hybrid_keypair, kem_suite, seal_crd3, seal_e2e, DevPolicy, KemSuiteId, SigSuiteId,
    VersionIds,
};
use credentials_gateway::{
    generate_dpop, ByosInjectRequest, ByosProxyTarget, CreateByosSeat, Delivery, DeliveryPolicy,
    DevSigner, E2eSubmission, Gateway, InjectRequest, ManualClock, MemoryAnchor, RecordingUpstream,
    SqlStore, Store,
};
use credentials_injector::{
    authorize_grant, deliver, ensure_lease_remaining, parse_delivery_intent, renew_crd3_oauth_seat,
    renew_e2e_oauth_seat, verify_grant_hybrid, Delivered, HttpMethod, InjectorError,
    OAuthTokenResponse, OAuthTokenTransport, Outbound, ReplayCache, ReqwestOAuthTransport,
    ReqwestTransport, Transport, UpstreamResponse,
};
use url::Url;
use uuid::Uuid;
use zeroize::Zeroizing;

struct TempDir(std::path::PathBuf);

impl TempDir {
    fn new(prefix: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("{prefix}-{}", Uuid::now_v7()));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn path(&self) -> &std::path::Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

struct ConfigurableTransport {
    seen: Mutex<Option<(String, String)>>,
    response_body: Mutex<Vec<u8>>,
}

impl ConfigurableTransport {
    fn new(body: &[u8]) -> Self {
        Self {
            seen: Mutex::new(None),
            response_body: Mutex::new(body.to_vec()),
        }
    }

    fn set_response(&self, body: &[u8]) {
        *self.response_body.lock().unwrap() = body.to_vec();
    }

    fn last_header(&self) -> Option<(String, String)> {
        self.seen.lock().unwrap().clone()
    }
}

impl Transport for ConfigurableTransport {
    async fn send(&self, request: Outbound) -> Result<UpstreamResponse, InjectorError> {
        *self.seen.lock().unwrap() = Some((request.header_name, request.header_value.to_string()));
        Ok(UpstreamResponse {
            status: 200,
            body: self.response_body.lock().unwrap().clone(),
        })
    }
}

fn proxy_policy(host: &str) -> DeliveryPolicy {
    DeliveryPolicy {
        header_name: Some("Authorization".into()),
        header_format: Some("Bearer {value}".into()),
        env_name: None,
        hosts: vec![host.into()],
        allow_proxy: true,
        allow_header: false,
        allow_env: false,
    }
}

/// C-P0-04: OAuthBundle BYOS seat extracts ONLY `access_token` for injection,
/// blocks reflection of BOTH `access_token` and `refresh_token`, and rejects
/// `secret_format` downgrade to `"raw"`.
#[tokio::test]
async fn c_p0_04_oauth_bundle_extracts_access_token_only_and_blocks_refresh_reflection() {
    let dir = TempDir::new("inj-cp004");
    let db_url = format!("sqlite://{}", dir.path().join("cp004.db").display());
    let store = Arc::new(SqlStore::connect(&db_url).await.unwrap());
    let now = now_unix();
    let clock = Arc::new(ManualClock::new(now));
    let policy = DevPolicy { allow_dev: false };
    let gateway = Gateway::control_plane(
        store,
        Arc::new(RecordingUpstream::new()),
        clock.clone(),
        DevSigner::load_production(&dir.path().join("signing.json"), policy).unwrap(),
        Arc::new(MemoryAnchor::new()),
        policy,
    )
    .unwrap();

    let ws = gateway.create_workspace().await.unwrap();
    let crd3 = kem_suite(KemSuiteId::X25519MlKem768Hqc192)
        .generate_keypair()
        .unwrap();
    let key_id = gateway
        .register_workspace_key_with_suite(
            &ws.credential,
            &crd3.encapsulation_key,
            "x25519-mlkem768-hqc192",
        )
        .await
        .unwrap();

    let access_tok = "oauth-access-token-secret-111";
    let refresh_tok = "oauth-refresh-token-secret-999";
    let bundle_bytes = serde_json::to_vec(&serde_json::json!({
        "access_token": access_tok,
        "refresh_token": refresh_tok,
        "token_url": "https://auth.openai.com/oauth/token",
        "client_id": "client-1",
        "scope": "model.request",
    }))
    .unwrap();
    let ids = VersionIds {
        workspace_id: ws.id,
        secret_id: Uuid::now_v7(),
        version_id: Uuid::now_v7(),
    };
    let sealed = seal_crd3(
        KemSuiteId::X25519MlKem768Hqc192,
        &crd3.encapsulation_key,
        key_id,
        ids,
        &bundle_bytes,
        1024,
    )
    .unwrap();
    gateway
        .store_e2e_secret(
            &ws.credential,
            "byos/openai/oauth-seat",
            proxy_policy("api.openai.com"),
            E2eSubmission {
                secret_id: ids.secret_id,
                version_id: ids.version_id,
                workspace_key_id: key_id,
                payload_nonce: sealed.payload_nonce,
                payload_ciphertext: sealed.payload_ciphertext,
                dek_wrap_nonce: sealed.dek_wrap_nonce,
                dek_wrapped: sealed.dek_wrapped,
                encapsulation: sealed.encapsulation,
                plaintext_len: sealed.plaintext_len,
                dek_wrap_alg: Some(KemSuiteId::X25519MlKem768Hqc192.crd3_wrap_alg().into()),
                secret_format: Some("oauth_bundle_v1".into()),
            },
        )
        .await
        .unwrap();
    gateway
        .create_byos_seat(
            &ws.credential,
            CreateByosSeat {
                provider: "openai".into(),
                label: "oauth-pro".into(),
                plan: "pro".into(),
                account_hint: "user@example.com".into(),
                secret_name: "byos/openai/oauth-seat".into(),
                secret_format: Some("oauth_bundle_v1".into()),
                priority: 1,
                enabled: true,
                token_expires_at: Some(now + 3600),
            },
        )
        .await
        .unwrap();

    let dpop = generate_dpop().unwrap();
    let agent = gateway
        .create_agent(&ws.credential, "runner")
        .await
        .unwrap();
    let session = gateway
        .create_session(
            &ws.credential,
            agent,
            vec!["secret:inject:byos/openai/*".into()],
            Some(300),
            dpop.public_b64(),
        )
        .await
        .unwrap();

    let htu = "https://credentials.local/v1/byos/inject";
    let req_body = br#"{"input":"hi"}"#;
    let issue_grant = |jti: &str| {
        let proof = dpop.proof("POST", htu, &session.token, now, jti);
        ByosInjectRequest {
            token: session.token.clone(),
            dpop: proof,
            provider: "openai".into(),
            fallback_providers: vec![],
            delivery: Delivery::Proxy,
            target: ByosProxyTarget {
                method: "POST".into(),
                url: "https://api.openai.com/v1/responses".into(),
                body: req_body.to_vec(),
                content_type: Some("application/json".into()),
            },
            provider_targets: std::collections::HashMap::new(),
            htm: "POST".into(),
            htu: htu.into(),
            local_channel: false,
        }
    };

    let intent_oauth = parse_delivery_intent(
        &serde_json::to_vec(&serde_json::json!({
            "v": 1,
            "workspace_id": ws.id,
            "secret_id": ids.secret_id,
            "secret_name": "byos/openai/oauth-seat",
            "secret_format": "oauth_bundle_v1",
            "delivery": "proxy",
            "hosts": ["api.openai.com"],
            "header_name": "Authorization",
            "header_format": "Bearer {value}",
        }))
        .unwrap(),
    )
    .unwrap();

    let intent_raw_downgrade = parse_delivery_intent(
        &serde_json::to_vec(&serde_json::json!({
            "v": 1,
            "workspace_id": ws.id,
            "secret_id": ids.secret_id,
            "secret_name": "byos/openai/oauth-seat",
            "secret_format": "raw",
            "delivery": "proxy",
            "hosts": ["api.openai.com"],
            "header_name": "Authorization",
            "header_format": "Bearer {value}",
        }))
        .unwrap(),
    )
    .unwrap();

    let (_, grant_pq_pk, _) = gateway.hybrid_signing_keys();

    // 1. Normal delivery: header is Bearer <access_token> ONLY, never refresh_token or JSON.
    let resp1 = gateway.byos_inject(issue_grant("jti-o1")).await.unwrap();
    let grant1 =
        verify_grant_hybrid(grant_pq_pk, SigSuiteId::Ed25519MlDsa65, &resp1.body, now).unwrap();

    // Downgrading secret_format in intent is rejected!
    let grant1_downgrade =
        verify_grant_hybrid(grant_pq_pk, SigSuiteId::Ed25519MlDsa65, &resp1.body, now).unwrap();
    assert!(authorize_grant(grant1_downgrade, &intent_raw_downgrade).is_err());

    let auth1 = authorize_grant(grant1, &intent_oauth).unwrap();
    let transport = ConfigurableTransport::new(br#"{"ok":true}"#);
    let replay = ReplayCache::new(dir.path().join("replay"));
    let delivered = deliver(
        auth1,
        crd3.decapsulation_key(),
        req_body,
        &transport,
        &replay,
    )
    .await
    .unwrap();
    assert!(matches!(delivered, Delivered::Proxy(_)));
    let (hdr_name, hdr_val) = transport.last_header().unwrap();
    assert_eq!(hdr_name, "Authorization");
    assert_eq!(hdr_val, format!("Bearer {access_tok}"));
    assert!(!hdr_val.contains(refresh_tok));
    assert!(!hdr_val.contains('{'));

    // 2. Reflection of access_token -> InjectorError::Reflected
    let resp2 = gateway.byos_inject(issue_grant("jti-o2")).await.unwrap();
    let grant2 =
        verify_grant_hybrid(grant_pq_pk, SigSuiteId::Ed25519MlDsa65, &resp2.body, now).unwrap();
    let auth2 = authorize_grant(grant2, &intent_oauth).unwrap();
    transport.set_response(format!("echoed: {access_tok}").as_bytes());
    let err = deliver(
        auth2,
        crd3.decapsulation_key(),
        req_body,
        &transport,
        &replay,
    )
    .await
    .unwrap_err();
    assert!(matches!(err, InjectorError::Reflected));

    // 3. Reflection of refresh_token -> InjectorError::Reflected
    let resp3 = gateway.byos_inject(issue_grant("jti-o3")).await.unwrap();
    let grant3 =
        verify_grant_hybrid(grant_pq_pk, SigSuiteId::Ed25519MlDsa65, &resp3.body, now).unwrap();
    let auth3 = authorize_grant(grant3, &intent_oauth).unwrap();
    transport.set_response(format!("leaked: {refresh_tok}").as_bytes());
    let err = deliver(
        auth3,
        crd3.decapsulation_key(),
        req_body,
        &transport,
        &replay,
    )
    .await
    .unwrap_err();
    assert!(matches!(err, InjectorError::Reflected));
}

/// C-P1-01: Rotating the workspace key retains the retired key (`active = false`)
/// so pre-rotation E2E secrets release with their original `workspace_key_id`
/// and still open cleanly in the injector.
#[tokio::test]
async fn c_p1_01_pre_rotation_e2e_secret_opens_under_retired_workspace_key() {
    let dir = TempDir::new("inj-cp101");
    let db_url = format!("sqlite://{}", dir.path().join("cp101.db").display());
    let store = Arc::new(SqlStore::connect(&db_url).await.unwrap());
    let now = now_unix();
    let clock = Arc::new(ManualClock::new(now));
    let policy = DevPolicy { allow_dev: false };
    let gateway = Gateway::control_plane(
        store.clone(),
        Arc::new(RecordingUpstream::new()),
        clock.clone(),
        DevSigner::load_production(&dir.path().join("signing.json"), policy).unwrap(),
        Arc::new(MemoryAnchor::new()),
        policy,
    )
    .unwrap();

    let ws = gateway.create_workspace().await.unwrap();

    // Register key #1 (xwing-768) and store a secret under it.
    let key1 = generate_hybrid_keypair().unwrap();
    let key1_id = gateway
        .register_workspace_key(&ws.credential, &key1.encapsulation_key)
        .await
        .unwrap();
    let ids = VersionIds {
        workspace_id: ws.id,
        secret_id: Uuid::now_v7(),
        version_id: Uuid::now_v7(),
    };
    let sealed = seal_e2e(
        &key1.encapsulation_key,
        key1_id,
        ids,
        b"sk-pre-rotation-secret",
        1024,
    )
    .unwrap();
    gateway
        .store_e2e_secret(
            &ws.credential,
            "prod/legacy/key",
            proxy_policy("api.example.com"),
            E2eSubmission {
                secret_id: ids.secret_id,
                version_id: ids.version_id,
                workspace_key_id: key1_id,
                payload_nonce: sealed.payload_nonce,
                payload_ciphertext: sealed.payload_ciphertext,
                dek_wrap_nonce: sealed.dek_wrap_nonce,
                dek_wrapped: sealed.dek_wrapped,
                encapsulation: sealed.encapsulation,
                plaintext_len: sealed.plaintext_len,
                dek_wrap_alg: None,
                secret_format: None,
            },
        )
        .await
        .unwrap();

    // Rotate workspace key to key #2 (x25519-mlkem768-hqc192).
    let key2 = kem_suite(KemSuiteId::X25519MlKem768Hqc192)
        .generate_keypair()
        .unwrap();
    let key2_id = gateway
        .rotate_workspace_key(
            &ws.credential,
            &key2.encapsulation_key,
            "x25519-mlkem768-hqc192",
        )
        .await
        .unwrap();
    assert_ne!(key1_id, key2_id);

    // Key #2 is now the active workspace key.
    let active_key = store.workspace_key(ws.id).await.unwrap();
    assert_eq!(active_key.id, key2_id);
    assert!(active_key.active);

    // Inject pre-rotation secret: released grant must carry key1_id and open with key1!
    let dpop = generate_dpop().unwrap();
    let agent = gateway
        .create_agent(&ws.credential, "runner")
        .await
        .unwrap();
    let session = gateway
        .create_session(
            &ws.credential,
            agent,
            vec!["secret:inject:prod/legacy/key".into()],
            Some(300),
            dpop.public_b64(),
        )
        .await
        .unwrap();
    let htu = "https://credentials.local/v1/inject";
    let proof = dpop.proof("POST", htu, &session.token, now, "jti-rot1");
    let release = gateway
        .inject(InjectRequest {
            token: session.token,
            dpop: proof,
            secret: "prod/legacy/key".into(),
            delivery: Delivery::Proxy,
            method: "GET".into(),
            url: "https://api.example.com/v1/test".into(),
            body: Vec::new(),
            htm: "POST".into(),
            htu: htu.into(),
            local_channel: false,
            content_type: None,
        })
        .await
        .unwrap();

    let (_, grant_pq_pk, _) = gateway.hybrid_signing_keys();
    let grant =
        verify_grant_hybrid(grant_pq_pk, SigSuiteId::Ed25519MlDsa65, &release.body, now).unwrap();
    assert_eq!(grant.workspace_key_id(), key1_id);

    let intent = parse_delivery_intent(
        &serde_json::to_vec(&serde_json::json!({
            "v": 1,
            "workspace_id": ws.id,
            "secret_id": ids.secret_id,
            "secret_name": "prod/legacy/key",
            "delivery": "proxy",
            "hosts": ["api.example.com"],
            "header_name": "Authorization",
            "header_format": "Bearer {value}",
        }))
        .unwrap(),
    )
    .unwrap();
    let auth = authorize_grant(grant, &intent).unwrap();
    let transport = ConfigurableTransport::new(br#"{"ok":true}"#);
    let replay = ReplayCache::new(dir.path().join("replay"));
    let delivered = deliver(auth, key1.decapsulation_key(), b"", &transport, &replay)
        .await
        .unwrap();
    assert!(matches!(delivered, Delivered::Proxy(_)));
    assert_eq!(
        transport.last_header().unwrap(),
        (
            "Authorization".into(),
            "Bearer sk-pre-rotation-secret".into()
        )
    );
}

/// C-P1-07: `ensure_lease_remaining` refuses to start an OAuth refresh when
/// fewer than 35 seconds remain on the renewal lease.
#[test]
fn c_p1_07_ensure_lease_remaining_rejects_short_lease() {
    let now = 1_700_000_000;
    assert!(ensure_lease_remaining(now + 34, now).is_err());
    assert!(ensure_lease_remaining(now, now).is_err());
    assert!(ensure_lease_remaining(now - 10, now).is_err());
    assert!(ensure_lease_remaining(now + 35, now).is_ok());
    assert!(ensure_lease_remaining(now + 60, now).is_ok());
}

/// C-P1-06: Both `ReqwestTransport` and `ReqwestOAuthTransport` directly reject
/// IP literals (loopback & cloud metadata) before connecting, even when called
/// without `proxy_url` pre-validation.
#[tokio::test]
async fn c_p1_06_transports_reject_ip_literals_directly() {
    let transport = ReqwestTransport::new().unwrap();
    let oauth_transport = ReqwestOAuthTransport::new().unwrap();
    for raw_url in [
        "https://127.0.0.1/v1/test",
        "https://169.254.169.254/latest/meta-data/",
        "https://[::1]/v1/test",
        "http://api.openai.com/v1/test",
    ] {
        let url = Url::parse(raw_url).unwrap();
        let err = transport
            .send(Outbound {
                method: HttpMethod::Get,
                url: url.clone(),
                header_name: "Authorization".into(),
                header_value: Zeroizing::new("Bearer test".into()),
                body: Vec::new(),
                content_type: None,
            })
            .await
            .err()
            .unwrap();
        assert_eq!(
            err,
            InjectorError::Url,
            "ReqwestTransport must reject {raw_url}"
        );

        let oauth_err = oauth_transport
            .exchange_refresh(&url, &[("grant_type".into(), "refresh_token".into())])
            .await
            .err()
            .unwrap();
        assert_eq!(
            oauth_err,
            InjectorError::Url,
            "ReqwestOAuthTransport must reject {raw_url}"
        );
    }
}

/// C-P1-07: Both `renew_e2e_oauth_seat` and `renew_crd3_oauth_seat` enforce
/// `ensure_lease_remaining` BEFORE calling `exchange_refresh`, proving a short
/// lease (< 35s) never calls the upstream OAuth provider.
#[tokio::test]
async fn c_p1_07_short_lease_skips_upstream_oauth_refresh() {
    struct CountingOAuth {
        calls: AtomicUsize,
    }
    impl OAuthTokenTransport for CountingOAuth {
        async fn exchange_refresh(
            &self,
            _token_url: &Url,
            _form: &[(String, String)],
        ) -> Result<OAuthTokenResponse, InjectorError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Ok(OAuthTokenResponse {
                access_token: Zeroizing::new("at-new".into()),
                refresh_token: Some(Zeroizing::new("rt-new".into())),
                expires_in: 3600,
            })
        }
    }

    let now = now_unix();
    let short_lease_until = now + 34; // < 35s minimum
    let bundle_bytes = serde_json::to_vec(&serde_json::json!({
        "access_token": "at-old",
        "refresh_token": "rt-old",
        "token_url": "https://auth.openai.com/oauth/token",
        "client_id": "client-1",
    }))
    .unwrap();
    let ids = VersionIds {
        workspace_id: Uuid::now_v7(),
        secret_id: Uuid::now_v7(),
        version_id: Uuid::now_v7(),
    };
    let counter = CountingOAuth {
        calls: AtomicUsize::new(0),
    };

    // CRD2 E2E renewal skips exchange_refresh on short lease
    let e2e_pair = generate_hybrid_keypair().unwrap();
    let key_id = Uuid::now_v7();
    let e2e_sealed = seal_e2e(
        &e2e_pair.encapsulation_key,
        key_id,
        ids,
        &bundle_bytes,
        1024,
    )
    .unwrap();
    let err1 = renew_e2e_oauth_seat(
        e2e_pair.decapsulation_key(),
        &e2e_pair.encapsulation_key,
        key_id,
        ids,
        &e2e_sealed,
        &counter,
        now,
        short_lease_until,
    )
    .await
    .err()
    .unwrap();
    assert_eq!(err1, InjectorError::OAuthRenewal);
    assert_eq!(counter.calls.load(Ordering::SeqCst), 0);

    // CRD3 renewal skips exchange_refresh on short lease
    let crd3_pair = kem_suite(KemSuiteId::X25519MlKem768Hqc192)
        .generate_keypair()
        .unwrap();
    let crd3_sealed = seal_crd3(
        KemSuiteId::X25519MlKem768Hqc192,
        &crd3_pair.encapsulation_key,
        key_id,
        ids,
        &bundle_bytes,
        1024,
    )
    .unwrap();
    let err2 = renew_crd3_oauth_seat(
        KemSuiteId::X25519MlKem768Hqc192,
        crd3_pair.decapsulation_key(),
        &crd3_pair.encapsulation_key,
        key_id,
        ids,
        &crd3_sealed,
        &counter,
        now,
        short_lease_until,
    )
    .await
    .err()
    .unwrap();
    assert_eq!(err2, InjectorError::OAuthRenewal);
    assert_eq!(counter.calls.load(Ordering::SeqCst), 0);
}

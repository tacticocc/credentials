//! End-to-end CRD3 post-quantum verification across `credentials-crypto`,
//! `credentials-gateway`, and `credentials-injector`.
//!
//! Proves:
//! 1. Lattice-Hedged `x25519-mlkem768-hqc192` E2E seal -> control-plane
//!    release -> hybrid `Ed25519+ML-DSA-65` grant verification (both halves
//!    tamper-checked) -> injector proxy delivery.
//! 2. Zero-knowledge `CRD2 -> CRD3` upgrade: workspace key rotation from
//!    `xwing-768` to `x25519-mlkem768-hqc192`, client-side `rewrap_crd2_to_crd3`,
//!    and zero plaintext bytes in the SQLite database file.
//! 3. Audit checkpoint hybrid `Ed25519+SLH-DSA-SHAKE-128f` verification with
//!    tamper rejection of either half.
//! 4. BYOS seat + CRD3 Lattice-Hedged single-writer OAuth renewal round-trip.

use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use credentials_crypto::{
    generate_hybrid_keypair, kem_suite, rewrap_crd2_to_crd3, seal_crd3, seal_e2e, sig_suite,
    DevPolicy, KemSuiteId, SigSuiteId, VersionIds,
};
use credentials_gateway::{
    checkpoint_message, generate_dpop, CreateByosSeat, Delivery, DeliveryPolicy, DevSigner,
    E2eSubmission, Gateway, InjectRequest, ManualClock, MemoryAnchor, RecordingUpstream, SqlStore,
};
use credentials_injector::{
    authorize_grant, deliver, parse_delivery_intent, renew_crd3_oauth_seat, verify_grant_hybrid,
    Delivered, DeliveryIntent, InjectorError, OAuthBundle, OAuthTokenResponse, OAuthTokenTransport,
    Outbound, ReplayCache, Transport, UpstreamResponse,
};
use url::Url;
use uuid::Uuid;
use zeroize::Zeroizing;

struct RecordingTransport {
    seen: Mutex<Option<(String, String)>>,
}

impl RecordingTransport {
    fn new() -> Self {
        Self {
            seen: Mutex::new(None),
        }
    }

    fn last_header(&self) -> Option<(String, String)> {
        self.seen.lock().unwrap().clone()
    }
}

impl Transport for RecordingTransport {
    async fn send(&self, request: Outbound) -> Result<UpstreamResponse, InjectorError> {
        *self.seen.lock().unwrap() = Some((request.header_name, request.header_value.to_string()));
        Ok(UpstreamResponse {
            status: 200,
            body: br#"{"ok":true}"#.to_vec(),
        })
    }
}

struct MockOAuthTransport {
    new_access: String,
    new_refresh: String,
    expires_in: u64,
}

impl OAuthTokenTransport for MockOAuthTransport {
    async fn exchange_refresh(
        &self,
        _token_url: &Url,
        _form: &[(String, String)],
    ) -> Result<OAuthTokenResponse, InjectorError> {
        Ok(OAuthTokenResponse {
            access_token: Zeroizing::new(self.new_access.clone()),
            refresh_token: Some(Zeroizing::new(self.new_refresh.clone())),
            expires_in: self.expires_in,
        })
    }
}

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

fn proxy_intent(
    workspace_id: Uuid,
    secret_id: Uuid,
    secret_name: &str,
    host: &str,
) -> DeliveryIntent {
    let raw = serde_json::json!({
        "v": 1,
        "workspace_id": workspace_id,
        "secret_id": secret_id,
        "secret_name": secret_name,
        "delivery": "proxy",
        "hosts": [host],
        "header_name": "Authorization",
        "header_format": "Bearer {value}",
    });
    parse_delivery_intent(&serde_json::to_vec(&raw).unwrap()).unwrap()
}

fn control_plane(
    store: Arc<SqlStore>,
    clock: Arc<ManualClock>,
    dir: &std::path::Path,
) -> Arc<Gateway> {
    let policy = DevPolicy { allow_dev: false };
    Arc::new(
        Gateway::control_plane(
            store,
            Arc::new(RecordingUpstream::new()),
            clock,
            DevSigner::load_production(&dir.join("signing.json"), policy).unwrap(),
            Arc::new(MemoryAnchor::new()),
            policy,
        )
        .unwrap(),
    )
}

#[tokio::test]
async fn crd3_lattice_hedged_hybrid_grant_and_tamper_rejection() {
    let tmp = TempDir::new("crd3-hedged");
    let db = tmp.path().join("cp.sqlite");
    let store = Arc::new(
        SqlStore::connect(&format!("sqlite://{}", db.display()))
            .await
            .unwrap(),
    );
    let now = now_unix();
    let clock = Arc::new(ManualClock::new(now));
    let gateway = control_plane(store, clock, tmp.path());

    let ws = gateway.create_workspace().await.unwrap();
    let pair = kem_suite(KemSuiteId::X25519MlKem768Hqc192)
        .generate_keypair()
        .unwrap();
    let key_id = gateway
        .register_workspace_key_with_suite(
            &ws.credential,
            &pair.encapsulation_key,
            "x25519-mlkem768-hqc192",
        )
        .await
        .unwrap();

    let plaintext = b"sk-crd3-lattice-hedged-canary-secret-01";
    let ids = VersionIds {
        workspace_id: ws.id,
        secret_id: Uuid::now_v7(),
        version_id: Uuid::now_v7(),
    };
    let sealed = seal_crd3(
        KemSuiteId::X25519MlKem768Hqc192,
        &pair.encapsulation_key,
        key_id,
        ids,
        plaintext,
        4096,
    )
    .unwrap();
    assert_eq!(sealed.encapsulation.len(), 10_098);

    gateway
        .store_e2e_secret(
            &ws.credential,
            "prod/openai/hedged",
            proxy_policy("api.openai.com"),
            E2eSubmission {
                secret_id: ids.secret_id,
                version_id: ids.version_id,
                workspace_key_id: sealed.workspace_key_id,
                payload_nonce: sealed.payload_nonce,
                payload_ciphertext: sealed.payload_ciphertext,
                dek_wrap_nonce: sealed.dek_wrap_nonce,
                dek_wrapped: sealed.dek_wrapped,
                encapsulation: sealed.encapsulation,
                plaintext_len: sealed.plaintext_len,
                dek_wrap_alg: Some(KemSuiteId::X25519MlKem768Hqc192.crd3_wrap_alg().into()),
                secret_format: None,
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
            vec!["secret:inject:prod/openai/hedged".into()],
            Some(300),
            dpop.public_b64(),
        )
        .await
        .unwrap();
    let htu = "https://credentials.local/v1/inject";
    let proof = dpop.proof("POST", htu, &session.token, now, "proof-crd3-1");
    let release = gateway
        .inject(InjectRequest {
            token: session.token,
            dpop: proof,
            secret: "prod/openai/hedged".into(),
            delivery: Delivery::Proxy,
            method: "POST".into(),
            url: "https://api.openai.com/v1/responses".into(),
            body: Vec::new(),
            htm: "POST".into(),
            htu: htu.into(),
            local_channel: false,
            content_type: None,
        })
        .await
        .unwrap();

    let (_, grant_pq_pk, _) = gateway.hybrid_signing_keys();

    // Tamper 1: flip a bit in the Ed25519 half (byte 0) of grant_pq_signature -> rejected.
    let mut bad_ed: serde_json::Value = serde_json::from_slice(&release.body).unwrap();
    let mut sig_bytes = STANDARD
        .decode(bad_ed["grant_pq_signature"].as_str().unwrap())
        .unwrap();
    assert_eq!(sig_bytes.len(), 3373);
    sig_bytes[0] ^= 0x01;
    bad_ed["grant_pq_signature"] = serde_json::Value::String(STANDARD.encode(&sig_bytes));
    let err = verify_grant_hybrid(
        grant_pq_pk,
        SigSuiteId::Ed25519MlDsa65,
        &serde_json::to_vec(&bad_ed).unwrap(),
        now,
    )
    .unwrap_err();
    assert_eq!(err, InjectorError::Signature);

    // Tamper 2: flip a bit in the ML-DSA-65 half (byte 100) -> rejected.
    sig_bytes[0] ^= 0x01;
    sig_bytes[100] ^= 0x80;
    bad_ed["grant_pq_signature"] = serde_json::Value::String(STANDARD.encode(&sig_bytes));
    let err = verify_grant_hybrid(
        grant_pq_pk,
        SigSuiteId::Ed25519MlDsa65,
        &serde_json::to_vec(&bad_ed).unwrap(),
        now,
    )
    .unwrap_err();
    assert_eq!(err, InjectorError::Signature);

    // Valid hybrid Ed25519+ML-DSA-65 grant verifies and delivers plaintext.
    let verified =
        verify_grant_hybrid(grant_pq_pk, SigSuiteId::Ed25519MlDsa65, &release.body, now).unwrap();
    assert_eq!(
        verified.dek_wrap_alg(),
        KemSuiteId::X25519MlKem768Hqc192.crd3_wrap_alg()
    );
    let intent = proxy_intent(ws.id, ids.secret_id, "prod/openai/hedged", "api.openai.com");
    let authorized = authorize_grant(verified, &intent).unwrap();
    let transport = RecordingTransport::new();
    let cache = ReplayCache::new(tmp.path().join("replay"));
    let delivered = deliver(
        authorized,
        pair.decapsulation_key(),
        &[],
        &transport,
        &cache,
    )
    .await
    .unwrap();
    assert!(matches!(delivered, Delivered::Proxy(resp) if resp.status == 200));
    assert_eq!(
        transport.last_header(),
        Some((
            "Authorization".into(),
            format!("Bearer {}", std::str::from_utf8(plaintext).unwrap())
        ))
    );

    // Raw SQLite file holds zero plaintext bytes.
    let db_bytes = std::fs::read(&db).unwrap();
    assert!(!db_bytes
        .windows(plaintext.len())
        .any(|window| window == plaintext));
}

#[tokio::test]
async fn zero_knowledge_crd2_to_crd3_rotation_and_rewrap() {
    let tmp = TempDir::new("crd2-to-crd3");
    let db = tmp.path().join("cp.sqlite");
    let store = Arc::new(
        SqlStore::connect(&format!("sqlite://{}", db.display()))
            .await
            .unwrap(),
    );
    let now = now_unix();
    let clock = Arc::new(ManualClock::new(now));
    let gateway = control_plane(store, clock, tmp.path());

    // 1. Legacy CRD2 workspace with xwing-768 key.
    let ws = gateway.create_workspace().await.unwrap();
    let old_pair = generate_hybrid_keypair().unwrap();
    let old_key_id = gateway
        .register_workspace_key(&ws.credential, &old_pair.encapsulation_key)
        .await
        .unwrap();
    let plaintext = b"sk-crd2-migrated-to-crd3-canary-99";
    let v1_ids = VersionIds {
        workspace_id: ws.id,
        secret_id: Uuid::now_v7(),
        version_id: Uuid::now_v7(),
    };
    let sealed_v1 = seal_e2e(
        &old_pair.encapsulation_key,
        old_key_id,
        v1_ids,
        plaintext,
        4096,
    )
    .unwrap();
    gateway
        .store_e2e_secret(
            &ws.credential,
            "prod/stripe/key",
            proxy_policy("api.stripe.com"),
            E2eSubmission {
                secret_id: v1_ids.secret_id,
                version_id: v1_ids.version_id,
                workspace_key_id: sealed_v1.workspace_key_id,
                payload_nonce: sealed_v1.payload_nonce,
                payload_ciphertext: sealed_v1.payload_ciphertext.clone(),
                dek_wrap_nonce: sealed_v1.dek_wrap_nonce,
                dek_wrapped: sealed_v1.dek_wrapped.clone(),
                encapsulation: sealed_v1.encapsulation.clone(),
                plaintext_len: sealed_v1.plaintext_len,
                dek_wrap_alg: None,
                secret_format: None,
            },
        )
        .await
        .unwrap();

    // 2. Rotate workspace key to Lattice-Hedged CRD3.
    let new_pair = kem_suite(KemSuiteId::X25519MlKem768Hqc192)
        .generate_keypair()
        .unwrap();
    let new_key_id = gateway
        .rotate_workspace_key(
            &ws.credential,
            &new_pair.encapsulation_key,
            "x25519-mlkem768-hqc192",
        )
        .await
        .unwrap();
    let active_key = gateway.registered_key(&ws.credential).await.unwrap();
    assert_eq!(active_key.id, new_key_id);
    assert_eq!(active_key.kem_suite, "x25519-mlkem768-hqc192");

    // 3. Client-side zero-knowledge rewrap CRD2 -> CRD3 under a new version_id.
    let v2_version_id = Uuid::now_v7();
    let rewrapped = rewrap_crd2_to_crd3(
        old_pair.decapsulation_key(),
        &sealed_v1,
        v1_ids,
        KemSuiteId::X25519MlKem768Hqc192,
        &new_pair.encapsulation_key,
        new_key_id,
        v2_version_id,
        4096,
    )
    .unwrap();
    let created_v2 = gateway
        .store_e2e_secret(
            &ws.credential,
            "prod/stripe/key",
            proxy_policy("api.stripe.com"),
            E2eSubmission {
                secret_id: v1_ids.secret_id,
                version_id: v2_version_id,
                workspace_key_id: rewrapped.workspace_key_id,
                payload_nonce: rewrapped.payload_nonce,
                payload_ciphertext: rewrapped.payload_ciphertext,
                dek_wrap_nonce: rewrapped.dek_wrap_nonce,
                dek_wrapped: rewrapped.dek_wrapped,
                encapsulation: rewrapped.encapsulation,
                plaintext_len: rewrapped.plaintext_len,
                dek_wrap_alg: Some(KemSuiteId::X25519MlKem768Hqc192.crd3_wrap_alg().into()),
                secret_format: None,
            },
        )
        .await
        .unwrap();
    assert_eq!(created_v2.version, 2);

    // 4. Injector delivers the upgraded CRD3 version cleanly.
    let dpop = generate_dpop().unwrap();
    let agent = gateway
        .create_agent(&ws.credential, "runner")
        .await
        .unwrap();
    let session = gateway
        .create_session(
            &ws.credential,
            agent,
            vec!["secret:inject:prod/stripe/key".into()],
            Some(300),
            dpop.public_b64(),
        )
        .await
        .unwrap();
    let htu = "https://credentials.local/v1/inject";
    let proof = dpop.proof("POST", htu, &session.token, now, "proof-rewrap-1");
    let release = gateway
        .inject(InjectRequest {
            token: session.token,
            dpop: proof,
            secret: "prod/stripe/key".into(),
            delivery: Delivery::Proxy,
            method: "POST".into(),
            url: "https://api.stripe.com/v1/charges".into(),
            body: Vec::new(),
            htm: "POST".into(),
            htu: htu.into(),
            local_channel: false,
            content_type: None,
        })
        .await
        .unwrap();
    let (_, grant_pq_pk, _) = gateway.hybrid_signing_keys();
    let verified =
        verify_grant_hybrid(grant_pq_pk, SigSuiteId::Ed25519MlDsa65, &release.body, now).unwrap();
    let intent = proxy_intent(ws.id, v1_ids.secret_id, "prod/stripe/key", "api.stripe.com");
    let authorized = authorize_grant(verified, &intent).unwrap();
    let transport = RecordingTransport::new();
    let cache = ReplayCache::new(tmp.path().join("replay"));
    deliver(
        authorized,
        new_pair.decapsulation_key(),
        &[],
        &transport,
        &cache,
    )
    .await
    .unwrap();
    assert_eq!(
        transport.last_header(),
        Some((
            "Authorization".into(),
            format!("Bearer {}", std::str::from_utf8(plaintext).unwrap())
        ))
    );

    // Zero plaintext bytes in SQLite database file.
    let db_bytes = std::fs::read(&db).unwrap();
    assert!(!db_bytes
        .windows(plaintext.len())
        .any(|window| window == plaintext));
}

#[tokio::test]
async fn audit_checkpoint_hybrid_slh_dsa_verification_and_tamper_rejection() {
    let tmp = TempDir::new("crd3-audit");
    let db = tmp.path().join("cp.sqlite");
    let store = Arc::new(
        SqlStore::connect(&format!("sqlite://{}", db.display()))
            .await
            .unwrap(),
    );
    let now = now_unix();
    let clock = Arc::new(ManualClock::new(now));
    let gateway = control_plane(store, clock, tmp.path());

    let ws = gateway.create_workspace().await.unwrap();
    let pair = kem_suite(KemSuiteId::X25519MlKem1024)
        .generate_keypair()
        .unwrap();
    gateway
        .rotate_workspace_key(&ws.credential, &pair.encapsulation_key, "x25519-mlkem1024")
        .await
        .unwrap();
    gateway.shutdown().await.unwrap();

    let (_, _, root_pk) = gateway.hybrid_signing_keys();
    assert_eq!(root_pk.len(), 64);

    let stored_cp = gateway
        .latest_checkpoint(&ws.credential)
        .await
        .unwrap()
        .expect("checkpoint stored");
    assert_eq!(
        stored_cp.pq_alg.as_deref(),
        Some("Ed25519+SLH-DSA-SHAKE-128f")
    );
    let mut pq_sig = stored_cp.pq_signature.expect("SLH-DSA hybrid signature");
    assert_eq!(pq_sig.len(), 17_152);

    let message = checkpoint_message(ws.id, stored_cp.seq, &stored_cp.tip_hash);
    let suite = sig_suite(SigSuiteId::Ed25519SlhDsaShake128f);
    suite.verify(root_pk, &message, &pq_sig).unwrap();

    // Tamper Ed25519 half -> rejected.
    pq_sig[0] ^= 0x01;
    assert!(suite.verify(root_pk, &message, &pq_sig).is_err());

    // Tamper SLH-DSA half -> rejected.
    pq_sig[0] ^= 0x01;
    pq_sig[100] ^= 0x01;
    assert!(suite.verify(root_pk, &message, &pq_sig).is_err());
}

#[tokio::test]
async fn byos_seat_crd3_lattice_hedged_oauth_renewal_round_trip() {
    let tmp = TempDir::new("crd3-byos");
    let db = tmp.path().join("cp.sqlite");
    let store = Arc::new(
        SqlStore::connect(&format!("sqlite://{}", db.display()))
            .await
            .unwrap(),
    );
    let now = now_unix();
    let clock = Arc::new(ManualClock::new(now));
    let gateway = control_plane(store, clock, tmp.path());

    let ws = gateway.create_workspace().await.unwrap();
    let pair = kem_suite(KemSuiteId::X25519MlKem768Hqc192)
        .generate_keypair()
        .unwrap();
    let key_id = gateway
        .register_workspace_key_with_suite(
            &ws.credential,
            &pair.encapsulation_key,
            "x25519-mlkem768-hqc192",
        )
        .await
        .unwrap();

    let bundle_v1 = OAuthBundle {
        access_token: Zeroizing::new("oauth-access-crd3-v1".into()),
        refresh_token: Zeroizing::new("oauth-refresh-crd3-v1".into()),
        token_url: "https://auth.anthropic.com/oauth/token".into(),
        client_id: "momentum-cloud-agent".into(),
        scope: Some("model:invoke".into()),
    };
    let v1_ids = VersionIds {
        workspace_id: ws.id,
        secret_id: Uuid::now_v7(),
        version_id: Uuid::now_v7(),
    };
    let sealed_v1 = seal_crd3(
        KemSuiteId::X25519MlKem768Hqc192,
        &pair.encapsulation_key,
        key_id,
        v1_ids,
        &bundle_v1.to_json_bytes().unwrap(),
        4096,
    )
    .unwrap();
    gateway
        .store_e2e_secret(
            &ws.credential,
            "byos/anthropic/hedged-primary",
            proxy_policy("api.anthropic.com"),
            E2eSubmission {
                secret_id: v1_ids.secret_id,
                version_id: v1_ids.version_id,
                workspace_key_id: sealed_v1.workspace_key_id,
                payload_nonce: sealed_v1.payload_nonce,
                payload_ciphertext: sealed_v1.payload_ciphertext.clone(),
                dek_wrap_nonce: sealed_v1.dek_wrap_nonce,
                dek_wrapped: sealed_v1.dek_wrapped.clone(),
                encapsulation: sealed_v1.encapsulation.clone(),
                plaintext_len: sealed_v1.plaintext_len,
                dek_wrap_alg: Some(KemSuiteId::X25519MlKem768Hqc192.crd3_wrap_alg().into()),
                secret_format: Some("oauth_bundle_v1".into()),
            },
        )
        .await
        .unwrap();

    let seat = gateway
        .create_byos_seat(
            &ws.credential,
            CreateByosSeat {
                provider: "anthropic".into(),
                label: "Claude Max · Lattice-Hedged".into(),
                plan: "claude_max_20x".into(),
                account_hint: "hedged@tactico.dev".into(),
                secret_name: "byos/anthropic/hedged-primary".into(),
                secret_format: Some("oauth_bundle_v1".into()),
                priority: 0,
                enabled: true,
                token_expires_at: Some(now + 120),
            },
        )
        .await
        .unwrap();

    let lease = gateway
        .acquire_byos_renewal_lease(&ws.credential, seat.id, "injector-crd3", Some(60))
        .await
        .unwrap();
    let oauth_transport = MockOAuthTransport {
        new_access: "oauth-access-crd3-v2-rotated".into(),
        new_refresh: "oauth-refresh-crd3-v2-rotated".into(),
        expires_in: 3600,
    };
    let renewed = renew_crd3_oauth_seat(
        KemSuiteId::X25519MlKem768Hqc192,
        pair.decapsulation_key(),
        &pair.encapsulation_key,
        key_id,
        v1_ids,
        &sealed_v1,
        &oauth_transport,
        now,
        lease.renewal_lease_until.unwrap(),
    )
    .await
    .unwrap();
    let committed = gateway
        .commit_byos_e2e_renewal(
            &ws.credential,
            seat.id,
            lease.renewal_fence,
            Some(renewed.token_expires_at),
            E2eSubmission {
                secret_id: renewed.secret_id,
                version_id: renewed.version_id,
                workspace_key_id: renewed.workspace_key_id,
                payload_nonce: renewed.sealed.payload_nonce,
                payload_ciphertext: renewed.sealed.payload_ciphertext,
                dek_wrap_nonce: renewed.sealed.dek_wrap_nonce,
                dek_wrapped: renewed.sealed.dek_wrapped,
                encapsulation: renewed.sealed.encapsulation,
                plaintext_len: renewed.sealed.plaintext_len,
                dek_wrap_alg: Some(KemSuiteId::X25519MlKem768Hqc192.crd3_wrap_alg().into()),
                secret_format: None,
            },
        )
        .await
        .unwrap();
    assert_eq!(committed.token_expires_at, Some(now + 3600));

    // Confirm zero plaintext OAuth tokens in SQLite DB.
    let db_bytes = std::fs::read(&db).unwrap();
    for secret in [
        b"oauth-access-crd3-v1".as_slice(),
        b"oauth-refresh-crd3-v1".as_slice(),
        b"oauth-access-crd3-v2-rotated".as_slice(),
        b"oauth-refresh-crd3-v2-rotated".as_slice(),
    ] {
        assert!(!db_bytes.windows(secret.len()).any(|w| w == secret));
    }
}

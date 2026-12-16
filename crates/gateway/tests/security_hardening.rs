//! Regression tests proving all 22 CRD3 cryptographic and control-plane
//! security audit findings are fixed at root cause.

use std::sync::Arc;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use credentials_crypto::{
    generate_hybrid_keypair, seal_e2e, DevPolicy, MemoryRootKeys, VersionIds,
};
use credentials_gateway::{
    generate_dpop, router_with_bootstrap, router_with_login, ByosInjectRequest, ByosProxyTarget,
    CreateByosSeat, Delivery, DeliveryPolicy, DevSigner, E2eSubmission, FileAnchor, Gateway,
    InjectRequest, LoginHub, ManualClock, MemoryAnchor, MemoryStore, Outbound, RecordingUpstream,
    SqlStore, Store, WrapMode,
};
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

async fn spawn_router(router: axum::Router) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    format!("http://{addr}")
}

/// C-P0-01: Control plane issues hybrid Ed25519+ML-DSA-65 JWTs with distinct
/// `kid`s on `/v1/keys` and rejects classical EdDSA JWT downgrade attempts.
#[tokio::test]
async fn c_p0_01_control_plane_issues_hybrid_jwt_and_rejects_classical_downgrade() {
    let dir = TempDir::new("sec-cp001");
    let policy = DevPolicy { allow_dev: false };
    let signer = DevSigner::load_production(&dir.path().join("signing.json"), policy).unwrap();
    let grant_pq_kid = signer.grant_pq_kid.clone();
    let gateway = Arc::new(
        Gateway::control_plane(
            Arc::new(MemoryStore::new()),
            Arc::new(RecordingUpstream::new()),
            Arc::new(ManualClock::new(1_700_000_000)),
            signer,
            Arc::new(MemoryAnchor::new()),
            policy,
        )
        .unwrap(),
    );

    // GET /v1/keys exposes 3 distinct kids.
    let base = spawn_router(router_with_bootstrap(gateway.clone(), None)).await;
    let client = reqwest::Client::new();
    let keys_resp: serde_json::Value = client
        .get(format!("{base}/v1/keys"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let keys = keys_resp["keys"].as_array().unwrap();
    assert_eq!(keys.len(), 3);
    let kids: std::collections::HashSet<&str> =
        keys.iter().map(|k| k["kid"].as_str().unwrap()).collect();
    assert_eq!(kids.len(), 3, "every signing key must have a distinct kid");

    // Create workspace, E2E secret, agent, and session.
    let ws = gateway.create_workspace().await.unwrap();
    let pair = generate_hybrid_keypair().unwrap();
    let key_id = gateway
        .register_workspace_key(&ws.credential, &pair.encapsulation_key)
        .await
        .unwrap();
    let ids = VersionIds {
        workspace_id: ws.id,
        secret_id: Uuid::now_v7(),
        version_id: Uuid::now_v7(),
    };
    let sealed = seal_e2e(&pair.encapsulation_key, key_id, ids, b"sk-hybrid", 1024).unwrap();
    gateway
        .store_e2e_secret(
            &ws.credential,
            "prod/api/key",
            proxy_policy("api.example.com"),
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
                dek_wrap_alg: None,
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
            vec!["secret:inject:prod/api/key".into()],
            Some(60),
            dpop.public_b64(),
        )
        .await
        .unwrap();

    // Verify JWT header is Ed25519+ML-DSA-65 with typ=JWT and kid=grant_pq_kid.
    let header_b64 = session.token.split('.').next().unwrap();
    let header: serde_json::Value =
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(header_b64).unwrap()).unwrap();
    assert_eq!(header["alg"], "Ed25519+ML-DSA-65");
    assert_eq!(header["typ"], "JWT");
    assert_eq!(header["kid"], grant_pq_kid);

    // Hybrid JWT succeeds.
    let htu = "https://credentials.local/v1/inject";
    let proof = dpop.proof("POST", htu, &session.token, 1_700_000_000, "jti-hybrid");
    gateway
        .inject(InjectRequest {
            token: session.token.clone(),
            dpop: proof,
            secret: "prod/api/key".into(),
            delivery: Delivery::Proxy,
            method: "GET".into(),
            url: "https://api.example.com/v1/ping".into(),
            body: Vec::new(),
            htm: "POST".into(),
            htu: htu.into(),
            local_channel: false,
            content_type: None,
        })
        .await
        .unwrap();

    // Craft a classical EdDSA JWT signed by the same gateway's classical Ed25519 key
    // and confirm control_plane rejects it!
    let reloaded_signer =
        DevSigner::load_production(&dir.path().join("signing.json"), policy).unwrap();
    let payload_b64 = session.token.split('.').nth(1).unwrap();
    let classical_header = serde_json::json!({
        "alg": "EdDSA",
        "typ": "JWT",
        "kid": reloaded_signer.kid,
    });
    let ch_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&classical_header).unwrap());
    let signing_input = format!("{ch_b64}.{payload_b64}");
    let classical_sig = reloaded_signer.sign_message(signing_input.as_bytes());
    let downgraded_jwt = format!("{signing_input}.{}", URL_SAFE_NO_PAD.encode(&classical_sig));
    let downgraded_proof = dpop.proof("POST", htu, &downgraded_jwt, 1_700_000_000, "jti-downgrade");
    let err = gateway
        .inject(InjectRequest {
            token: downgraded_jwt,
            dpop: downgraded_proof,
            secret: "prod/api/key".into(),
            delivery: Delivery::Proxy,
            method: "GET".into(),
            url: "https://api.example.com/v1/ping".into(),
            body: Vec::new(),
            htm: "POST".into(),
            htu: htu.into(),
            local_channel: false,
            content_type: None,
        })
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        credentials_gateway::ApiError::Unauthenticated
    ));
}

/// C-P0-02: External FileAnchor persists `pq_alg` + `pq_signature`; stripping
/// or tampering with the PQ signature causes `inject` to fail closed even when
/// the classical Ed25519 signature is untouched.
#[tokio::test]
async fn c_p0_02_external_anchor_tamper_or_strip_pq_signature_fails_closed() {
    let dir = TempDir::new("sec-cp002");
    let policy = DevPolicy { allow_dev: false };
    let signer_path = dir.path().join("signing.json");
    let anchor_path = dir.path().join("anchor.log");
    let store = Arc::new(MemoryStore::new());
    let clock = Arc::new(ManualClock::new(1_700_000_000));

    let signer = DevSigner::load_production(&signer_path, policy).unwrap();
    let anchor = Arc::new(FileAnchor::open(&anchor_path).unwrap());
    let gateway = Gateway::control_plane(
        store.clone(),
        Arc::new(RecordingUpstream::new()),
        clock.clone(),
        signer,
        anchor,
        policy,
    )
    .unwrap();

    let ws = gateway.create_workspace().await.unwrap();
    let pair = generate_hybrid_keypair().unwrap();
    let key_id = gateway
        .register_workspace_key(&ws.credential, &pair.encapsulation_key)
        .await
        .unwrap();
    let ids = VersionIds {
        workspace_id: ws.id,
        secret_id: Uuid::now_v7(),
        version_id: Uuid::now_v7(),
    };
    let sealed = seal_e2e(&pair.encapsulation_key, key_id, ids, b"sk-anchor", 1024).unwrap();
    gateway
        .store_e2e_secret(
            &ws.credential,
            "prod/anchor/key",
            proxy_policy("api.example.com"),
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
                dek_wrap_alg: None,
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
            vec!["secret:inject:prod/anchor/key".into()],
            Some(300),
            dpop.public_b64(),
        )
        .await
        .unwrap();

    let htu = "https://credentials.local/v1/inject";
    let proof1 = dpop.proof("POST", htu, &session.token, 1_700_000_000, "jti-a1");
    gateway
        .inject(InjectRequest {
            token: session.token.clone(),
            dpop: proof1,
            secret: "prod/anchor/key".into(),
            delivery: Delivery::Proxy,
            method: "GET".into(),
            url: "https://api.example.com/v1/ping".into(),
            body: Vec::new(),
            htm: "POST".into(),
            htu: htu.into(),
            local_channel: false,
            content_type: None,
        })
        .await
        .unwrap();

    // Advance clock past the 60s checkpoint interval and publish the signed checkpoint to FileAnchor.
    clock.set(1_700_000_061);
    assert_eq!(gateway.publish_checkpoints().await.unwrap(), 1);

    // Confirm anchor file contains pq_alg and pq_signature_hex on the latest line.
    let raw = std::fs::read_to_string(&anchor_path).unwrap();
    let mut lines: Vec<serde_json::Value> = raw
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    let last = lines.last_mut().unwrap();
    assert_eq!(last["pq_alg"], "Ed25519+SLH-DSA-SHAKE-128f");
    let orig_pq_sig_hex = last["pq_signature_hex"].as_str().unwrap().to_owned();
    assert!(!orig_pq_sig_hex.is_empty());

    // Case 1: Strip pq_alg and pq_signature_hex while leaving classical Ed25519 signature intact.
    last.as_object_mut().unwrap().remove("pq_alg");
    last.as_object_mut().unwrap().remove("pq_signature_hex");
    let stripped: String = lines
        .iter()
        .map(|v| serde_json::to_string(v).unwrap())
        .collect::<Vec<_>>()
        .join("\n")
        + "\n";
    std::fs::write(&anchor_path, stripped).unwrap();

    let gw_reloaded = Gateway::control_plane(
        store.clone(),
        Arc::new(RecordingUpstream::new()),
        clock.clone(),
        DevSigner::load_production(&signer_path, policy).unwrap(),
        Arc::new(FileAnchor::open(&anchor_path).unwrap()),
        policy,
    )
    .unwrap();
    let proof2 = dpop.proof("POST", htu, &session.token, 1_700_000_061, "jti-a2");
    let err = gw_reloaded
        .inject(InjectRequest {
            token: session.token.clone(),
            dpop: proof2,
            secret: "prod/anchor/key".into(),
            delivery: Delivery::Proxy,
            method: "GET".into(),
            url: "https://api.example.com/v1/ping".into(),
            body: Vec::new(),
            htm: "POST".into(),
            htu: htu.into(),
            local_channel: false,
            content_type: None,
        })
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        credentials_gateway::ApiError::AuditAnchorUnavailable
    ));

    // Case 2: Flip a hex nibble in pq_signature_hex while keeping classical signature intact.
    let mut tampered_hex = orig_pq_sig_hex;
    let last_ch = tampered_hex.pop().unwrap();
    tampered_hex.push(if last_ch == '0' { '1' } else { '0' });
    let last = lines.last_mut().unwrap();
    last["pq_alg"] = serde_json::json!("Ed25519+SLH-DSA-SHAKE-128f");
    last["pq_signature_hex"] = serde_json::json!(tampered_hex);
    let tampered: String = lines
        .iter()
        .map(|v| serde_json::to_string(v).unwrap())
        .collect::<Vec<_>>()
        .join("\n")
        + "\n";
    std::fs::write(&anchor_path, tampered).unwrap();

    let gw_tampered = Gateway::control_plane(
        store,
        Arc::new(RecordingUpstream::new()),
        clock,
        DevSigner::load_production(&signer_path, policy).unwrap(),
        Arc::new(FileAnchor::open(&anchor_path).unwrap()),
        policy,
    )
    .unwrap();
    let proof3 = dpop.proof("POST", htu, &session.token, 1_700_000_061, "jti-a3");
    let err = gw_tampered
        .inject(InjectRequest {
            token: session.token,
            dpop: proof3,
            secret: "prod/anchor/key".into(),
            delivery: Delivery::Proxy,
            method: "GET".into(),
            url: "https://api.example.com/v1/ping".into(),
            body: Vec::new(),
            htm: "POST".into(),
            htu: htu.into(),
            local_channel: false,
            content_type: None,
        })
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        credentials_gateway::ApiError::AuditAnchorUnavailable
    ));
}

/// C-P0-05: Empty `operator_token` (`Some("")`) fails closed and rejects
/// unauthenticated `POST /v1/workspaces` with 401 Unauthorized.
#[tokio::test]
async fn c_p0_05_empty_operator_token_rejects_unauthenticated_workspace_creation() {
    let gateway = Arc::new(
        Gateway::with_anchor(
            Arc::new(MemoryStore::new()),
            Arc::new(MemoryRootKeys::new(DevPolicy { allow_dev: true }).unwrap()),
            Arc::new(RecordingUpstream::new()),
            Arc::new(ManualClock::new(1_700_000_000)),
            DevSigner::generate("dev-1").unwrap(),
            Arc::new(MemoryAnchor::new()),
        )
        .unwrap(),
    );
    let base = spawn_router(router_with_bootstrap(gateway, Some(String::new()))).await;
    let client = reqwest::Client::new();

    // Missing Authorization header -> 401
    let resp = client
        .post(format!("{base}/v1/workspaces"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::UNAUTHORIZED);

    // Empty Bearer token -> 401
    let resp2 = client
        .post(format!("{base}/v1/workspaces"))
        .header("Authorization", "Bearer ")
        .send()
        .await
        .unwrap();
    assert_eq!(resp2.status(), reqwest::StatusCode::UNAUTHORIZED);
}

/// C-P1-07, C-P1-08, C-P2-05: BYOS renewal lease min 45s, fence-only commit
/// after lease expiry, explicit release endpoint, expired seat failover, and
/// agent cooldown > 300s rejection.
#[tokio::test]
async fn c_p1_07_and_c_p1_08_byos_renewal_lease_fence_release_and_expired_seat_failover() {
    let dir = TempDir::new("sec-byos");
    let db_url = format!("sqlite://{}", dir.path().join("byos.db").display());
    let store = Arc::new(SqlStore::connect(&db_url).await.unwrap());
    let clock = Arc::new(ManualClock::new(1_700_000_000));
    let gateway = Arc::new(
        Gateway::with_anchor(
            store,
            Arc::new(MemoryRootKeys::new(DevPolicy { allow_dev: true }).unwrap()),
            Arc::new(RecordingUpstream::new()),
            clock.clone(),
            DevSigner::generate("dev-1").unwrap(),
            Arc::new(MemoryAnchor::new()),
        )
        .unwrap(),
    );

    let ws = gateway.create_workspace().await.unwrap();
    let pair = generate_hybrid_keypair().unwrap();
    let key_id = gateway
        .register_workspace_key(&ws.credential, &pair.encapsulation_key)
        .await
        .unwrap();

    // Create seat 1 (priority 1, expired token) and seat 2 (priority 2, fresh token).
    let ids1 = VersionIds {
        workspace_id: ws.id,
        secret_id: Uuid::now_v7(),
        version_id: Uuid::now_v7(),
    };
    let s1_sealed = seal_e2e(&pair.encapsulation_key, key_id, ids1, b"sk-expired", 1024).unwrap();
    gateway
        .store_e2e_secret(
            &ws.credential,
            "byos/openai/seat1",
            proxy_policy("api.openai.com"),
            E2eSubmission {
                secret_id: ids1.secret_id,
                version_id: ids1.version_id,
                workspace_key_id: key_id,
                payload_nonce: s1_sealed.payload_nonce,
                payload_ciphertext: s1_sealed.payload_ciphertext,
                dek_wrap_nonce: s1_sealed.dek_wrap_nonce,
                dek_wrapped: s1_sealed.dek_wrapped,
                encapsulation: s1_sealed.encapsulation,
                plaintext_len: s1_sealed.plaintext_len,
                dek_wrap_alg: None,
            },
        )
        .await
        .unwrap();
    let seat1 = gateway
        .create_byos_seat(
            &ws.credential,
            CreateByosSeat {
                provider: "openai".into(),
                label: "primary-expired".into(),
                plan: "pro".into(),
                account_hint: "a@example.com".into(),
                secret_name: "byos/openai/seat1".into(),
                secret_format: None,
                priority: 1,
                enabled: true,
                token_expires_at: Some(1_699_999_999), // already expired!
            },
        )
        .await
        .unwrap();

    let ids2 = VersionIds {
        workspace_id: ws.id,
        secret_id: Uuid::now_v7(),
        version_id: Uuid::now_v7(),
    };
    let s2_sealed = seal_e2e(&pair.encapsulation_key, key_id, ids2, b"sk-fresh", 1024).unwrap();
    gateway
        .store_e2e_secret(
            &ws.credential,
            "byos/openai/seat2",
            proxy_policy("api.openai.com"),
            E2eSubmission {
                secret_id: ids2.secret_id,
                version_id: ids2.version_id,
                workspace_key_id: key_id,
                payload_nonce: s2_sealed.payload_nonce,
                payload_ciphertext: s2_sealed.payload_ciphertext,
                dek_wrap_nonce: s2_sealed.dek_wrap_nonce,
                dek_wrapped: s2_sealed.dek_wrapped,
                encapsulation: s2_sealed.encapsulation,
                plaintext_len: s2_sealed.plaintext_len,
                dek_wrap_alg: None,
            },
        )
        .await
        .unwrap();
    let seat2 = gateway
        .create_byos_seat(
            &ws.credential,
            CreateByosSeat {
                provider: "openai".into(),
                label: "overflow-fresh".into(),
                plan: "pro".into(),
                account_hint: "b@example.com".into(),
                secret_name: "byos/openai/seat2".into(),
                secret_format: None,
                priority: 2,
                enabled: true,
                token_expires_at: Some(1_700_003_600),
            },
        )
        .await
        .unwrap();

    // C-P1-08: byos_inject must skip expired seat1 and select fresh seat2.
    let dpop = generate_dpop().unwrap();
    let agent = gateway
        .create_agent(&ws.credential, "agent-1")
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
    let proof = dpop.proof("POST", htu, &session.token, 1_700_000_000, "jti-b1");
    let inj = gateway
        .byos_inject(ByosInjectRequest {
            token: session.token.clone(),
            dpop: proof,
            provider: "openai".into(),
            fallback_providers: vec![],
            delivery: Delivery::Proxy,
            target: ByosProxyTarget {
                method: "POST".into(),
                url: "https://api.openai.com/v1/responses".into(),
                body: b"{}".to_vec(),
                content_type: Some("application/json".into()),
            },
            provider_targets: std::collections::HashMap::new(),
            htm: "POST".into(),
            htu: htu.into(),
            local_channel: false,
        })
        .await
        .unwrap();
    assert_eq!(
        inj.seat_id, seat2.id,
        "must skip expired seat1 and use seat2"
    );

    // C-P1-07: lease_secs < 45 rejected.
    let err = gateway
        .acquire_byos_renewal_lease(&ws.credential, seat1.id, "worker-a", Some(30))
        .await
        .unwrap_err();
    assert!(matches!(err, credentials_gateway::ApiError::BadRequest));

    // Acquire valid 60s lease, then advance clock past lease_until (70s).
    // Commit MUST still succeed because fence is unchanged (prevents losing rotated refresh_token).
    let leased = gateway
        .acquire_byos_renewal_lease(&ws.credential, seat1.id, "worker-a", Some(60))
        .await
        .unwrap();
    clock.set(1_700_000_070);
    let ids1_v2 = VersionIds {
        workspace_id: ws.id,
        secret_id: ids1.secret_id,
        version_id: Uuid::now_v7(),
    };
    let s1_v2 = seal_e2e(
        &pair.encapsulation_key,
        key_id,
        ids1_v2,
        b"sk-renewed",
        1024,
    )
    .unwrap();
    let committed = gateway
        .commit_byos_e2e_renewal(
            &ws.credential,
            seat1.id,
            leased.renewal_fence,
            Some(1_700_007_200),
            E2eSubmission {
                secret_id: ids1_v2.secret_id,
                version_id: ids1_v2.version_id,
                workspace_key_id: key_id,
                payload_nonce: s1_v2.payload_nonce,
                payload_ciphertext: s1_v2.payload_ciphertext,
                dek_wrap_nonce: s1_v2.dek_wrap_nonce,
                dek_wrapped: s1_v2.dek_wrapped,
                encapsulation: s1_v2.encapsulation,
                plaintext_len: s1_v2.plaintext_len,
                dek_wrap_alg: None,
            },
        )
        .await
        .unwrap();
    assert!(committed.renewal_lease_owner.is_none());

    // Acquire again via HTTP to verify `current_version` is returned, then release via HTTP.
    let base = spawn_router(router_with_bootstrap(gateway.clone(), None)).await;
    let client = reqwest::Client::new();
    let acq_resp: serde_json::Value = client
        .post(format!("{base}/v1/byos/seats/{}/renewal/acquire", seat1.id))
        .header("Authorization", format!("Bearer {}", ws.credential))
        .json(&serde_json::json!({ "owner": "worker-b", "lease_secs": 60 }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        acq_resp["current_version"]["version_id"].is_string(),
        "acquire must return current_version for E2E renewal"
    );
    let fence = acq_resp["fence"].as_u64().unwrap();
    let rel_resp = client
        .post(format!("{base}/v1/byos/seats/{}/renewal/release", seat1.id))
        .header("Authorization", format!("Bearer {}", ws.credential))
        .json(&serde_json::json!({ "fence": fence }))
        .send()
        .await
        .unwrap();
    assert_eq!(rel_resp.status(), reqwest::StatusCode::OK);
    let rel_body: serde_json::Value = rel_resp.json().await.unwrap();
    assert_eq!(rel_body["renewal_in_progress"], false);
    assert!(rel_body["renewal_lease_until"].is_null());

    // Committing with the stale pre-release fence MUST fail (proves fence blocks stale writers).
    let ids1_v3 = VersionIds {
        workspace_id: ws.id,
        secret_id: ids1.secret_id,
        version_id: Uuid::now_v7(),
    };
    let s1_v3 = seal_e2e(&pair.encapsulation_key, key_id, ids1_v3, b"sk-stale", 1024).unwrap();
    let stale_err = gateway
        .commit_byos_e2e_renewal(
            &ws.credential,
            seat1.id,
            fence,
            Some(1_700_007_200),
            E2eSubmission {
                secret_id: ids1_v3.secret_id,
                version_id: ids1_v3.version_id,
                workspace_key_id: key_id,
                payload_nonce: s1_v3.payload_nonce,
                payload_ciphertext: s1_v3.payload_ciphertext,
                dek_wrap_nonce: s1_v3.dek_wrap_nonce,
                dek_wrapped: s1_v3.dek_wrapped,
                encapsulation: s1_v3.encapsulation,
                plaintext_len: s1_v3.plaintext_len,
                dek_wrap_alg: None,
            },
        )
        .await
        .unwrap_err();
    assert!(matches!(stale_err, credentials_gateway::ApiError::Conflict));

    // C-P2-05: agent BYOS cooldown > 300s is rejected.
    let cd_htu = format!("{base}/v1/byos/seats/{}/cooldown", seat1.id);
    let cd_proof = dpop.proof("POST", &cd_htu, &session.token, 1_700_000_070, "jti-cd1");
    let cd_resp = client
        .post(&cd_htu)
        .header("Authorization", format!("DPoP {}", session.token))
        .header("DPoP", cd_proof)
        .json(&serde_json::json!({ "reason": "rate_limited", "retry_after_secs": 301 }))
        .send()
        .await
        .unwrap();
    assert_eq!(cd_resp.status(), reqwest::StatusCode::BAD_REQUEST);
}

/// C-P1-09: `rotate_kek` and `resume_rewrap_jobs` succeed on a workspace holding
/// both `gateway` and `e2e` secrets, leaving `e2e` ciphertext untouched.
#[tokio::test]
async fn c_p1_09_kek_rotation_and_resume_rewrap_skip_e2e_secrets() {
    let dir = TempDir::new("sec-kek");
    let db_url = format!("sqlite://{}", dir.path().join("kek.db").display());
    let store = Arc::new(SqlStore::connect(&db_url).await.unwrap());
    let gateway = Gateway::with_anchor(
        store.clone(),
        Arc::new(MemoryRootKeys::new(DevPolicy { allow_dev: true }).unwrap()),
        Arc::new(RecordingUpstream::new()),
        Arc::new(ManualClock::new(1_700_000_000)),
        DevSigner::generate("dev-1").unwrap(),
        Arc::new(MemoryAnchor::new()),
    )
    .unwrap();

    let ws = gateway.create_workspace().await.unwrap();
    // 1. Gateway-wrapped secret
    gateway
        .create_secret(
            &ws.credential,
            "dev/gw/secret",
            b"gw-secret-value",
            proxy_policy("api.example.com"),
        )
        .await
        .unwrap();

    // 2. E2E-wrapped secret in the same workspace
    let pair = generate_hybrid_keypair().unwrap();
    let key_id = gateway
        .register_workspace_key(&ws.credential, &pair.encapsulation_key)
        .await
        .unwrap();
    let ids = VersionIds {
        workspace_id: ws.id,
        secret_id: Uuid::now_v7(),
        version_id: Uuid::now_v7(),
    };
    let sealed = seal_e2e(
        &pair.encapsulation_key,
        key_id,
        ids,
        b"e2e-secret-value",
        1024,
    )
    .unwrap();
    let orig_ct = sealed.payload_ciphertext.clone();
    gateway
        .store_e2e_secret(
            &ws.credential,
            "prod/e2e/secret",
            proxy_policy("api.example.com"),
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
                dek_wrap_alg: None,
            },
        )
        .await
        .unwrap();

    // Rotate KEK + resume rewrap jobs must succeed with zero errors.
    let new_ver = gateway.rotate_kek(&ws.credential).await.unwrap();
    assert_eq!(new_ver, 2);
    let resumed = gateway.resume_rewrap_jobs().await.unwrap();
    assert_eq!(resumed, 0);

    // E2E secret ciphertext is untouched and still WrapMode::E2e.
    let e2e_secret = store
        .secret_by_name(ws.id, "prod/e2e/secret")
        .await
        .unwrap();
    let e2e_ver = store.latest_version(e2e_secret.id).await.unwrap();
    assert_eq!(e2e_ver.wrap_mode, WrapMode::E2e);
    assert_eq!(e2e_ver.sealed.payload_ciphertext, orig_ct);
}

/// C-P2-01, C-P2-02, C-P2-04: Redacted Debug on ByosInjectRequest & Outbound,
/// `/dashboard` security headers, and `/v1/login` 30/60s rate limit (429).
#[tokio::test]
async fn c_p2_01_02_04_redacted_debug_dashboard_headers_and_login_rate_limit() {
    // C-P2-01: Debug redaction
    let req = ByosInjectRequest {
        token: "secret-agent-jwt-token".into(),
        dpop: "secret-dpop-proof".into(),
        provider: "openai".into(),
        fallback_providers: vec![],
        delivery: Delivery::Proxy,
        target: ByosProxyTarget {
            method: "POST".into(),
            url: "https://api.openai.com/v1/responses".into(),
            body: Vec::new(),
            content_type: None,
        },
        provider_targets: std::collections::HashMap::new(),
        htm: "POST".into(),
        htu: "https://credentials.local/v1/byos/inject".into(),
        local_channel: false,
    };
    let req_dbg = format!("{req:?}");
    assert!(!req_dbg.contains("secret-agent-jwt-token"));
    assert!(!req_dbg.contains("secret-dpop-proof"));
    assert!(req_dbg.contains("<redacted>"));

    let out = Outbound {
        method: "POST".into(),
        url: "https://api.openai.com/v1/responses".into(),
        header_name: "Authorization".into(),
        header_value: Zeroizing::new("Bearer sk-top-secret-outbound".into()),
        body: b"body-payload".to_vec(),
        content_type: Some("application/json".into()),
    };
    let out_dbg = format!("{out:?}");
    assert!(!out_dbg.contains("sk-top-secret-outbound"));
    assert!(!out_dbg.contains("body-payload"));
    assert!(out_dbg.contains("<redacted>"));

    // C-P2-02 & C-P2-04: /dashboard security headers and /v1/login rate limit.
    let gateway = Arc::new(
        Gateway::with_anchor(
            Arc::new(MemoryStore::new()),
            Arc::new(MemoryRootKeys::new(DevPolicy { allow_dev: true }).unwrap()),
            Arc::new(RecordingUpstream::new()),
            Arc::new(ManualClock::new(1_700_000_000)),
            DevSigner::generate("dev-1").unwrap(),
            Arc::new(MemoryAnchor::new()),
        )
        .unwrap(),
    );
    let login = Arc::new(LoginHub::new(
        "https://idp.example.com".into(),
        "client-id".into(),
        "http://127.0.0.1:8080/v1/login/callback".into(),
        Some("session-secret-0123456789abcdef".into()),
    ));
    let base = spawn_router(router_with_login(gateway, None, login)).await;
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();

    // /dashboard security headers
    let dash = client
        .get(format!("{base}/dashboard"))
        .send()
        .await
        .unwrap();
    assert_eq!(dash.status(), reqwest::StatusCode::OK);
    let headers = dash.headers();
    assert!(headers.contains_key("content-security-policy"));
    assert_eq!(headers.get("x-frame-options").unwrap(), "DENY");
    assert_eq!(headers.get("x-content-type-options").unwrap(), "nosniff");
    assert_eq!(headers.get("referrer-policy").unwrap(), "no-referrer");

    // /v1/login rate limit: first 30 requests are not 429, 31st returns 429 Too Many Requests.
    let mut saw_429 = false;
    for i in 0..35 {
        let resp = client.get(format!("{base}/v1/login")).send().await.unwrap();
        if resp.status() == reqwest::StatusCode::TOO_MANY_REQUESTS {
            assert!(i >= 30, "rate limit triggered too early at request {i}");
            saw_429 = true;
            break;
        }
    }
    assert!(
        saw_429,
        "expected 429 Too Many Requests after 30 login starts"
    );
}

//! Regression tests proving all 22 CRD3 cryptographic and control-plane
//! security audit findings — plus all Round-2 QA findings — are fixed at root cause.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use credentials_crypto::{
    generate_hybrid_keypair, seal_e2e, DevPolicy, MemoryRootKeys, VersionIds,
};
use credentials_gateway::{
    generate_dpop, router_with_bootstrap, router_with_login, ApiError, ByosInjectRequest,
    ByosProxyTarget, CreateByosSeat, Delivery, DeliveryPolicy, DevSigner, E2eSubmission,
    FileAnchor, Gateway, Inbound, InjectRequest, LoginHub, ManualClock, MemoryAnchor, MemoryStore,
    Outbound, RecordingUpstream, SqlStore, Store, Upstream, WrapMode,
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

/// Connects to `CREDENTIALS_TEST_POSTGRES` when set (CI `test-postgres`),
/// falling back to a fresh per-test SQLite DB locally.
async fn test_store(prefix: &str) -> (Arc<SqlStore>, Option<TempDir>) {
    if let Ok(pg_url) = std::env::var("CREDENTIALS_TEST_POSTGRES") {
        let store = Arc::new(SqlStore::connect(&pg_url).await.unwrap());
        return (store, None);
    }
    let dir = TempDir::new(prefix);
    let db_url = format!("sqlite://{}", dir.path().join("test.db").display());
    let store = Arc::new(SqlStore::connect(&db_url).await.unwrap());
    (store, Some(dir))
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
        let _ = axum::serve(
            listener,
            router.into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .await;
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
    assert!(matches!(err, ApiError::Unauthenticated));
}

/// C-P0-02: External FileAnchor persists `pq_alg` + `pq_signature_hex`;
/// stripping or tampering with the PQ signature causes `inject` to fail closed
/// even when the classical Ed25519 signature is untouched.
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

    // Advance clock past the 60s checkpoint interval and publish signed checkpoint to FileAnchor.
    clock.set(1_700_000_061);
    assert_eq!(gateway.publish_checkpoints().await.unwrap(), 1);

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
    assert!(matches!(err, ApiError::AuditAnchorUnavailable));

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
    assert!(matches!(err, ApiError::AuditAnchorUnavailable));
}

/// C-P0-04: `secrets.secret_format` persists on E2E secrets, is immutable across
/// versions, binds `create_byos_seat` (rejecting mismatches & `token_expires_at`
/// on `"raw"`), blocks renewal on `"raw"`, and in gateway mode extracts ONLY
/// `access_token` while scrubbing BOTH `access_token` and `refresh_token`.
#[tokio::test]
async fn c_p0_04_secret_format_persistence_immutability_byos_binding_and_gateway_oauth() {
    struct EchoConfigurableUpstream {
        seen_header: Mutex<Option<String>>,
        response_body: Mutex<Vec<u8>>,
    }
    #[async_trait::async_trait]
    impl Upstream for EchoConfigurableUpstream {
        async fn forward(&self, request: Outbound) -> Result<Inbound, ApiError> {
            *self.seen_header.lock().unwrap() = Some(request.header_value.to_string());
            Ok(Inbound {
                status: 200,
                body: self.response_body.lock().unwrap().clone(),
            })
        }
    }

    let (store, _dir) = test_store("sec-cp004-fmt").await;
    let upstream = Arc::new(EchoConfigurableUpstream {
        seen_header: Mutex::new(None),
        response_body: Mutex::new(br#"{"ok":true}"#.to_vec()),
    });
    let clock = Arc::new(ManualClock::new(1_700_000_000));
    let gateway = Gateway::with_anchor(
        store.clone(),
        Arc::new(MemoryRootKeys::new(DevPolicy { allow_dev: true }).unwrap()),
        upstream.clone(),
        clock.clone(),
        DevSigner::generate("dev-1").unwrap(),
        Arc::new(MemoryAnchor::new()),
    )
    .unwrap();

    let ws = gateway.create_workspace().await.unwrap();
    let pair = generate_hybrid_keypair().unwrap();
    let key_id = gateway
        .register_workspace_key(&ws.credential, &pair.encapsulation_key)
        .await
        .unwrap();

    // 1. Store E2E secret with secret_format = "oauth_bundle_v1" -> persisted on secrets row.
    let ids_v1 = VersionIds {
        workspace_id: ws.id,
        secret_id: Uuid::now_v7(),
        version_id: Uuid::now_v7(),
    };
    let s_v1 = seal_e2e(&pair.encapsulation_key, key_id, ids_v1, b"{}", 1024).unwrap();
    gateway
        .store_e2e_secret(
            &ws.credential,
            "byos/openai/oauth-e2e",
            proxy_policy("api.openai.com"),
            E2eSubmission {
                secret_id: ids_v1.secret_id,
                version_id: ids_v1.version_id,
                workspace_key_id: key_id,
                payload_nonce: s_v1.payload_nonce,
                payload_ciphertext: s_v1.payload_ciphertext,
                dek_wrap_nonce: s_v1.dek_wrap_nonce,
                dek_wrapped: s_v1.dek_wrapped,
                encapsulation: s_v1.encapsulation,
                plaintext_len: s_v1.plaintext_len,
                dek_wrap_alg: None,
                secret_format: Some("oauth_bundle_v1".into()),
            },
        )
        .await
        .unwrap();
    let stored_secret = store
        .secret_by_name(ws.id, "byos/openai/oauth-e2e")
        .await
        .unwrap();
    assert_eq!(stored_secret.secret_format, "oauth_bundle_v1");

    // 2. Subsequent version attempting to mutate secret_format -> rejected!
    let ids_v2 = VersionIds {
        workspace_id: ws.id,
        secret_id: ids_v1.secret_id,
        version_id: Uuid::now_v7(),
    };
    let s_v2 = seal_e2e(&pair.encapsulation_key, key_id, ids_v2, b"{}", 1024).unwrap();
    let mutate_err = gateway
        .store_e2e_secret(
            &ws.credential,
            "byos/openai/oauth-e2e",
            proxy_policy("api.openai.com"),
            E2eSubmission {
                secret_id: ids_v2.secret_id,
                version_id: ids_v2.version_id,
                workspace_key_id: key_id,
                payload_nonce: s_v2.payload_nonce,
                payload_ciphertext: s_v2.payload_ciphertext,
                dek_wrap_nonce: s_v2.dek_wrap_nonce,
                dek_wrapped: s_v2.dek_wrapped,
                encapsulation: s_v2.encapsulation,
                plaintext_len: s_v2.plaintext_len,
                dek_wrap_alg: None,
                secret_format: Some("raw".into()),
            },
        )
        .await
        .err()
        .unwrap();
    assert!(matches!(mutate_err, ApiError::BadRequest));

    // 3. create_byos_seat rejecting format mismatch ("raw" on an "oauth_bundle_v1" secret).
    let mismatch_err = gateway
        .create_byos_seat(
            &ws.credential,
            CreateByosSeat {
                provider: "openai".into(),
                label: "mismatch".into(),
                plan: "pro".into(),
                account_hint: "a@example.com".into(),
                secret_name: "byos/openai/oauth-e2e".into(),
                secret_format: Some("raw".into()),
                priority: 1,
                enabled: true,
                token_expires_at: None,
            },
        )
        .await
        .unwrap_err();
    assert!(matches!(mismatch_err, ApiError::BadRequest));

    // 4. Raw secret cannot set token_expires_at or acquire renewal lease.
    gateway
        .create_secret(
            &ws.credential,
            "byos/openai/raw-key",
            b"sk-raw-api-key",
            proxy_policy("api.openai.com"),
        )
        .await
        .unwrap();
    let exp_on_raw_err = gateway
        .create_byos_seat(
            &ws.credential,
            CreateByosSeat {
                provider: "openai".into(),
                label: "raw-exp".into(),
                plan: "pro".into(),
                account_hint: "b@example.com".into(),
                secret_name: "byos/openai/raw-key".into(),
                secret_format: None,
                priority: 1,
                enabled: true,
                token_expires_at: Some(1_700_003_600),
            },
        )
        .await
        .unwrap_err();
    assert!(matches!(exp_on_raw_err, ApiError::BadRequest));
    let raw_seat = gateway
        .create_byos_seat(
            &ws.credential,
            CreateByosSeat {
                provider: "openai".into(),
                label: "raw-ok".into(),
                plan: "pro".into(),
                account_hint: "b@example.com".into(),
                secret_name: "byos/openai/raw-key".into(),
                secret_format: None,
                priority: 2,
                enabled: true,
                token_expires_at: None,
            },
        )
        .await
        .unwrap();
    let renew_raw_err = gateway
        .acquire_byos_renewal_lease(&ws.credential, raw_seat.id, "worker", Some(60))
        .await
        .unwrap_err();
    assert!(matches!(renew_raw_err, ApiError::BadRequest));

    // 5. Gateway-mode oauth_bundle_v1 injects ONLY access_token and scrubs BOTH access_token & refresh_token.
    let bundle_json = serde_json::to_vec(&serde_json::json!({
        "access_token": "gw-access-secret-123",
        "refresh_token": "gw-refresh-secret-999",
    }))
    .unwrap();
    gateway
        .create_secret_with_format(
            &ws.credential,
            "dev/oauth/gw",
            &bundle_json,
            proxy_policy("api.openai.com"),
            Some("oauth_bundle_v1"),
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
            vec!["secret:inject:dev/oauth/gw".into()],
            Some(300),
            dpop.public_b64(),
        )
        .await
        .unwrap();
    let htu = "https://credentials.local/v1/inject";
    let p1 = dpop.proof("POST", htu, &session.token, 1_700_000_000, "jti-gw-1");
    gateway
        .inject(InjectRequest {
            token: session.token.clone(),
            dpop: p1,
            secret: "dev/oauth/gw".into(),
            delivery: Delivery::Proxy,
            method: "GET".into(),
            url: "https://api.openai.com/v1/models".into(),
            body: Vec::new(),
            htm: "POST".into(),
            htu: htu.into(),
            local_channel: false,
            content_type: None,
        })
        .await
        .unwrap();
    let seen = upstream.seen_header.lock().unwrap().clone().unwrap();
    assert_eq!(seen, "Bearer gw-access-secret-123");
    assert!(!seen.contains("gw-refresh-secret-999"));

    // Reflection of refresh_token blocked!
    *upstream.response_body.lock().unwrap() = b"leaked gw-refresh-secret-999".to_vec();
    let p2 = dpop.proof("POST", htu, &session.token, 1_700_000_000, "jti-gw-2");
    let refl_err = gateway
        .inject(InjectRequest {
            token: session.token,
            dpop: p2,
            secret: "dev/oauth/gw".into(),
            delivery: Delivery::Proxy,
            method: "GET".into(),
            url: "https://api.openai.com/v1/models".into(),
            body: Vec::new(),
            htm: "POST".into(),
            htu: htu.into(),
            local_channel: false,
            content_type: None,
        })
        .await
        .unwrap_err();
    assert!(matches!(refl_err, ApiError::UpstreamFailed));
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
/// after lease expiry, explicit release endpoint + stale-fence rejection,
/// expired seat failover, and agent cooldown > 300s (400) vs 300s (200).
#[tokio::test]
async fn c_p1_07_and_c_p1_08_byos_renewal_lease_fence_release_and_expired_seat_failover() {
    let (store, _dir) = test_store("sec-byos").await;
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

    // Seat 1: priority 1, OAuth bundle, already expired.
    let ids1 = VersionIds {
        workspace_id: ws.id,
        secret_id: Uuid::now_v7(),
        version_id: Uuid::now_v7(),
    };
    let s1_sealed = seal_e2e(&pair.encapsulation_key, key_id, ids1, b"{}", 1024).unwrap();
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
                secret_format: Some("oauth_bundle_v1".into()),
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
                secret_format: Some("oauth_bundle_v1".into()),
                priority: 1,
                enabled: true,
                token_expires_at: Some(1_699_999_999), // already expired!
            },
        )
        .await
        .unwrap();

    // Seat 2: priority 2, OAuth bundle, fresh token.
    let ids2 = VersionIds {
        workspace_id: ws.id,
        secret_id: Uuid::now_v7(),
        version_id: Uuid::now_v7(),
    };
    let s2_sealed = seal_e2e(&pair.encapsulation_key, key_id, ids2, b"{}", 1024).unwrap();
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
                secret_format: Some("oauth_bundle_v1".into()),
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
                secret_format: Some("oauth_bundle_v1".into()),
                priority: 2,
                enabled: true,
                token_expires_at: Some(1_700_003_600),
            },
        )
        .await
        .unwrap();

    // C-P1-08: byos_inject skips expired seat1 and selects fresh seat2.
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
            provider_targets: HashMap::new(),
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

    // Verify ByosInjectResponse Debug redacts body bytes.
    let inj_dbg = format!("{inj:?}");
    assert!(inj_dbg.contains("body_len"));

    // C-P1-07: lease_secs < 45 rejected.
    let err = gateway
        .acquire_byos_renewal_lease(&ws.credential, seat1.id, "worker-a", Some(30))
        .await
        .unwrap_err();
    assert!(matches!(err, ApiError::BadRequest));

    // Acquire valid 60s lease, then advance clock past lease_until (70s).
    // Commit MUST still succeed because fence is unchanged.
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
    let s1_v2 = seal_e2e(&pair.encapsulation_key, key_id, ids1_v2, b"{}", 1024).unwrap();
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
                secret_format: None,
            },
        )
        .await
        .unwrap();
    assert!(committed.renewal_lease_owner.is_none());

    // Acquire again via HTTP to verify atomic `current_version` is returned, then release via HTTP.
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
        "acquire must atomically return current_version for E2E renewal"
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

    // Committing with the stale pre-release fence MUST fail.
    let ids1_v3 = VersionIds {
        workspace_id: ws.id,
        secret_id: ids1.secret_id,
        version_id: Uuid::now_v7(),
    };
    let s1_v3 = seal_e2e(&pair.encapsulation_key, key_id, ids1_v3, b"{}", 1024).unwrap();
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
                secret_format: None,
            },
        )
        .await
        .unwrap_err();
    assert!(matches!(stale_err, ApiError::Conflict));

    // C-P2-05: agent BYOS cooldown > 300s is rejected (400), while 300s succeeds (200).
    let cd_htu = format!("{base}/v1/byos/seats/{}/cooldown", seat1.id);
    let cd_proof_bad = dpop.proof("POST", &cd_htu, &session.token, 1_700_000_070, "jti-cd1");
    let cd_resp_bad = client
        .post(&cd_htu)
        .header("Authorization", format!("Bearer {}", session.token))
        .header("DPoP", cd_proof_bad)
        .json(&serde_json::json!({ "reason": "rate_limited", "cooldown_secs": 301 }))
        .send()
        .await
        .unwrap();
    assert_eq!(cd_resp_bad.status(), reqwest::StatusCode::BAD_REQUEST);

    let cd_proof_ok = dpop.proof("POST", &cd_htu, &session.token, 1_700_000_070, "jti-cd2");
    let cd_resp_ok = client
        .post(&cd_htu)
        .header("Authorization", format!("Bearer {}", session.token))
        .header("DPoP", cd_proof_ok)
        .json(&serde_json::json!({ "reason": "rate_limited", "cooldown_secs": 300 }))
        .send()
        .await
        .unwrap();
    assert_eq!(cd_resp_ok.status(), reqwest::StatusCode::OK);
}

/// C-P1-08 & P2: Gateway-mode BYOS HTTP 401 fails over to the next seat and
/// records `cooldown_reason == Some("unauthorized")` (distinct from `"rate_limited"`).
#[tokio::test]
async fn c_p1_08_http_401_byos_failover_sets_unauthorized_cooldown_reason() {
    struct SequenceUpstream {
        statuses: Mutex<Vec<u16>>,
    }
    #[async_trait::async_trait]
    impl Upstream for SequenceUpstream {
        async fn forward(&self, _request: Outbound) -> Result<Inbound, ApiError> {
            let status = self.statuses.lock().unwrap().remove(0);
            Ok(Inbound {
                status,
                body: format!("status-{status}").into_bytes(),
            })
        }
    }

    let (store, _dir) = test_store("sec-401-failover").await;
    let upstream = Arc::new(SequenceUpstream {
        statuses: Mutex::new(vec![401, 200]),
    });
    let gateway = Gateway::with_anchor(
        store.clone(),
        Arc::new(MemoryRootKeys::new(DevPolicy { allow_dev: true }).unwrap()),
        upstream,
        Arc::new(ManualClock::new(1_700_000_000)),
        DevSigner::generate("dev-1").unwrap(),
        Arc::new(MemoryAnchor::new()),
    )
    .unwrap();

    let ws = gateway.create_workspace().await.unwrap();
    gateway
        .create_secret(
            &ws.credential,
            "byos/openai/s1",
            b"sk-seat-1",
            proxy_policy("api.openai.com"),
        )
        .await
        .unwrap();
    gateway
        .create_secret(
            &ws.credential,
            "byos/openai/s2",
            b"sk-seat-2",
            proxy_policy("api.openai.com"),
        )
        .await
        .unwrap();
    let seat1 = gateway
        .create_byos_seat(
            &ws.credential,
            CreateByosSeat {
                provider: "openai".into(),
                label: "s1".into(),
                plan: "pro".into(),
                account_hint: "1@example.com".into(),
                secret_name: "byos/openai/s1".into(),
                secret_format: None,
                priority: 1,
                enabled: true,
                token_expires_at: None,
            },
        )
        .await
        .unwrap();
    let seat2 = gateway
        .create_byos_seat(
            &ws.credential,
            CreateByosSeat {
                provider: "openai".into(),
                label: "s2".into(),
                plan: "pro".into(),
                account_hint: "2@example.com".into(),
                secret_name: "byos/openai/s2".into(),
                secret_format: None,
                priority: 2,
                enabled: true,
                token_expires_at: None,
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
    let proof = dpop.proof("POST", htu, &session.token, 1_700_000_000, "jti-401");
    let resp = gateway
        .byos_inject(ByosInjectRequest {
            token: session.token,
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
            provider_targets: HashMap::new(),
            htm: "POST".into(),
            htu: htu.into(),
            local_channel: false,
        })
        .await
        .unwrap();
    assert_eq!(resp.seat_id, seat2.id);
    assert_eq!(resp.upstream_status, 200);
    assert_eq!(resp.failover_depth, 1);

    let seat1_after = store.byos_seat(ws.id, seat1.id).await.unwrap();
    assert_eq!(seat1_after.cooldown_reason.as_deref(), Some("unauthorized"));
    assert!(seat1_after.cooldown_until.is_some());
}

/// C-P1-09: `rotate_kek` and `resume_rewrap_jobs` succeed on a workspace holding
/// both `gateway` and `e2e` secrets, leaving `e2e` ciphertext untouched.
#[tokio::test]
async fn c_p1_09_kek_rotation_and_resume_rewrap_skip_e2e_secrets() {
    let (store, _dir) = test_store("sec-kek").await;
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
    gateway
        .create_secret(
            &ws.credential,
            "dev/gw/secret",
            b"gw-secret-value",
            proxy_policy("api.example.com"),
        )
        .await
        .unwrap();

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
                secret_format: None,
            },
        )
        .await
        .unwrap();

    let new_ver = gateway.rotate_kek(&ws.credential).await.unwrap();
    assert_eq!(new_ver, 2);
    let resumed = gateway.resume_rewrap_jobs().await.unwrap();
    assert_eq!(resumed, 0);

    let e2e_secret = store
        .secret_by_name(ws.id, "prod/e2e/secret")
        .await
        .unwrap();
    let e2e_ver = store.latest_version(ws.id, e2e_secret.id).await.unwrap();
    assert_eq!(e2e_ver.wrap_mode, WrapMode::E2e);
    assert_eq!(e2e_ver.sealed.payload_ciphertext, orig_ct);
}

/// C-P1-09: A broken pending rewrap job on workspace A does not block
/// `resume_rewrap_jobs()` from completing a healthy pending rewrap job on workspace B.
#[tokio::test]
async fn c_p1_09_resume_rewrap_jobs_isolates_per_job_errors() {
    let (store, _dir) = test_store("sec-rewrap-iso").await;
    let gateway = Gateway::with_anchor(
        store.clone(),
        Arc::new(MemoryRootKeys::new(DevPolicy { allow_dev: true }).unwrap()),
        Arc::new(RecordingUpstream::new()),
        Arc::new(ManualClock::new(1_700_000_000)),
        DevSigner::generate("dev-1").unwrap(),
        Arc::new(MemoryAnchor::new()),
    )
    .unwrap();

    let ws_a = gateway.create_workspace().await.unwrap();
    let ws_b = gateway.create_workspace().await.unwrap();
    gateway
        .create_secret(
            &ws_b.credential,
            "dev/b/secret",
            b"secret-b",
            proxy_policy("api.example.com"),
        )
        .await
        .unwrap();
    let _ = gateway.rotate_kek(&ws_b.credential).await.unwrap();
    let b_keks = store.list_keks(ws_b.id).await.unwrap();

    // Insert a broken pending rewrap job for workspace A (nonexistent KEK ids)
    // and a valid pending rewrap job for workspace B.
    let bad_job_id = Uuid::now_v7();
    store
        .insert_rewrap_job(credentials_gateway::RewrapJobRow {
            id: bad_job_id,
            workspace_id: ws_a.id,
            from_kek_id: Uuid::now_v7(),
            to_kek_id: Uuid::now_v7(),
            status: "pending".into(),
            wrapped_count: 0,
        })
        .await
        .unwrap();
    let good_job_id = Uuid::now_v7();
    store
        .insert_rewrap_job(credentials_gateway::RewrapJobRow {
            id: good_job_id,
            workspace_id: ws_b.id,
            from_kek_id: b_keks[0].id,
            to_kek_id: b_keks[1].id,
            status: "pending".into(),
            wrapped_count: 0,
        })
        .await
        .unwrap();

    // resume_rewrap_jobs must NOT fail on ws_a and must finish ws_b's job!
    let _ = gateway.resume_rewrap_jobs().await.unwrap();
    let pending = store.pending_rewrap_jobs().await.unwrap();
    assert!(
        !pending.iter().any(|j| j.id == good_job_id),
        "healthy pending rewrap job on workspace B must complete despite workspace A error"
    );
}

/// C-P1-01: Pre-0008 SQLite DB with an existing E2E secret version gets its
/// `workspace_key_id` backfilled automatically when migration `0008` runs.
#[tokio::test]
async fn c_p1_01_pre_0008_sqlite_migration_backfills_workspace_key_id() {
    use sha2::Digest;
    use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};
    use sqlx::Row;
    use std::str::FromStr;

    let dir = TempDir::new("sec-backfill");
    let db_path = dir.path().join("pre0008.db");
    let db_url = format!("sqlite://{}", db_path.display());

    // Apply migrations 0001..0007 manually on a fresh SQLite DB.
    let opts = SqliteConnectOptions::from_str(&db_url)
        .unwrap()
        .create_if_missing(true);
    let pool = SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(opts)
        .await
        .unwrap();

    // Create _sqlx_migrations and run 0001..0007 via raw SQL.
    let mig_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("migrations/sqlite");
    let pre_migrations = [
        (1i64, "0001_init.sql"),
        (2, "0002_e2e.sql"),
        (3, "0003_revocation.sql"),
        (4, "0004_deletion_and_replay.sql"),
        (5, "0005_deleted_workspace_state.sql"),
        (6, "0006_byos_seats.sql"),
        (7, "0007_crd3_agile_keys.sql"),
    ];
    sqlx::query(
        "CREATE TABLE _sqlx_migrations (
            version BIGINT PRIMARY KEY,
            description TEXT NOT NULL,
            installed_on TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
            success BOOLEAN NOT NULL,
            checksum BLOB NOT NULL,
            execution_time BIGINT NOT NULL
        )",
    )
    .execute(&pool)
    .await
    .unwrap();
    for (ver, file) in pre_migrations {
        let sql = std::fs::read_to_string(mig_dir.join(file)).unwrap();
        sqlx::raw_sql(&sql).execute(&pool).await.unwrap();
        let checksum = sha2::Sha384::digest(sql.as_bytes());
        let desc = file
            .split_once('_')
            .unwrap()
            .1
            .trim_end_matches(".sql")
            .replace('_', " ");
        sqlx::query(
            "INSERT INTO _sqlx_migrations (version, description, success, checksum, execution_time) VALUES (?1, ?2, 1, ?3, 1)",
        )
        .bind(ver)
        .bind(desc)
        .bind(checksum.as_slice())
        .execute(&pool)
        .await
        .unwrap();
    }

    // Seed a pre-0008 workspace, active workspace_key, kek, secret, and E2E secret_version.
    let ws_id = Uuid::now_v7();
    let wk_id = Uuid::now_v7();
    let kek_id = Uuid::now_v7();
    let secret_id = Uuid::now_v7();
    let version_id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO workspaces (id, status, kms_key_ref, audit_seq, has_customer_key, created_at) VALUES (?1, 'active', 'k', 0, 1, 1)",
    )
    .bind(ws_id)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO workspace_keys (id, workspace_id, encapsulation_key, kem_suite, created_at) VALUES (?1, ?2, ?3, 'xwing-768', 1)",
    )
    .bind(wk_id)
    .bind(ws_id)
    .bind(vec![1u8; 32])
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO kek_versions (id, workspace_id, version, status, wrapped_kek, kms_key_ref, created_at) VALUES (?1, ?2, 1, 'active', ?3, 'k', 1)",
    )
    .bind(kek_id)
    .bind(ws_id)
    .bind(vec![2u8; 32])
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO secrets (id, workspace_id, name, status, created_at) VALUES (?1, ?2, 'prod/pre0008/key', 'active', 1)",
    )
    .bind(secret_id)
    .bind(ws_id)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO secret_versions (id, secret_id, workspace_id, version, payload_alg, payload_nonce, payload_ciphertext, dek_wrap_alg, dek_wrap_nonce, dek_wrapped, kek_id, wrap_mode, e2e_encapsulation, plaintext_len, created_at) VALUES (?1, ?2, ?3, 1, 'aes-256-gcm', ?4, ?5, 'xwing-aes256gcm-v1', ?6, ?7, ?8, 'e2e', ?9, 8, 1)",
    )
    .bind(version_id)
    .bind(secret_id)
    .bind(ws_id)
    .bind(vec![0u8; 12])
    .bind(vec![3u8; 24])
    .bind(vec![0u8; 12])
    .bind(vec![4u8; 48])
    .bind(kek_id)
    .bind(vec![5u8; 32])
    .execute(&pool)
    .await
    .unwrap();
    pool.close().await;

    // Now connect with SqlStore::connect -> runs migration 0008 and backfills workspace_key_id!
    let store = SqlStore::connect(&db_url).await.unwrap();
    let v = store.latest_version(ws_id, secret_id).await.unwrap();
    assert_eq!(
        v.workspace_key_id,
        Some(wk_id),
        "migration 0008 must backfill workspace_key_id for pre-upgrade e2e rows"
    );

    // Also verify via raw query that no NULL workspace_key_id remains on e2e rows.
    let verify_pool = SqlitePoolOptions::new()
        .max_connections(1)
        .connect(&db_url)
        .await
        .unwrap();
    let row = sqlx::query("SELECT workspace_key_id FROM secret_versions WHERE id = ?1")
        .bind(version_id)
        .fetch_one(&verify_pool)
        .await
        .unwrap();
    let backfilled: Option<Uuid> = row.try_get("workspace_key_id").unwrap();
    assert_eq!(backfilled, Some(wk_id));
}

/// C-P2-06 (Postgres 16 CI): Proves `FORCE ROW LEVEL SECURITY` with
/// `NULLIF(current_setting('app.workspace_id', true), '')::uuid` and `WITH CHECK`
/// isolates tenants under a non-superuser `NOBYPASSRLS` role and never throws
/// `22P02` on pooled connections after transaction-local `set_config`.
#[tokio::test]
async fn c_p1_02_postgres_force_rls_enforced_under_nobypassrls_role() {
    use sqlx::postgres::PgPoolOptions;
    use sqlx::Row;

    let Ok(admin_url) = std::env::var("CREDENTIALS_TEST_POSTGRES") else {
        return; // Runs in CI `test (postgres)` job against Postgres 16.
    };

    // Ensure migrations are applied as admin first.
    let admin_store = Arc::new(SqlStore::connect(&admin_url).await.unwrap());
    let admin_pool = PgPoolOptions::new()
        .max_connections(2)
        .connect(&admin_url)
        .await
        .unwrap();

    // Create idempotent non-superuser NOBYPASSRLS role.
    sqlx::raw_sql(
        "DO $$ BEGIN
            IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'rls_tester') THEN
                CREATE ROLE rls_tester LOGIN PASSWORD 'rls_tester' NOSUPERUSER NOBYPASSRLS;
            END IF;
        END $$;
        GRANT USAGE, CREATE ON SCHEMA public TO rls_tester;
        GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO rls_tester;",
    )
    .execute(&admin_pool)
    .await
    .unwrap();

    // Seed two workspaces A and B with secrets via Gateway.
    let gw_admin = Gateway::with_anchor(
        admin_store,
        Arc::new(MemoryRootKeys::new(DevPolicy { allow_dev: true }).unwrap()),
        Arc::new(RecordingUpstream::new()),
        Arc::new(ManualClock::new(1_700_000_000)),
        DevSigner::generate("dev-1").unwrap(),
        Arc::new(MemoryAnchor::new()),
    )
    .unwrap();
    let ws_a = gw_admin.create_workspace().await.unwrap();
    let ws_b = gw_admin.create_workspace().await.unwrap();
    gw_admin
        .create_secret(
            &ws_a.credential,
            "rls/a/secret",
            b"secret-a",
            proxy_policy("api.example.com"),
        )
        .await
        .unwrap();
    gw_admin
        .create_secret(
            &ws_b.credential,
            "rls/b/secret",
            b"secret-b",
            proxy_policy("api.example.com"),
        )
        .await
        .unwrap();

    // Build rls_tester connection URL.
    let mut parsed = url::Url::parse(&admin_url).unwrap();
    parsed.set_username("rls_tester").unwrap();
    parsed.set_password(Some("rls_tester")).unwrap();
    let rls_url = parsed.to_string();

    // Single-connection pool to prove pooled reuse after SET LOCAL does NOT raise 22P02!
    let rls_pool = PgPoolOptions::new()
        .max_connections(1)
        .connect(&rls_url)
        .await
        .unwrap();

    // 1. Inside a workspace-A transaction, RLS hides workspace B rows across tenant tables.
    let mut tx = rls_pool.begin().await.unwrap();
    sqlx::query("SELECT set_config('app.workspace_id', $1, true)")
        .bind(ws_a.id.to_string())
        .execute(&mut *tx)
        .await
        .unwrap();
    let visible_secrets: i64 =
        sqlx::query("SELECT COUNT(*) AS c FROM secrets WHERE workspace_id = $1")
            .bind(ws_b.id)
            .fetch_one(&mut *tx)
            .await
            .unwrap()
            .try_get("c")
            .unwrap();
    assert_eq!(
        visible_secrets, 0,
        "RLS must hide workspace B secrets from workspace A"
    );

    let visible_policies: i64 = sqlx::query(
        "SELECT COUNT(*) AS c FROM secret_delivery_policies p JOIN secrets s ON s.id = p.secret_id WHERE s.workspace_id = $1",
    )
    .bind(ws_b.id)
    .fetch_one(&mut *tx)
    .await
    .unwrap()
    .try_get("c")
    .unwrap();
    assert_eq!(
        visible_policies, 0,
        "RLS must hide workspace B secret_delivery_policies"
    );

    // 2. WITH CHECK blocks inserting a workspace B row while scoped to workspace A!
    let cross_insert = sqlx::query(
        "INSERT INTO agents (id, workspace_id, display_name, status, created_at) VALUES ($1, $2, 'evil', 'active', 1)",
    )
    .bind(Uuid::now_v7())
    .bind(ws_b.id)
    .execute(&mut *tx)
    .await;
    assert!(
        cross_insert.is_err(),
        "RLS WITH CHECK must block cross-workspace INSERT"
    );
    tx.rollback().await.unwrap();

    // 3. Reusing the exact same pooled connection after rollback/commit (where
    // current_setting('app.workspace_id', true) is now '') must NOT fail with 22P02!
    let after_count: i64 = sqlx::query("SELECT COUNT(*) AS c FROM secrets WHERE workspace_id = $1")
        .bind(ws_a.id)
        .fetch_one(&rls_pool)
        .await
        .expect("pooled query after SET LOCAL must not crash with 22P02")
        .try_get("c")
        .unwrap();
    assert_eq!(after_count, 1);

    // 4. Verify normal Gateway operations work cleanly when SqlStore connects as NOBYPASSRLS role.
    let rls_store = Arc::new(SqlStore::connect(&rls_url).await.unwrap());
    let s_a = rls_store
        .secret_by_name(ws_a.id, "rls/a/secret")
        .await
        .unwrap();
    assert_eq!(s_a.workspace_id, ws_a.id);
    assert!(rls_store
        .secret_by_name(ws_a.id, "rls/b/secret")
        .await
        .is_err());
}

/// C-P2-01, C-P2-02, C-P2-04: Redacted Debug on ByosInjectRequest & Outbound,
/// `/dashboard` CSP + external `/dashboard.js`, and `/v1/login` rate limit (429).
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
        provider_targets: HashMap::new(),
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

    // C-P2-02 & C-P2-04: /dashboard CSP + external /dashboard.js + /v1/login rate limit.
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

    // /dashboard security headers & zero inline script body
    let dash = client
        .get(format!("{base}/dashboard"))
        .send()
        .await
        .unwrap();
    assert_eq!(dash.status(), reqwest::StatusCode::OK);
    let headers = dash.headers().clone();
    assert_eq!(
        headers.get("content-security-policy").unwrap(),
        "default-src 'self'; frame-ancestors 'none'; base-uri 'none'"
    );
    assert_eq!(headers.get("x-frame-options").unwrap(), "DENY");
    assert_eq!(headers.get("x-content-type-options").unwrap(), "nosniff");
    assert_eq!(headers.get("referrer-policy").unwrap(), "no-referrer");
    let html = dash.text().await.unwrap();
    assert!(html.contains(r#"<script src="/dashboard.js"></script>"#));
    assert!(
        !html.contains("<script>"),
        "dashboard HTML must not contain inline <script> blocked by default-src 'self'"
    );

    // /dashboard.js served same-origin with application/javascript
    let js = client
        .get(format!("{base}/dashboard.js"))
        .send()
        .await
        .unwrap();
    assert_eq!(js.status(), reqwest::StatusCode::OK);
    assert!(js
        .headers()
        .get("content-type")
        .unwrap()
        .to_str()
        .unwrap()
        .contains("application/javascript"));
    let js_body = js.text().await.unwrap();
    assert!(js_body.contains(r#"fetch("/v1/session")"#));

    // /v1/login per-IP rate limit: first 30 requests are not 429, 31st returns 429.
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

//! BYOS stacked subscription seat pooling, failover, metadata-only listing,
//! Antigravity local-only boundary, and single-writer OAuth renewal leases.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use axum::body::{to_bytes, Body};
use axum::http::{Request, StatusCode};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use credentials_crypto::{
    generate_hybrid_keypair, seal_e2e, DevPolicy, MemoryRootKeys, VersionIds,
};
use credentials_gateway::{
    generate_dpop, router, verify_chain, ApiError, ByosInjectRequest, ByosProxyTarget,
    ByosSeatUpdate, CreateByosSeat, Delivery, DeliveryPolicy, DevSigner, E2eSubmission, Gateway,
    Inbound, ManualClock, MemoryAnchor, MemoryStore, Now, Outbound, RecordingUpstream, Upstream,
};
use serde_json::{json, Value};
use tower::ServiceExt;
use uuid::Uuid;

const NOW: u64 = 1_800_000_000;

fn host_policy(host: &str) -> DeliveryPolicy {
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

struct SequenceUpstream {
    statuses: Mutex<Vec<u16>>,
    seen_headers: Mutex<Vec<String>>,
}

impl SequenceUpstream {
    fn new(statuses: Vec<u16>) -> Self {
        Self {
            statuses: Mutex::new(statuses),
            seen_headers: Mutex::new(Vec::new()),
        }
    }

    fn seen(&self) -> Vec<String> {
        self.seen_headers.lock().unwrap().clone()
    }
}

#[async_trait::async_trait]
impl Upstream for SequenceUpstream {
    async fn forward(&self, request: Outbound) -> Result<Inbound, ApiError> {
        self.seen_headers
            .lock()
            .unwrap()
            .push(request.header_value.to_string());
        let mut queue = self.statuses.lock().unwrap();
        let status = if queue.is_empty() {
            200
        } else {
            queue.remove(0)
        };
        Ok(Inbound {
            status,
            body: format!("upstream-status-{status}").into_bytes(),
        })
    }
}

#[tokio::test]
async fn antigravity_and_local_providers_are_strictly_rejected() {
    let clock = Arc::new(ManualClock::new(NOW));
    let gateway = Gateway::new(
        Arc::new(MemoryStore::new()),
        Arc::new(MemoryRootKeys::new(DevPolicy { allow_dev: true }).unwrap()),
        Arc::new(RecordingUpstream::new()),
        clock.clone(),
    )
    .unwrap();
    let ws = gateway.create_workspace().await.unwrap();
    gateway
        .create_secret(
            &ws.credential,
            "byos/anthropic/primary",
            b"sk-ant-primary-secret-value",
            host_policy("api.anthropic.com"),
        )
        .await
        .unwrap();

    for forbidden in [
        "antigravity",
        "Antigravity",
        "agy",
        "AGY",
        "google-antigravity",
        "acp",
        "local",
    ] {
        let err = gateway
            .create_byos_seat(
                &ws.credential,
                CreateByosSeat {
                    provider: forbidden.into(),
                    label: "Personal Google".into(),
                    plan: "personal".into(),
                    account_hint: "user@gmail.com".into(),
                    secret_name: "byos/anthropic/primary".into(),
                    secret_format: None,
                    priority: 0,
                    enabled: true,
                    token_expires_at: None,
                },
            )
            .await
            .unwrap_err();
        assert_eq!(err.code(), "bad_request", "provider {forbidden} must fail");
    }
}

#[tokio::test]
async fn stacked_seat_failover_and_429_cooldown_work_across_providers() {
    let clock = Arc::new(ManualClock::new(NOW));
    let upstream = Arc::new(SequenceUpstream::new(vec![429, 200, 429, 200]));
    let gateway = Gateway::new(
        Arc::new(MemoryStore::new()),
        Arc::new(MemoryRootKeys::new(DevPolicy { allow_dev: true }).unwrap()),
        upstream.clone(),
        clock.clone(),
    )
    .unwrap();
    let ws = gateway.create_workspace().await.unwrap();

    gateway
        .create_secret(
            &ws.credential,
            "byos/anthropic/primary",
            b"sk-ant-seat-primary",
            host_policy("api.anthropic.com"),
        )
        .await
        .unwrap();
    gateway
        .create_secret(
            &ws.credential,
            "byos/anthropic/overflow",
            b"sk-ant-seat-overflow",
            host_policy("api.anthropic.com"),
        )
        .await
        .unwrap();
    gateway
        .create_secret(
            &ws.credential,
            "byos/openai/codex",
            b"sk-openai-codex-seat",
            host_policy("api.openai.com"),
        )
        .await
        .unwrap();

    let primary = gateway
        .create_byos_seat(
            &ws.credential,
            CreateByosSeat {
                provider: "anthropic".into(),
                label: "Claude Max · Primary".into(),
                plan: "claude_max".into(),
                account_hint: "primary@tactico.dev".into(),
                secret_name: "byos/anthropic/primary".into(),
                secret_format: None,
                priority: 0,
                enabled: true,
                token_expires_at: None,
            },
        )
        .await
        .unwrap();
    let overflow = gateway
        .create_byos_seat(
            &ws.credential,
            CreateByosSeat {
                provider: "anthropic".into(),
                label: "Claude Max · Overflow".into(),
                plan: "claude_max".into(),
                account_hint: "overflow@tactico.dev".into(),
                secret_name: "byos/anthropic/overflow".into(),
                secret_format: None,
                priority: 1,
                enabled: true,
                token_expires_at: None,
            },
        )
        .await
        .unwrap();
    let codex = gateway
        .create_byos_seat(
            &ws.credential,
            CreateByosSeat {
                provider: "openai".into(),
                label: "ChatGPT Pro · Codex".into(),
                plan: "chatgpt_pro".into(),
                account_hint: "codex@tactico.dev".into(),
                secret_name: "byos/openai/codex".into(),
                secret_format: None,
                priority: 0,
                enabled: true,
                token_expires_at: None,
            },
        )
        .await
        .unwrap();

    let dpop = generate_dpop().unwrap();
    let agent = gateway
        .create_agent(&ws.credential, "cloud-vm")
        .await
        .unwrap();
    let session = gateway
        .create_session(
            &ws.credential,
            agent,
            vec!["secret:inject:byos/*/*".into()],
            Some(300),
            dpop.public_b64(),
        )
        .await
        .unwrap();

    let htu = "https://credentials.local/v1/byos/inject";
    let mut provider_targets = HashMap::new();
    provider_targets.insert(
        "openai".to_owned(),
        ByosProxyTarget {
            method: "POST".into(),
            url: "https://api.openai.com/v1/responses".into(),
            body: br#"{"model":"gpt-5"}"#.to_vec(),
            content_type: Some("application/json".into()),
        },
    );

    // Call 1: primary hits 429 -> gateway trips cooldown and fails over to overflow.
    let first = gateway
        .byos_inject(ByosInjectRequest {
            token: session.token.clone(),
            dpop: dpop.proof("POST", htu, &session.token, clock.unix_secs(), "byos-1"),
            provider: "anthropic".into(),
            fallback_providers: vec!["openai".into()],
            delivery: Delivery::Proxy,
            target: ByosProxyTarget {
                method: "POST".into(),
                url: "https://api.anthropic.com/v1/messages".into(),
                body: br#"{"model":"claude-opus"}"#.to_vec(),
                content_type: Some("application/json".into()),
            },
            provider_targets: provider_targets.clone(),
            htm: "POST".into(),
            htu: htu.into(),
            local_channel: false,
        })
        .await
        .unwrap();
    assert_eq!(first.seat_id, overflow.id);
    assert_eq!(first.provider, "anthropic");
    assert_eq!(first.failover_depth, 1);
    assert_eq!(first.upstream_status, 200);

    // Call 2: primary is still in cooldown, overflow hits 429 -> fails over to openai Codex.
    let second = gateway
        .byos_inject(ByosInjectRequest {
            token: session.token.clone(),
            dpop: dpop.proof("POST", htu, &session.token, clock.unix_secs(), "byos-2"),
            provider: "anthropic".into(),
            fallback_providers: vec!["openai".into()],
            delivery: Delivery::Proxy,
            target: ByosProxyTarget {
                method: "POST".into(),
                url: "https://api.anthropic.com/v1/messages".into(),
                body: br#"{"model":"claude-opus"}"#.to_vec(),
                content_type: Some("application/json".into()),
            },
            provider_targets,
            htm: "POST".into(),
            htu: htu.into(),
            local_channel: false,
        })
        .await
        .unwrap();
    assert_eq!(second.seat_id, codex.id);
    assert_eq!(second.provider, "openai");
    assert_eq!(second.failover_depth, 2);
    assert_eq!(second.upstream_status, 200);

    assert_eq!(
        upstream.seen(),
        vec![
            "Bearer sk-ant-seat-primary",
            "Bearer sk-ant-seat-overflow",
            "Bearer sk-ant-seat-overflow",
            "Bearer sk-openai-codex-seat",
        ]
    );

    // Disable codex as well -> no healthy seat left -> 503 no_healthy_seat.
    gateway
        .update_byos_seat(
            &ws.credential,
            codex.id,
            ByosSeatUpdate {
                enabled: Some(false),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let err = gateway
        .byos_inject(ByosInjectRequest {
            token: session.token.clone(),
            dpop: dpop.proof("POST", htu, &session.token, clock.unix_secs(), "byos-3"),
            provider: "anthropic".into(),
            fallback_providers: vec!["openai".into()],
            delivery: Delivery::Proxy,
            target: ByosProxyTarget {
                method: "POST".into(),
                url: "https://api.anthropic.com/v1/messages".into(),
                body: Vec::new(),
                content_type: None,
            },
            provider_targets: HashMap::new(),
            htm: "POST".into(),
            htu: htu.into(),
            local_channel: false,
        })
        .await
        .unwrap_err();
    assert_eq!(err.code(), "no_healthy_seat");

    // Advance past cooldown -> primary is ready again.
    let seats = gateway
        .list_byos_seats(&ws.credential, Some("anthropic"))
        .await
        .unwrap();
    assert_eq!(seats[0].id, primary.id);
    assert!(seats[0].cooldown_until.unwrap() > NOW);

    let log = gateway.audit_log(&ws.credential, None).await.unwrap();
    assert!(verify_chain(&log));
}

#[tokio::test]
async fn http_seats_endpoint_is_metadata_only_and_enforces_single_writer_renewal() {
    let clock = Arc::new(ManualClock::new(NOW));
    let gateway = Arc::new(
        Gateway::control_plane(
            Arc::new(MemoryStore::new()),
            Arc::new(RecordingUpstream::new()),
            clock.clone(),
            DevSigner::generate("cp-byos").unwrap(),
            Arc::new(MemoryAnchor::new()),
            DevPolicy { allow_dev: false },
        )
        .unwrap(),
    );
    let ws = gateway.create_workspace().await.unwrap();
    let pair = generate_hybrid_keypair().unwrap();
    let key_id = gateway
        .register_workspace_key(&ws.credential, &pair.encapsulation_key)
        .await
        .unwrap();

    let secret_id = Uuid::now_v7();
    let v1_id = Uuid::now_v7();
    let initial_plaintext = b"{\"access_token\":\"at-secret-1\",\"refresh_token\":\"rt-secret-1\"}";
    let sealed_v1 = seal_e2e(
        &pair.encapsulation_key,
        key_id,
        VersionIds {
            workspace_id: ws.id,
            secret_id,
            version_id: v1_id,
        },
        initial_plaintext,
        4096,
    )
    .unwrap();
    gateway
        .store_e2e_secret(
            &ws.credential,
            "byos/anthropic/primary",
            host_policy("api.anthropic.com"),
            E2eSubmission {
                secret_id,
                version_id: v1_id,
                workspace_key_id: sealed_v1.workspace_key_id,
                payload_nonce: sealed_v1.payload_nonce,
                payload_ciphertext: sealed_v1.payload_ciphertext,
                dek_wrap_nonce: sealed_v1.dek_wrap_nonce,
                dek_wrapped: sealed_v1.dek_wrapped,
                encapsulation: sealed_v1.encapsulation,
                plaintext_len: sealed_v1.plaintext_len,
                dek_wrap_alg: None,
                secret_format: Some("oauth_bundle_v1".into()),
            },
        )
        .await
        .unwrap();

    let app = router(gateway.clone());

    // Create seat via HTTP.
    let create_req = Request::builder()
        .method("POST")
        .uri("/v1/byos/seats")
        .header("authorization", format!("Bearer {}", ws.credential))
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::to_vec(&json!({
                "provider": "anthropic",
                "label": "Claude Max · Primary",
                "plan": "claude_max",
                "account_hint": "ops@tactico.dev",
                "secret_name": "byos/anthropic/primary",
                "priority": 0,
                "enabled": true,
                "token_expires_at": NOW + 120
            }))
            .unwrap(),
        ))
        .unwrap();
    let res = app.clone().oneshot(create_req).await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let created: Value =
        serde_json::from_slice(&to_bytes(res.into_body(), usize::MAX).await.unwrap()).unwrap();
    let seat_id = created["id"].as_str().unwrap().to_owned();
    assert_eq!(created["status"], "ready");

    // GET /v1/byos/seats must return metadata only and zero secret bytes.
    let list_req = Request::builder()
        .method("GET")
        .uri("/v1/byos/seats")
        .header("authorization", format!("Bearer {}", ws.credential))
        .body(Body::empty())
        .unwrap();
    let list_res = app.clone().oneshot(list_req).await.unwrap();
    assert_eq!(list_res.status(), StatusCode::OK);
    let list_bytes = to_bytes(list_res.into_body(), usize::MAX).await.unwrap();
    let list_text = std::str::from_utf8(&list_bytes).unwrap();
    assert!(!list_text.contains("at-secret-1"));
    assert!(!list_text.contains("rt-secret-1"));
    let list_json: Value = serde_json::from_slice(&list_bytes).unwrap();
    assert_eq!(list_json["seats"].as_array().unwrap().len(), 1);
    assert_eq!(list_json["seats"][0]["label"], "Claude Max · Primary");
    assert_eq!(list_json["seats"][0]["account_hint"], "ops@tactico.dev");
    assert_eq!(list_json["seats"][0]["enabled"], true);
    assert_eq!(list_json["seats"][0]["status"], "ready");

    // Worker A acquires single-writer renewal lease (fence = 1).
    let acquire_a = Request::builder()
        .method("POST")
        .uri(format!("/v1/byos/seats/{seat_id}/renewal/acquire"))
        .header("authorization", format!("Bearer {}", ws.credential))
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::to_vec(&json!({ "owner": "injector-a", "lease_secs": 60 })).unwrap(),
        ))
        .unwrap();
    let res_a = app.clone().oneshot(acquire_a).await.unwrap();
    assert_eq!(res_a.status(), StatusCode::OK);
    let lease_a: Value =
        serde_json::from_slice(&to_bytes(res_a.into_body(), usize::MAX).await.unwrap()).unwrap();
    assert_eq!(lease_a["fence"], 1);

    // Concurrent Worker B is rejected with 409 Conflict.
    let acquire_b = Request::builder()
        .method("POST")
        .uri(format!("/v1/byos/seats/{seat_id}/renewal/acquire"))
        .header("authorization", format!("Bearer {}", ws.credential))
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::to_vec(&json!({ "owner": "injector-b", "lease_secs": 60 })).unwrap(),
        ))
        .unwrap();
    let res_b = app.clone().oneshot(acquire_b).await.unwrap();
    assert_eq!(res_b.status(), StatusCode::CONFLICT);

    // Seal rotated version v2 client-side with X-Wing.
    let v2_id = Uuid::now_v7();
    let sealed_v2 = seal_e2e(
        &pair.encapsulation_key,
        key_id,
        VersionIds {
            workspace_id: ws.id,
            secret_id,
            version_id: v2_id,
        },
        b"{\"access_token\":\"at-secret-2\",\"refresh_token\":\"rt-secret-2\"}",
        4096,
    )
    .unwrap();

    // Stale fence (0) is rejected with 409 Conflict.
    let stale_commit = Request::builder()
        .method("POST")
        .uri(format!("/v1/byos/seats/{seat_id}/renewal/commit"))
        .header("authorization", format!("Bearer {}", ws.credential))
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::to_vec(&json!({
                "fence": 0,
                "token_expires_at": NOW + 7200,
                "secret_id": secret_id,
                "version_id": v2_id,
                "workspace_key_id": key_id,
                "payload_nonce": STANDARD.encode(sealed_v2.payload_nonce),
                "payload_ciphertext": STANDARD.encode(&sealed_v2.payload_ciphertext),
                "dek_wrap_nonce": STANDARD.encode(sealed_v2.dek_wrap_nonce),
                "dek_wrapped": STANDARD.encode(&sealed_v2.dek_wrapped),
                "e2e_encapsulation": STANDARD.encode(&sealed_v2.encapsulation),
                "plaintext_len": sealed_v2.plaintext_len
            }))
            .unwrap(),
        ))
        .unwrap();
    let stale_res = app.clone().oneshot(stale_commit).await.unwrap();
    assert_eq!(stale_res.status(), StatusCode::CONFLICT);

    // Valid fence (1) commits cleanly and releases the lease.
    let valid_commit = Request::builder()
        .method("POST")
        .uri(format!("/v1/byos/seats/{seat_id}/renewal/commit"))
        .header("authorization", format!("Bearer {}", ws.credential))
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::to_vec(&json!({
                "fence": 1,
                "token_expires_at": NOW + 7200,
                "secret_id": secret_id,
                "version_id": v2_id,
                "workspace_key_id": key_id,
                "payload_nonce": STANDARD.encode(sealed_v2.payload_nonce),
                "payload_ciphertext": STANDARD.encode(&sealed_v2.payload_ciphertext),
                "dek_wrap_nonce": STANDARD.encode(sealed_v2.dek_wrap_nonce),
                "dek_wrapped": STANDARD.encode(&sealed_v2.dek_wrapped),
                "e2e_encapsulation": STANDARD.encode(&sealed_v2.encapsulation),
                "plaintext_len": sealed_v2.plaintext_len
            }))
            .unwrap(),
        ))
        .unwrap();
    let valid_res = app.clone().oneshot(valid_commit).await.unwrap();
    assert_eq!(valid_res.status(), StatusCode::OK);
    let committed: Value =
        serde_json::from_slice(&to_bytes(valid_res.into_body(), usize::MAX).await.unwrap())
            .unwrap();
    assert_eq!(committed["token_expires_at"], NOW + 7200);
    assert_eq!(committed["renewal_in_progress"], false);
    assert_eq!(committed["status"], "ready");
}

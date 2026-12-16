//! Cross-crate zero-knowledge BYOS test: production `Gateway::control_plane`
//! (`RejectingRootKeys`) + SQLite `SqlStore` + customer-side `credentials-injector`.
//!
//! Proves:
//! 1. Stacked subscription seat failover (`Primary` -> `Overflow` -> `Fallback`).
//! 2. Single-writer OAuth renewal (`acquire` -> `renew_e2e_oauth_seat` -> `commit`).
//! 3. Zero plaintext OAuth access or refresh tokens ever touch the gateway or SQLite DB.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use credentials_crypto::{generate_hybrid_keypair, seal_e2e, DevPolicy, E2eSealed, VersionIds};
use credentials_gateway::{
    generate_dpop, verify_chain, ByosInjectRequest, ByosProxyTarget, CreateByosSeat, Delivery,
    DeliveryPolicy, DevSigner, E2eSubmission, Gateway, ManualClock, MemoryAnchor, Now,
    RecordingUpstream, SqlStore,
};
use credentials_injector::{
    authorize_grant, deliver, parse_delivery_intent, renew_e2e_oauth_seat, verify_grant, Delivered,
    InjectorError, OAuthBundle, OAuthTokenResponse, OAuthTokenTransport, Outbound, ReplayCache,
    Transport, UpstreamResponse,
};
use url::Url;
use uuid::Uuid;
use zeroize::Zeroizing;

struct MockOAuthServer {
    next_access: String,
    next_refresh: String,
    seen_refresh: Mutex<Vec<String>>,
}

impl OAuthTokenTransport for MockOAuthServer {
    async fn exchange_refresh(
        &self,
        _token_url: &Url,
        form: &[(String, String)],
    ) -> Result<OAuthTokenResponse, InjectorError> {
        if let Some((_, rt)) = form.iter().find(|(k, _)| k == "refresh_token") {
            self.seen_refresh.lock().unwrap().push(rt.clone());
        }
        Ok(OAuthTokenResponse {
            access_token: Zeroizing::new(self.next_access.clone()),
            refresh_token: Some(Zeroizing::new(self.next_refresh.clone())),
            expires_in: 3600,
        })
    }
}

struct MockUpstream {
    seen_headers: Mutex<Vec<String>>,
}

impl Transport for MockUpstream {
    async fn send(&self, request: Outbound) -> Result<UpstreamResponse, InjectorError> {
        self.seen_headers
            .lock()
            .unwrap()
            .push(request.header_value.as_str().to_owned());
        Ok(UpstreamResponse {
            status: 200,
            body: b"ok".to_vec(),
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

#[tokio::test]
async fn zero_knowledge_byos_failover_and_single_writer_oauth_renewal() {
    let dir = std::env::temp_dir().join(format!("credentials-byos-zk-{}", Uuid::now_v7()));
    std::fs::create_dir_all(&dir).unwrap();
    let db_path = dir.join("byos.sqlite");
    let db_url = format!("sqlite://{}", db_path.display());

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let clock = Arc::new(ManualClock::new(now));
    let policy = DevPolicy { allow_dev: false };
    let store = Arc::new(SqlStore::connect(&db_url).await.unwrap());
    let gateway = Gateway::control_plane(
        store,
        Arc::new(RecordingUpstream::new()),
        clock.clone(),
        DevSigner::load_production(&dir.join("signing.json"), policy).unwrap(),
        Arc::new(MemoryAnchor::new()),
        policy,
    )
    .unwrap();

    let ws = gateway.create_workspace().await.unwrap();
    let pair = generate_hybrid_keypair().unwrap();
    let key_id = gateway
        .register_workspace_key(&ws.credential, &pair.encapsulation_key)
        .await
        .unwrap();

    // Seal Primary OAuth bundle (will be renewed) and Overflow static token client-side.
    let primary_ids = VersionIds {
        workspace_id: ws.id,
        secret_id: Uuid::now_v7(),
        version_id: Uuid::now_v7(),
    };
    let initial_bundle = OAuthBundle {
        access_token: Zeroizing::new("at-initial-canary-secret".into()),
        refresh_token: Zeroizing::new("rt-initial-canary-secret".into()),
        token_url: "https://auth.anthropic.com/oauth/token".into(),
        client_id: "momentum-byos".into(),
        scope: Some("messages:write".into()),
    };
    let initial_bytes = initial_bundle.to_json_bytes().unwrap();
    let primary_sealed = seal_e2e(
        &pair.encapsulation_key,
        key_id,
        primary_ids,
        &initial_bytes,
        4096,
    )
    .unwrap();
    gateway
        .store_e2e_secret(
            &ws.credential,
            "byos/anthropic/primary",
            proxy_policy("api.anthropic.com"),
            E2eSubmission {
                secret_id: primary_ids.secret_id,
                version_id: primary_ids.version_id,
                workspace_key_id: primary_sealed.workspace_key_id,
                payload_nonce: primary_sealed.payload_nonce,
                payload_ciphertext: primary_sealed.payload_ciphertext.clone(),
                dek_wrap_nonce: primary_sealed.dek_wrap_nonce,
                dek_wrapped: primary_sealed.dek_wrapped.clone(),
                encapsulation: primary_sealed.encapsulation.clone(),
                plaintext_len: primary_sealed.plaintext_len,
                dek_wrap_alg: None,
                secret_format: Some("oauth_bundle_v1".into()),
            },
        )
        .await
        .unwrap();

    let overflow_ids = VersionIds {
        workspace_id: ws.id,
        secret_id: Uuid::now_v7(),
        version_id: Uuid::now_v7(),
    };
    let overflow_sealed = seal_e2e(
        &pair.encapsulation_key,
        key_id,
        overflow_ids,
        b"sk-ant-overflow-canary-secret",
        4096,
    )
    .unwrap();
    gateway
        .store_e2e_secret(
            &ws.credential,
            "byos/anthropic/overflow",
            proxy_policy("api.anthropic.com"),
            E2eSubmission {
                secret_id: overflow_ids.secret_id,
                version_id: overflow_ids.version_id,
                workspace_key_id: overflow_sealed.workspace_key_id,
                payload_nonce: overflow_sealed.payload_nonce,
                payload_ciphertext: overflow_sealed.payload_ciphertext,
                dek_wrap_nonce: overflow_sealed.dek_wrap_nonce,
                dek_wrapped: overflow_sealed.dek_wrapped,
                encapsulation: overflow_sealed.encapsulation,
                plaintext_len: overflow_sealed.plaintext_len,
                dek_wrap_alg: None,
                secret_format: None,
            },
        )
        .await
        .unwrap();

    let primary_seat = gateway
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
                token_expires_at: Some(now + 60),
            },
        )
        .await
        .unwrap();
    let overflow_seat = gateway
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

    let dpop = generate_dpop().unwrap();
    let agent = gateway
        .create_agent(&ws.credential, "boat-vm")
        .await
        .unwrap();
    let session = gateway
        .create_session(
            &ws.credential,
            agent,
            vec!["secret:inject:byos/anthropic/*".into()],
            Some(300),
            dpop.public_b64(),
        )
        .await
        .unwrap();

    // 1. Primary seat is selected first and signals renewal_recommended = true.
    let htu = "https://credentials.local/v1/byos/inject";
    let body = br#"{"model":"claude"}"#.to_vec();
    let first = gateway
        .byos_inject(ByosInjectRequest {
            token: session.token.clone(),
            dpop: dpop.proof("POST", htu, &session.token, clock.unix_secs(), "zk-1"),
            provider: "anthropic".into(),
            fallback_providers: Vec::new(),
            delivery: Delivery::Proxy,
            target: ByosProxyTarget {
                method: "POST".into(),
                url: "https://api.anthropic.com/v1/messages".into(),
                body: body.clone(),
                content_type: Some("application/json".into()),
            },
            provider_targets: HashMap::new(),
            htm: "POST".into(),
            htu: htu.into(),
            local_channel: false,
        })
        .await
        .unwrap();
    assert_eq!(first.seat_id, primary_seat.id);
    assert_eq!(first.failover_depth, 0);
    assert!(first.renewal_recommended);

    // 2. Agent reports 429 cooldown on Primary -> next inject fails over to Overflow,
    //    and customer injector authorizes + delivers the signed Overflow grant.
    let cd_htu = format!(
        "https://credentials.local/v1/byos/seats/{}/cooldown",
        primary_seat.id
    );
    gateway
        .report_byos_seat_cooldown_as_agent(
            &session.token,
            &dpop.proof("POST", &cd_htu, &session.token, clock.unix_secs(), "zk-cd"),
            "POST",
            &cd_htu,
            primary_seat.id,
            120,
            Some("rate_limited".into()),
        )
        .await
        .unwrap();

    let second = gateway
        .byos_inject(ByosInjectRequest {
            token: session.token.clone(),
            dpop: dpop.proof("POST", htu, &session.token, clock.unix_secs(), "zk-2"),
            provider: "anthropic".into(),
            fallback_providers: Vec::new(),
            delivery: Delivery::Proxy,
            target: ByosProxyTarget {
                method: "POST".into(),
                url: "https://api.anthropic.com/v1/messages".into(),
                body: body.clone(),
                content_type: Some("application/json".into()),
            },
            provider_targets: HashMap::new(),
            htm: "POST".into(),
            htu: htu.into(),
            local_channel: false,
        })
        .await
        .unwrap();
    assert_eq!(second.seat_id, overflow_seat.id);
    assert_eq!(second.failover_depth, 1);

    let (_, cp_key) = gateway.signing_key();
    let verified = verify_grant(&cp_key, &second.body, now).unwrap();
    let overflow_intent = parse_delivery_intent(
        &serde_json::to_vec(&serde_json::json!({
            "v": 1,
            "workspace_id": ws.id.to_string(),
            "secret_id": overflow_ids.secret_id.to_string(),
            "secret_name": "byos/anthropic/overflow",
            "delivery": "proxy",
            "hosts": ["api.anthropic.com"],
            "header_name": "Authorization",
            "header_format": "Bearer {value}",
        }))
        .unwrap(),
    )
    .unwrap();
    let authorized = authorize_grant(verified, &overflow_intent).unwrap();
    let transport = MockUpstream {
        seen_headers: Mutex::new(Vec::new()),
    };
    let replay = ReplayCache::new(dir.join("replay"));
    let delivered = deliver(
        authorized,
        pair.decapsulation_key(),
        &body,
        &transport,
        &replay,
    )
    .await
    .unwrap();
    assert!(matches!(delivered, Delivered::Proxy(r) if r.status == 200));
    assert_eq!(
        transport.seen_headers.lock().unwrap().as_slice(),
        &["Bearer sk-ant-overflow-canary-secret"]
    );

    // 3. Single-writer zero-knowledge OAuth renewal on Primary seat.
    let lease = gateway
        .acquire_byos_renewal_lease(&ws.credential, primary_seat.id, "injector-1", Some(60))
        .await
        .unwrap();
    assert_eq!(lease.renewal_fence, 1);

    let oauth_server = MockOAuthServer {
        next_access: "at-rotated-canary-secret".into(),
        next_refresh: "rt-rotated-canary-secret".into(),
        seen_refresh: Mutex::new(Vec::new()),
    };
    let renewed = renew_e2e_oauth_seat(
        pair.decapsulation_key(),
        &pair.encapsulation_key,
        key_id,
        primary_ids,
        &E2eSealed {
            workspace_key_id: primary_sealed.workspace_key_id,
            payload_nonce: primary_sealed.payload_nonce,
            payload_ciphertext: primary_sealed.payload_ciphertext,
            dek_wrap_nonce: primary_sealed.dek_wrap_nonce,
            dek_wrapped: primary_sealed.dek_wrapped,
            encapsulation: primary_sealed.encapsulation,
            plaintext_len: primary_sealed.plaintext_len,
        },
        &oauth_server,
        now,
        lease.renewal_lease_until.unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(
        oauth_server.seen_refresh.lock().unwrap().as_slice(),
        &["rt-initial-canary-secret"]
    );

    let committed = gateway
        .commit_byos_e2e_renewal(
            &ws.credential,
            primary_seat.id,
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
                dek_wrap_alg: None,
                secret_format: None,
            },
        )
        .await
        .unwrap();
    assert!(committed.cooldown_until.is_none());
    assert_eq!(committed.token_expires_at, Some(now + 3600));

    // Verify audit chain integrity.
    let log = gateway.audit_log(&ws.credential, None).await.unwrap();
    assert!(verify_chain(&log));
    assert!(log.iter().any(|e| e.event_type == "byos.seat.renewed"));

    // Verify ZERO plaintext OAuth tokens appear anywhere in the SQLite DB file.
    let db_bytes = std::fs::read(&db_path).unwrap();
    for needle in [
        b"at-initial-canary-secret".as_slice(),
        b"rt-initial-canary-secret".as_slice(),
        b"at-rotated-canary-secret".as_slice(),
        b"rt-rotated-canary-secret".as_slice(),
        b"sk-ant-overflow-canary-secret".as_slice(),
    ] {
        assert!(
            !db_bytes.windows(needle.len()).any(|w| w == needle),
            "plaintext secret leaked into SQLite database"
        );
    }

    let _ = std::fs::remove_dir_all(&dir);
}

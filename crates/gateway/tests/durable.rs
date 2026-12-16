//! A sealed secret survives a process restart, on SQLite and on Postgres.

use std::sync::Arc;

use credentials_crypto::{
    kem_suite, sig_suite, DevFileRootKeys, DevPolicy, KemSuiteId, SigSuiteId,
};
use credentials_gateway::{
    checkpoint_message, generate_dpop, verify_chain, Clock, CreateByosSeat, Delivery,
    DeliveryPolicy, DevSigner, Gateway, InjectRequest, Now, SqlStore,
};
use uuid::Uuid;

fn policy() -> DeliveryPolicy {
    DeliveryPolicy {
        header_name: Some("Authorization".into()),
        header_format: Some("Bearer {value}".into()),
        env_name: None,
        hosts: vec!["api.openai.com".into()],
        allow_proxy: true,
        allow_header: false,
        allow_env: false,
    }
}

struct Paths {
    dir: std::path::PathBuf,
}

impl Drop for Paths {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

async fn round_trip(database_url: &str, dir: &std::path::Path) {
    let keys = dir.join("keys.json");
    let signer_path = dir.join("signer.json");
    let plaintext = br#"{"access_token":"sk-restart-value","refresh_token":"rt-restart-value"}"#;
    let kms = Arc::new(DevFileRootKeys::open(&keys, DevPolicy { allow_dev: true }).unwrap());
    let signer = DevSigner::load_or_create(&signer_path, DevPolicy { allow_dev: true }).unwrap();
    let upstream = Arc::new(credentials_gateway::RecordingUpstream::new());
    let clock = Arc::new(Clock);
    let store = Arc::new(SqlStore::connect(database_url).await.unwrap());
    let gateway =
        Gateway::with_signer(store, kms.clone(), upstream.clone(), clock.clone(), signer).unwrap();
    let created = gateway.create_workspace().await.unwrap();
    gateway
        .create_secret_with_format(
            &created.credential,
            "prod/openai/api_key",
            plaintext,
            policy(),
            Some("oauth_bundle_v1"),
        )
        .await
        .unwrap();
    let seat = gateway
        .create_byos_seat(
            &created.credential,
            CreateByosSeat {
                provider: "openai".into(),
                label: "ChatGPT Pro · Primary".into(),
                plan: "chatgpt_pro".into(),
                account_hint: "durable@tactico.dev".into(),
                secret_name: "prod/openai/api_key".into(),
                secret_format: None,
                priority: 0,
                enabled: true,
                token_expires_at: Some(clock.unix_secs() + 3600),
            },
        )
        .await
        .unwrap();
    let lease = gateway
        .acquire_byos_renewal_lease(&created.credential, seat.id, "worker-durable", Some(60))
        .await
        .unwrap();
    assert_eq!(lease.renewal_fence, 1);
    let dpop = generate_dpop().unwrap();
    let agent = gateway
        .create_agent(&created.credential, "runner")
        .await
        .unwrap();
    let session = gateway
        .create_session(
            &created.credential,
            agent,
            vec!["secret:inject:prod/openai/api_key".into()],
            Some(300),
            dpop.public_b64(),
        )
        .await
        .unwrap();
    let crd3_pair = kem_suite(KemSuiteId::X25519MlKem768Hqc192)
        .generate_keypair()
        .unwrap();
    let crd3_key_id = gateway
        .register_workspace_key_with_suite(
            &created.credential,
            &crd3_pair.encapsulation_key,
            "x25519-mlkem768-hqc192",
        )
        .await
        .unwrap();
    gateway.shutdown().await.unwrap();
    drop(gateway);

    let signer = DevSigner::load_or_create(&signer_path, DevPolicy { allow_dev: true }).unwrap();
    let store = Arc::new(SqlStore::connect(database_url).await.unwrap());
    let gateway =
        Gateway::with_signer(store, kms, upstream.clone(), clock.clone(), signer).unwrap();
    let htu = "https://credentials.local/v1/inject";
    let proof = dpop.proof(
        "POST",
        htu,
        &session.token,
        clock.unix_secs(),
        "proof-restart",
    );
    let response = gateway
        .inject(InjectRequest {
            token: session.token,
            dpop: proof,
            secret: "prod/openai/api_key".into(),
            delivery: Delivery::Proxy,
            method: "POST".into(),
            url: "https://api.openai.com/v1/chat/completions".into(),
            body: Vec::new(),
            htm: "POST".into(),
            htu: htu.into(),
            local_channel: false,
            content_type: None,
        })
        .await
        .unwrap();
    assert_eq!(response.upstream_status, 200);
    assert_eq!(
        upstream.last_value().as_deref(),
        Some("Bearer sk-restart-value")
    );
    let log = gateway.audit_log(&created.credential, None).await.unwrap();
    assert!(verify_chain(&log));
    assert!(log.iter().any(|event| event.event_type == "secret.write"));
    assert!(log
        .iter()
        .any(|event| event.event_type == "secret.access.delivered"));
    assert!(log
        .iter()
        .any(|event| event.event_type == "byos.seat.created"));
    let persisted_seats = gateway
        .list_byos_seats(&created.credential, Some("openai"))
        .await
        .unwrap();
    assert_eq!(persisted_seats.len(), 1);
    assert_eq!(persisted_seats[0].id, seat.id);
    assert_eq!(persisted_seats[0].renewal_fence, 1);
    // Single-writer lease survives process restart across SQLite and Postgres.
    let conflict = gateway
        .acquire_byos_renewal_lease(&created.credential, seat.id, "worker-2", Some(60))
        .await
        .unwrap_err();
    assert_eq!(conflict.code(), "conflict");

    // Migration 0007: workspace_keys.kem_suite and hybrid PQ audit checkpoint
    // survive process restart across SQLite and Postgres.
    let persisted_key = gateway.registered_key(&created.credential).await.unwrap();
    assert_eq!(persisted_key.id, crd3_key_id);
    assert_eq!(persisted_key.kem_suite, "x25519-mlkem768-hqc192");
    assert_eq!(persisted_key.encapsulation_key, crd3_pair.encapsulation_key);

    let checkpoint = gateway
        .latest_checkpoint(&created.credential)
        .await
        .unwrap()
        .expect("checkpoint published before restart");
    assert_eq!(
        checkpoint.pq_alg.as_deref(),
        Some(SigSuiteId::Ed25519SlhDsaShake128f.as_str())
    );
    let pq_sig = checkpoint
        .pq_signature
        .as_deref()
        .expect("hybrid PQ checkpoint signature persisted");
    let (_, _, root_pq_pk) = gateway.hybrid_signing_keys();
    let msg = checkpoint_message(
        checkpoint.workspace_id,
        checkpoint.seq,
        &checkpoint.tip_hash,
    );
    sig_suite(SigSuiteId::Ed25519SlhDsaShake128f)
        .verify(root_pq_pk, &msg, pq_sig)
        .expect("persisted SLH-DSA hybrid checkpoint signature verifies after restart");
}

#[tokio::test]
async fn sqlite_restart_keeps_the_secret_and_omits_plaintext() {
    let dir = std::env::temp_dir().join(format!("credentials-sql-{}", Uuid::now_v7()));
    std::fs::create_dir_all(&dir).unwrap();
    let _guard = Paths { dir: dir.clone() };
    let db = dir.join("cred.sqlite");
    let url = format!("sqlite://{}", db.display());
    round_trip(&url, &dir).await;
    let bytes = std::fs::read(&db).unwrap();
    assert!(!bytes
        .windows(b"sk-restart-value".len())
        .any(|window| window == b"sk-restart-value"));
    assert!(DevSigner::load_or_create(
        dir.join("signer.json").as_path(),
        DevPolicy { allow_dev: false }
    )
    .is_err());
}

#[tokio::test]
async fn postgres_restart_keeps_the_secret() {
    let Some(admin) = std::env::var("CREDENTIALS_TEST_POSTGRES").ok() else {
        return;
    };
    let name = format!("cred_{}", Uuid::now_v7().simple());
    let admin_pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(1)
        .connect(&admin)
        .await
        .unwrap();
    sqlx::query(&format!("CREATE DATABASE {name}"))
        .execute(&admin_pool)
        .await
        .unwrap();
    let mut url = url::Url::parse(&admin).unwrap();
    url.set_path(&name);
    let dir = std::env::temp_dir().join(format!("credentials-pg-{}", Uuid::now_v7()));
    std::fs::create_dir_all(&dir).unwrap();
    let _guard = Paths { dir: dir.clone() };
    round_trip(url.as_str(), &dir).await;
    sqlx::query(&format!("DROP DATABASE {name}"))
        .execute(&admin_pool)
        .await
        .unwrap();
}

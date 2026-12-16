//! Dev gateway process.
//!
//! Binds to `127.0.0.1:8080` unless `CREDENTIALS_LISTEN` is set. Root keys go
//! in `CREDENTIALS_DEV_KEYS` (default `.credentials-dev-keys.json`). The dev
//! signer seed goes in `CREDENTIALS_DEV_SIGNER` (default
//! `.credentials-dev-signer.json`). Rows go in `CREDENTIALS_DATABASE_URL`
//! (default a SQLite file beside the process). Those files hold raw key
//! material and are not a production KMS. `CREDENTIALS_ENV=production`
//! starts the control plane instead: no dev key file, no dev signer, and
//! no dev audit anchor. That process cannot unwrap secrets.
//!
//! Production also requires `CREDENTIALS_PUBLIC_URL` (the https origin DPoP
//! proofs are bound to) and authenticated Postgres TLS unless an explicit
//! private-network database override is set. A non-loopback listener needs
//! an operator token of at least 16 characters.
//!
//! Workspace creation on this listener is unauthenticated so a local process
//! can bootstrap. Do not expose the port beyond loopback.

use std::net::SocketAddr;
use std::sync::Arc;

use credentials_crypto::{DevFileRootKeys, DevPolicy};
use credentials_gateway::{
    serve_with, Clock, DevFileAnchor, DevSigner, FileAnchor, Gateway, HttpUpstream, SqlStore,
};

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .fmt_fields(credentials_gateway::redacting_fields())
        .init();

    let policy = DevPolicy::from_env().unwrap_or_else(|err| {
        eprintln!("{err}");
        std::process::exit(1);
    });
    let mut gateway = if policy.allow_dev {
        build_dev(policy).await
    } else {
        build_production(policy).await
    };
    if let Ok(issuer) = std::env::var("CREDENTIALS_ISSUER") {
        gateway.set_issuer(issuer);
    }
    if let Ok(audience) = std::env::var("CREDENTIALS_AUDIENCE") {
        gateway.set_audience(audience);
    }
    match std::env::var("CREDENTIALS_PUBLIC_URL") {
        Ok(raw) => match public_origin(&raw, policy.allow_dev) {
            Ok(origin) => gateway.set_public_origin(Some(origin)),
            Err(err) => {
                eprintln!("CREDENTIALS_PUBLIC_URL: {err}");
                std::process::exit(1);
            }
        },
        Err(_) if !policy.allow_dev => {
            eprintln!(
                "CREDENTIALS_PUBLIC_URL is required in production (for example \
                 https://secrets.example.com). DPoP proofs are bound to it instead of the \
                 client-supplied Host header"
            );
            std::process::exit(1);
        }
        Err(_) => {}
    }
    let public_url = gateway.public_origin().map(str::to_owned);
    let gateway = Arc::new(gateway);

    let addr: SocketAddr = std::env::var("CREDENTIALS_LISTEN")
        .unwrap_or_else(|_| "127.0.0.1:8080".into())
        .parse()
        .unwrap_or_else(|_| {
            eprintln!("CREDENTIALS_LISTEN is not a socket address");
            std::process::exit(1);
        });
    let operator_token = std::env::var("CREDENTIALS_OPERATOR_TOKEN").ok();
    if requires_operator_token(policy.allow_dev, addr, operator_token.as_deref()) {
        if let Err(err) = check_operator_token(operator_token.as_deref()) {
            eprintln!("{err}");
            std::process::exit(1);
        }
    }

    let poller = Arc::clone(&gateway);
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(std::time::Duration::from_secs(30));
        loop {
            interval.tick().await;
            if let Err(err) = poller.publish_checkpoints().await {
                tracing::error!(error = %err, "audit checkpoint failed");
            }
            if let Err(err) = poller.poll_shreds().await {
                tracing::error!(error = %err, "deletion poller failed");
            }
            if let Err(err) = poller.resume_rewrap_jobs().await {
                tracing::error!(error = %err, "rewrap job failed");
            }
            if let Err(err) = poller.purge_dpop().await {
                tracing::error!(error = %err, "dpop purge failed");
            }
        }
    });

    if let Ok(directory) = std::env::var("CREDENTIALS_LOCAL_DIR") {
        #[cfg(unix)]
        {
            let local = Arc::clone(&gateway);
            tokio::spawn(async move {
                if let Err(err) = credentials_gateway::serve_local(local, directory.into()).await {
                    tracing::error!(error = %err, "local channel stopped");
                }
            });
        }
        #[cfg(not(unix))]
        {
            let _ = directory;
            eprintln!("CREDENTIALS_LOCAL_DIR is only supported on unix");
            std::process::exit(1);
        }
    }

    let require_hybrid = match std::env::var("TLS_REQUIRE_HYBRID") {
        Ok(value) => parse_tls_require_hybrid(Some(&value), policy.allow_dev),
        Err(std::env::VarError::NotPresent) => parse_tls_require_hybrid(None, policy.allow_dev),
        Err(std::env::VarError::NotUnicode(_)) => Err("TLS_REQUIRE_HYBRID must be valid Unicode"),
    }
    .unwrap_or_else(|err| {
        eprintln!("{err}");
        std::process::exit(1);
    });
    let configured_tls = tls_paths(
        std::env::var("CREDENTIALS_TLS_CERT").ok(),
        std::env::var("CREDENTIALS_TLS_KEY").ok(),
        policy.allow_dev,
        require_hybrid,
    )
    .unwrap_or_else(|err| {
        eprintln!("{err}");
        std::process::exit(1);
    });
    let login = oidc_login(addr, configured_tls.is_some(), public_url.as_deref());
    if let Some((cert_path, key_path)) = configured_tls {
        let certs = match load_certs(&cert_path) {
            Ok(certs) => certs,
            Err(err) => {
                eprintln!("tls cert: {err}");
                std::process::exit(1);
            }
        };
        let key = match load_key(&key_path) {
            Ok(key) => key,
            Err(err) => {
                eprintln!("tls key: {err}");
                std::process::exit(1);
            }
        };
        // The whole chain is served: leaf first, then intermediates.
        if let Err(err) = credentials_gateway::serve_tls(
            gateway,
            addr,
            operator_token,
            certs,
            key,
            require_hybrid,
            login,
        )
        .await
        {
            eprintln!("tls server: {err}");
            std::process::exit(1);
        }
        return;
    }

    if let Some(login) = login {
        let app = credentials_gateway::router_with_login(gateway, operator_token, login);
        let listener = match tokio::net::TcpListener::bind(addr).await {
            Ok(listener) => listener,
            Err(err) => {
                eprintln!("server: {err}");
                std::process::exit(1);
            }
        };
        if let Err(err) = axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
        {
            eprintln!("server: {err}");
            std::process::exit(1);
        }
        return;
    }

    if let Err(err) = serve_with(gateway, addr, operator_token).await {
        eprintln!("server: {err}");
        std::process::exit(1);
    }
}

fn parse_tls_require_hybrid(value: Option<&str>, allow_dev: bool) -> Result<bool, &'static str> {
    match value {
        None => Ok(!allow_dev),
        Some("1") => Ok(true),
        Some("0") => Ok(false),
        Some(value) if value.eq_ignore_ascii_case("true") => Ok(true),
        Some(value) if value.eq_ignore_ascii_case("false") => Ok(false),
        Some(_) => Err("TLS_REQUIRE_HYBRID must be 1, 0, true, or false"),
    }
}

fn tls_paths(
    cert_path: Option<String>,
    key_path: Option<String>,
    allow_dev: bool,
    require_hybrid: bool,
) -> Result<Option<(String, String)>, &'static str> {
    match (cert_path, key_path) {
        (Some(cert_path), Some(key_path)) => Ok(Some((cert_path, key_path))),
        (None, None) if !allow_dev => {
            Err("CREDENTIALS_TLS_CERT and CREDENTIALS_TLS_KEY are required in production")
        }
        (None, None) if require_hybrid => Err(
            "CREDENTIALS_TLS_CERT and CREDENTIALS_TLS_KEY are required when TLS_REQUIRE_HYBRID is on",
        ),
        (None, None) => Ok(None),
        _ => Err("CREDENTIALS_TLS_CERT and CREDENTIALS_TLS_KEY must be set together"),
    }
}

/// Dashboard login, when `CREDENTIALS_OIDC_ISSUER` is set. The default
/// redirect uses the public URL, or the listener address and scheme.
fn oidc_login(
    addr: std::net::SocketAddr,
    tls: bool,
    public_url: Option<&str>,
) -> Option<std::sync::Arc<credentials_gateway::LoginHub>> {
    let issuer = std::env::var("CREDENTIALS_OIDC_ISSUER").ok()?;
    let client_id =
        std::env::var("CREDENTIALS_OIDC_CLIENT_ID").unwrap_or_else(|_| "credentials".into());
    let secret = std::env::var("CREDENTIALS_OIDC_CLIENT_SECRET").ok();
    let redirect =
        std::env::var("CREDENTIALS_OIDC_REDIRECT").unwrap_or_else(|_| match public_url {
            Some(origin) => format!("{origin}/v1/login/callback"),
            None => {
                let scheme = if tls { "https" } else { "http" };
                format!("{scheme}://{addr}/v1/login/callback")
            }
        });
    Some(std::sync::Arc::new(credentials_gateway::LoginHub::new(
        issuer, client_id, redirect, secret,
    )))
}

/// Normalise `CREDENTIALS_PUBLIC_URL` to an origin such as
/// `https://secrets.example.com`. Plain `http` is accepted only in dev.
fn public_origin(raw: &str, allow_http: bool) -> Result<String, String> {
    let url = url::Url::parse(raw.trim()).map_err(|_| "not a valid URL".to_string())?;
    match url.scheme() {
        "https" => {}
        "http" if allow_http => {}
        "http" => return Err("must use https outside dev".into()),
        _ => return Err("scheme must be https".into()),
    }
    if url.host_str().is_none_or(str::is_empty) {
        return Err("a host is required".into());
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err("must not contain credentials".into());
    }
    if url.path() != "/" || url.query().is_some() || url.fragment().is_some() {
        return Err("must be an origin with no path, query or fragment".into());
    }
    Ok(url.origin().ascii_serialization())
}

/// A non-loopback listener needs a real operator token.
/// Production listeners (even on loopback behind a reverse proxy), any
/// non-loopback listener, or any listener where `CREDENTIALS_OPERATOR_TOKEN`
/// is explicitly configured must validate the operator token.
fn requires_operator_token(allow_dev: bool, addr: SocketAddr, configured: Option<&str>) -> bool {
    !allow_dev || !addr.ip().is_loopback() || configured.is_some()
}

fn check_operator_token(token: Option<&str>) -> Result<(), &'static str> {
    match token {
        None => Err("CREDENTIALS_OPERATOR_TOKEN is required when the listener is not loopback"),
        Some("change-me") => Err("CREDENTIALS_OPERATOR_TOKEN is still the example value change-me"),
        Some(token) if token.chars().count() < MIN_OPERATOR_TOKEN_CHARS => Err(
            "CREDENTIALS_OPERATOR_TOKEN must be at least 16 characters when the listener is not loopback",
        ),
        Some(_) => Ok(()),
    }
}

const MIN_OPERATOR_TOKEN_CHARS: usize = 16;

/// True for a `postgres://` or `postgresql://` URL.
fn is_postgres_url(url: &str) -> bool {
    let lower = url.trim_start().to_ascii_lowercase();
    lower.starts_with("postgres://") || lower.starts_with("postgresql://")
}

fn load_certs(path: &str) -> Result<Vec<rustls::pki_types::CertificateDer<'static>>, String> {
    let bytes = std::fs::read(path).map_err(|err| err.to_string())?;
    let ders = pem_ders(&bytes, "CERTIFICATE")?;
    if ders.is_empty() {
        return Err("no certificate".into());
    }
    Ok(ders
        .into_iter()
        .map(rustls::pki_types::CertificateDer::from)
        .collect())
}

fn load_key(path: &str) -> Result<rustls::pki_types::PrivateKeyDer<'static>, String> {
    let bytes = std::fs::read(path).map_err(|err| err.to_string())?;
    if let Ok(der) = pem_ders(&bytes, "PRIVATE KEY") {
        if let Some(der) = der.into_iter().next() {
            return Ok(rustls::pki_types::PrivateKeyDer::Pkcs8(
                rustls::pki_types::PrivatePkcs8KeyDer::from(der),
            ));
        }
    }
    let der = pem_ders(&bytes, "EC PRIVATE KEY")?
        .into_iter()
        .next()
        .ok_or_else(|| "no private key".to_string())?;
    Ok(rustls::pki_types::PrivateKeyDer::Sec1(
        rustls::pki_types::PrivateSec1KeyDer::from(der),
    ))
}

fn pem_ders(bytes: &[u8], label: &str) -> Result<Vec<Vec<u8>>, String> {
    let text = std::str::from_utf8(bytes).map_err(|_| "pem is not utf-8".to_string())?;
    let begin = format!("-----BEGIN {label}-----");
    let end = format!("-----END {label}-----");
    let mut out = Vec::new();
    let mut rest = text;
    while let Some(start) = rest.find(&begin) {
        rest = &rest[start + begin.len()..];
        let Some(stop) = rest.find(&end) else {
            return Err("pem block is not closed".into());
        };
        let body: String = rest[..stop]
            .chars()
            .filter(|ch| !ch.is_whitespace())
            .collect();
        out.push(
            base64::Engine::decode(&base64::engine::general_purpose::STANDARD, body)
                .map_err(|_| "pem is not base64".to_string())?,
        );
        rest = &rest[stop + end.len()..];
    }
    Ok(out)
}

async fn build_dev(policy: DevPolicy) -> Gateway {
    let key_path = std::env::var("CREDENTIALS_DEV_KEYS")
        .unwrap_or_else(|_| ".credentials-dev-keys.json".into());
    let kms = match DevFileRootKeys::open(&key_path, policy) {
        Ok(kms) => Arc::new(kms),
        Err(err) => {
            eprintln!("dev key file: {err}");
            std::process::exit(1);
        }
    };
    let signer_path = std::env::var("CREDENTIALS_DEV_SIGNER")
        .unwrap_or_else(|_| ".credentials-dev-signer.json".into());
    let signer = match DevSigner::load_or_create(std::path::Path::new(&signer_path), policy) {
        Ok(signer) => signer,
        Err(err) => {
            eprintln!("dev signer: {err}");
            std::process::exit(1);
        }
    };
    let database_url = std::env::var("CREDENTIALS_DATABASE_URL")
        .unwrap_or_else(|_| "sqlite://.credentials-dev.sqlite".into());
    let anchor_path = std::env::var("CREDENTIALS_DEV_ANCHOR")
        .unwrap_or_else(|_| ".credentials-dev-anchor.log".into());
    let anchor = match DevFileAnchor::open(&anchor_path, policy) {
        Ok(anchor) => Arc::new(anchor) as Arc<dyn credentials_gateway::AuditAnchor>,
        Err(err) => {
            eprintln!("dev audit anchor: {err}");
            std::process::exit(1);
        }
    };
    match Gateway::with_anchor(
        connect_store(&database_url).await,
        kms,
        upstream(),
        Arc::new(Clock),
        signer,
        anchor,
    ) {
        Ok(gateway) => gateway,
        Err(err) => {
            eprintln!("gateway: {err}");
            std::process::exit(1);
        }
    }
}

async fn build_production(policy: DevPolicy) -> Gateway {
    if std::env::var("CREDENTIALS_DEV_KEYS").is_ok()
        || std::env::var("CREDENTIALS_DEV_SIGNER").is_ok()
        || std::env::var("CREDENTIALS_DEV_ANCHOR").is_ok()
    {
        eprintln!("production refuses the dev key file, the dev signer, and the dev audit anchor");
        std::process::exit(1);
    }
    let Some(signer_path) = std::env::var("CREDENTIALS_SIGNING_KEY").ok() else {
        eprintln!("CREDENTIALS_SIGNING_KEY is required in production");
        std::process::exit(1);
    };
    let Some(anchor_path) = std::env::var("CREDENTIALS_AUDIT_ANCHOR").ok() else {
        eprintln!("CREDENTIALS_AUDIT_ANCHOR is required in production");
        std::process::exit(1);
    };
    let Some(database_url) = std::env::var("CREDENTIALS_DATABASE_URL").ok() else {
        eprintln!("CREDENTIALS_DATABASE_URL is required in production");
        std::process::exit(1);
    };
    if let Err(err) = check_postgres_tls(
        &database_url,
        std::env::var("CREDENTIALS_ALLOW_UNVERIFIED_DB").as_deref() == Ok("1"),
        std::env::var("CREDENTIALS_ALLOW_PLAINTEXT_DB").as_deref() == Ok("1"),
    ) {
        eprintln!("{err}");
        std::process::exit(1);
    }
    let signer = match DevSigner::load_production(std::path::Path::new(&signer_path), policy) {
        Ok(signer) => signer,
        Err(err) => {
            eprintln!("signing key: {err}");
            std::process::exit(1);
        }
    };
    let anchor = match FileAnchor::open(&anchor_path) {
        Ok(anchor) => Arc::new(anchor) as Arc<dyn credentials_gateway::AuditAnchor>,
        Err(err) => {
            eprintln!("audit anchor: {err}");
            std::process::exit(1);
        }
    };
    match Gateway::control_plane(
        connect_store(&database_url).await,
        upstream(),
        Arc::new(Clock),
        signer,
        anchor,
        policy,
    ) {
        Ok(gateway) => gateway,
        Err(err) => {
            eprintln!("gateway: {err}");
            std::process::exit(1);
        }
    }
}

fn check_postgres_tls(
    database_url: &str,
    allow_unverified: bool,
    allow_plaintext: bool,
) -> Result<(), &'static str> {
    if !is_postgres_url(database_url) || SqlStore::postgres_url_authenticates_peer(database_url) {
        return Ok(());
    }
    if SqlStore::postgres_url_enforces_tls(database_url) {
        if allow_unverified || allow_plaintext {
            return Ok(());
        }
        return Err(
            "CREDENTIALS_DATABASE_URL does not authenticate the configured database host \
             (sslmode=require and verify-ca are insufficient; set sslmode=verify-full). \
             Set CREDENTIALS_ALLOW_UNVERIFIED_DB=1 only for a database on a private host network",
        );
    }
    if allow_plaintext {
        return Ok(());
    }
    Err(
        "CREDENTIALS_DATABASE_URL does not enforce TLS (set sslmode=verify-full). \
         Ciphertext, audit rows and tokens would cross the network in clear. Set \
         CREDENTIALS_ALLOW_PLAINTEXT_DB=1 only for a database on a private host network",
    )
}

async fn connect_store(database_url: &str) -> Arc<SqlStore> {
    match SqlStore::connect(database_url).await {
        Ok(store) => {
            tracing::info!(engine = store.engine_name(), "durable store ready");
            Arc::new(store)
        }
        Err(err) => {
            eprintln!("store: {err}");
            std::process::exit(1);
        }
    }
}

fn upstream() -> Arc<HttpUpstream> {
    Arc::new(HttpUpstream::new().unwrap_or_else(|err| {
        eprintln!("upstream client: {err}");
        std::process::exit(1);
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_url_is_normalised_to_an_origin() {
        assert_eq!(
            public_origin("https://Secrets.Example.com/", false).unwrap(),
            "https://secrets.example.com"
        );
        assert_eq!(
            public_origin("https://secrets.example.com:8443", false).unwrap(),
            "https://secrets.example.com:8443"
        );
        assert_eq!(
            public_origin("https://secrets.example.com:443", false).unwrap(),
            "https://secrets.example.com"
        );
        assert_eq!(
            public_origin("http://127.0.0.1:8080", true).unwrap(),
            "http://127.0.0.1:8080"
        );
    }

    #[test]
    fn public_url_rejects_http_in_production_and_extra_parts() {
        assert!(public_origin("http://secrets.example.com", false).is_err());
        assert!(public_origin("ftp://secrets.example.com", true).is_err());
        assert!(public_origin("https://secrets.example.com/v1", false).is_err());
        assert!(public_origin("https://secrets.example.com/?a=b", false).is_err());
        assert!(public_origin("https://secrets.example.com/#x", false).is_err());
        assert!(public_origin("https://user:pw@secrets.example.com", false).is_err());
        assert!(public_origin("secrets.example.com", false).is_err());
    }

    #[test]
    fn weak_operator_tokens_are_refused() {
        assert!(check_operator_token(None).is_err());
        assert!(check_operator_token(Some("change-me")).is_err());
        assert!(check_operator_token(Some("short-token")).is_err());
        assert!(check_operator_token(Some("a-long-random-operator-token")).is_ok());
    }

    #[test]
    fn postgres_urls_are_recognised() {
        assert!(is_postgres_url("postgres://u:p@db/x"));
        assert!(is_postgres_url("postgresql://u:p@db/x"));
        assert!(!is_postgres_url("sqlite://file.db"));
    }

    #[test]
    fn production_postgres_tls_requires_verify_full_unless_overridden() {
        assert!(check_postgres_tls("sqlite://file.db", false, false).is_ok());
        assert!(
            check_postgres_tls("postgres://u:p@db/x?sslmode=verify-full", false, false).is_ok()
        );
        for unverified in [
            "postgres://u:p@db/x?sslmode=require",
            "postgres://u:p@db/x?sslmode=verify-ca",
        ] {
            assert!(check_postgres_tls(unverified, false, false).is_err());
            assert!(check_postgres_tls(unverified, true, false).is_ok());
            assert!(check_postgres_tls(unverified, false, true).is_ok());
        }
        for plaintext in [
            "postgres://u:p@db/x",
            "postgres://u:p@db/x?sslmode=disable",
            "postgres://u:p@db/x?sslmode=prefer",
        ] {
            assert!(check_postgres_tls(plaintext, false, false).is_err());
            assert!(check_postgres_tls(plaintext, true, false).is_err());
            assert!(check_postgres_tls(plaintext, false, true).is_ok());
        }
    }

    #[test]
    fn tls_hybrid_flag_accepts_only_known_boolean_values() {
        assert_eq!(parse_tls_require_hybrid(None, false), Ok(true));
        assert_eq!(parse_tls_require_hybrid(None, true), Ok(false));
        assert_eq!(parse_tls_require_hybrid(Some("true"), false), Ok(true));
        assert_eq!(parse_tls_require_hybrid(Some("FALSE"), false), Ok(false));
        assert_eq!(parse_tls_require_hybrid(Some("1"), false), Ok(true));
        assert_eq!(parse_tls_require_hybrid(Some("0"), false), Ok(false));
        assert!(parse_tls_require_hybrid(Some("yes"), false).is_err());
        assert!(parse_tls_require_hybrid(Some(" true"), false).is_err());
    }

    #[test]
    fn production_requires_tls_independently_of_hybrid_kex() {
        assert!(tls_paths(None, None, false, false).is_err());
        assert!(tls_paths(Some("cert.pem".into()), None, false, false).is_err());
        assert!(tls_paths(None, Some("key.pem".into()), false, false).is_err());
        assert_eq!(
            tls_paths(
                Some("cert.pem".into()),
                Some("key.pem".into()),
                false,
                false
            ),
            Ok(Some(("cert.pem".into(), "key.pem".into())))
        );
    }

    #[test]
    fn development_can_listen_without_tls_when_hybrid_kex_is_off() {
        assert_eq!(tls_paths(None, None, true, false), Ok(None));
        assert!(tls_paths(None, None, true, true).is_err());
        assert!(tls_paths(Some("cert.pem".into()), None, true, false).is_err());
    }

    #[test]
    fn operator_token_fails_closed_in_production_and_when_explicitly_set() {
        let loopback: SocketAddr = "127.0.0.1:8080".parse().unwrap();
        let non_loopback: SocketAddr = "0.0.0.0:8080".parse().unwrap();
        // Production always requires operator token even on loopback (behind reverse proxy).
        assert!(requires_operator_token(false, loopback, None));
        assert!(requires_operator_token(false, non_loopback, None));
        // Explicitly setting CREDENTIALS_OPERATOR_TOKEN (even empty) requires validation.
        assert!(requires_operator_token(true, loopback, Some("")));
        assert!(requires_operator_token(true, loopback, Some("short")));
        // Only dev loopback with unset token skips operator token.
        assert!(!requires_operator_token(true, loopback, None));
        assert!(requires_operator_token(true, non_loopback, None));
    }
}

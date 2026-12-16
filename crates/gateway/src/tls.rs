//! TLS 1.3 listener. The hybrid group `X25519MLKEM768` is RFC 10024 group 4588.
//!
//! `require_hybrid` offers only that group. A classical-only client cannot
//! finish the handshake. Hosted mode turns this on.

use std::convert::Infallible;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use axum::response::IntoResponse;
use hyper::body::{Body as HttpBody, Frame, SizeHint};
use rustls::crypto::aws_lc_rs::kx_group;
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::ServerConfig;
use rustls::version::TLS13;
use rustls::NamedGroup;
use tokio::sync::Semaphore;
use tower::ServiceExt;

use crate::login::SharedLogin;
use crate::ApiError;

pub const HYBRID_GROUP: u16 = 4588;

pub fn hybrid_provider(require_hybrid: bool) -> CryptoProvider {
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.kx_groups = if require_hybrid {
        vec![kx_group::X25519MLKEM768]
    } else {
        vec![
            kx_group::X25519MLKEM768,
            kx_group::X25519,
            kx_group::SECP256R1,
        ]
    };
    provider
}

/// Build the TLS 1.3 server config. `certs` is the leaf first, then any
/// intermediates, in the order a PEM chain file lists them.
pub fn server_config(
    certs: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
    require_hybrid: bool,
) -> Result<ServerConfig, ApiError> {
    if certs.is_empty() {
        return Err(ApiError::BadRequest);
    }
    let provider = Arc::new(hybrid_provider(require_hybrid));
    ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&TLS13])
        .map_err(|_| ApiError::BadRequest)?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|_| ApiError::BadRequest)
}

/// Time allowed for a client to finish the TLS handshake.
pub const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// Time allowed for a client to send a complete set of request headers.
pub const HTTP_HEADER_READ_TIMEOUT: Duration = Duration::from_secs(10);
/// Longest pause accepted while reading a request body.
pub const HTTP_BODY_IDLE_TIMEOUT: Duration = Duration::from_secs(10);
/// Total time allowed to read a request body, including active transfers.
pub const HTTP_BODY_TOTAL_TIMEOUT: Duration = Duration::from_secs(30);
/// Total time allowed for body extraction and request handling.
pub const HTTP_REQUEST_TIMEOUT: Duration = Duration::from_secs(75);
/// Maximum lifetime of an established HTTP connection, including its response.
pub const HTTP_CONNECTION_TIMEOUT: Duration = Duration::from_secs(90);
/// Most connections served at once. Further clients wait in the accept queue.
pub const MAX_TLS_CONNECTIONS: usize = 4096;
/// Pause after an accept error such as EMFILE before trying again.
const ACCEPT_ERROR_BACKOFF: Duration = Duration::from_millis(100);

struct TimedBody {
    inner: Pin<Box<axum::body::Body>>,
    idle: Pin<Box<tokio::time::Sleep>>,
    total: Pin<Box<tokio::time::Sleep>>,
    idle_timeout: Duration,
    complete: bool,
}

impl TimedBody {
    fn new(body: axum::body::Body) -> Self {
        Self::with_timeouts(body, HTTP_BODY_IDLE_TIMEOUT, HTTP_BODY_TOTAL_TIMEOUT)
    }

    fn with_timeouts(body: axum::body::Body, idle: Duration, total: Duration) -> Self {
        Self {
            inner: Box::pin(body),
            idle: Box::pin(tokio::time::sleep(idle)),
            total: Box::pin(tokio::time::sleep(total)),
            idle_timeout: idle,
            complete: false,
        }
    }
}

impl HttpBody for TimedBody {
    type Data = axum::body::Bytes;
    type Error = std::io::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let this = self.get_mut();
        if this.complete {
            return Poll::Ready(None);
        }
        if this.total.as_mut().poll(cx).is_ready() {
            this.complete = true;
            return Poll::Ready(Some(Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "request body total timeout",
            ))));
        }
        if this.idle.as_mut().poll(cx).is_ready() {
            this.complete = true;
            return Poll::Ready(Some(Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "request body idle timeout",
            ))));
        }
        match this.inner.as_mut().poll_frame(cx) {
            Poll::Ready(Some(Ok(frame))) => {
                this.idle
                    .as_mut()
                    .reset(tokio::time::Instant::now() + this.idle_timeout);
                return Poll::Ready(Some(Ok(frame)));
            }
            Poll::Ready(Some(Err(error))) => {
                this.complete = true;
                return Poll::Ready(Some(Err(std::io::Error::other(error.to_string()))));
            }
            Poll::Ready(None) => {
                this.complete = true;
                return Poll::Ready(None);
            }
            Poll::Pending => {}
        }
        Poll::Pending
    }

    fn is_end_stream(&self) -> bool {
        self.complete || self.inner.as_ref().get_ref().is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.as_ref().get_ref().size_hint()
    }
}

async fn route_request_with_timeout(
    app: axum::Router,
    request: axum::extract::Request,
    timeout: Duration,
) -> Result<axum::response::Response, Infallible> {
    match tokio::time::timeout(timeout, app.oneshot(request)).await {
        Ok(response) => response,
        Err(_) => Ok(axum::http::StatusCode::REQUEST_TIMEOUT.into_response()),
    }
}

pub fn group_code(group: NamedGroup) -> u16 {
    u16::from(group)
}

pub fn is_hybrid(group: NamedGroup) -> bool {
    group_code(group) == HYBRID_GROUP
}

static CLASSICAL_KEX: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

pub fn tls_classical_kex_total() -> u64 {
    CLASSICAL_KEX.load(std::sync::atomic::Ordering::Relaxed)
}

/// Serve the public router on TLS 1.3.
///
/// One failed accept is logged and retried. Handshakes, headers, bodies, and
/// complete requests have deadlines, and at most [`MAX_TLS_CONNECTIONS`]
/// connections run at once. Keep-alive is disabled so an idle client cannot
/// retain a connection permit. `login` enables the dashboard OIDC routes.
pub async fn serve_tls(
    gateway: Arc<crate::service::Gateway>,
    addr: std::net::SocketAddr,
    operator_token: Option<String>,
    certs: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
    require_hybrid: bool,
    login: Option<SharedLogin>,
) -> std::io::Result<()> {
    let config = server_config(certs, key, require_hybrid).map_err(std::io::Error::other)?;
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = tokio::net::TcpListener::bind(addr).await?;
    tracing::info!(%addr, "credentials gateway listening on tls");
    let app = crate::http::router_tls(gateway, operator_token, login);
    let slots = Arc::new(Semaphore::new(MAX_TLS_CONNECTIONS));
    loop {
        let Ok(permit) = Arc::clone(&slots).acquire_owned().await else {
            return Err(std::io::Error::other("connection limiter closed"));
        };
        let (tcp, peer_addr) = match listener.accept().await {
            Ok((tcp, peer_addr)) => (tcp, peer_addr),
            Err(err) => {
                tracing::warn!(error = %err, "tls accept failed");
                tokio::time::sleep(ACCEPT_ERROR_BACKOFF).await;
                continue;
            }
        };
        let acceptor = acceptor.clone();
        let app = app.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let Ok(Ok(tls)) =
                tokio::time::timeout(TLS_HANDSHAKE_TIMEOUT, acceptor.accept(tcp)).await
            else {
                return;
            };
            if let Some(group) = tls.get_ref().1.negotiated_key_exchange_group() {
                if !is_hybrid(group.name()) {
                    CLASSICAL_KEX.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                }
            }
            let io = hyper_util::rt::TokioIo::new(tls);
            let service = hyper::service::service_fn(
                move |request: hyper::Request<hyper::body::Incoming>| {
                    let (parts, body) = request.into_parts();
                    let body = TimedBody::new(axum::body::Body::new(body));
                    let mut request =
                        axum::extract::Request::from_parts(parts, axum::body::Body::new(body));
                    request
                        .extensions_mut()
                        .insert(axum::extract::ConnectInfo(peer_addr));
                    route_request_with_timeout(app.clone(), request, HTTP_REQUEST_TIMEOUT)
                },
            );
            let mut http = hyper::server::conn::http1::Builder::new();
            http.timer(hyper_util::rt::TokioTimer::new())
                .header_read_timeout(HTTP_HEADER_READ_TIMEOUT)
                .keep_alive(false);
            let connection = http.serve_connection(io, service);
            let _ = tokio::time::timeout(HTTP_CONNECTION_TIMEOUT, connection).await;
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::routing::{get, post};
    use axum::{Json, Router};

    struct PendingBody;

    impl HttpBody for PendingBody {
        type Data = axum::body::Bytes;
        type Error = Infallible;

        fn poll_frame(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
            Poll::Pending
        }
    }

    async fn poll_body(
        body: &mut TimedBody,
    ) -> Option<Result<Frame<axum::body::Bytes>, std::io::Error>> {
        std::future::poll_fn(|cx| Pin::new(&mut *body).poll_frame(cx)).await
    }

    #[tokio::test]
    async fn stalled_body_hits_idle_timeout() {
        let mut body = TimedBody::with_timeouts(
            axum::body::Body::new(PendingBody),
            Duration::from_millis(1),
            Duration::from_secs(1),
        );
        let error = poll_body(&mut body)
            .await
            .expect("timeout frame")
            .expect_err("stalled body must fail");
        assert_eq!(error.kind(), std::io::ErrorKind::TimedOut);
        assert_eq!(error.to_string(), "request body idle timeout");
    }

    struct TrickleBody {
        remaining: usize,
        delay: Duration,
        sleep: Pin<Box<tokio::time::Sleep>>,
    }

    impl TrickleBody {
        fn new(chunks: usize, delay: Duration) -> Self {
            Self {
                remaining: chunks,
                delay,
                sleep: Box::pin(tokio::time::sleep(delay)),
            }
        }
    }

    impl HttpBody for TrickleBody {
        type Data = axum::body::Bytes;
        type Error = Infallible;

        fn poll_frame(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
            let this = self.get_mut();
            if this.remaining == 0 {
                return Poll::Ready(None);
            }
            if this.sleep.as_mut().poll(cx).is_pending() {
                return Poll::Pending;
            }
            this.remaining -= 1;
            this.sleep
                .as_mut()
                .reset(tokio::time::Instant::now() + this.delay);
            Poll::Ready(Some(Ok(Frame::data(axum::body::Bytes::from_static(b"x")))))
        }
    }

    #[tokio::test]
    async fn body_hits_total_timeout() {
        let mut body = TimedBody::with_timeouts(
            axum::body::Body::new(TrickleBody::new(20, Duration::from_millis(15))),
            Duration::from_millis(200),
            Duration::from_millis(45),
        );
        let mut error = None;
        while let Some(frame) = poll_body(&mut body).await {
            if let Err(err) = frame {
                error = Some(err);
                break;
            }
        }
        let error = error.expect("trickling body must hit total timeout");
        assert_eq!(error.kind(), std::io::ErrorKind::TimedOut);
        assert_eq!(error.to_string(), "request body total timeout");
    }

    #[tokio::test]
    async fn ordinary_body_is_forwarded() {
        let mut body = TimedBody::with_timeouts(
            axum::body::Body::from("ordinary body"),
            Duration::from_secs(1),
            Duration::from_secs(1),
        );
        let data = poll_body(&mut body)
            .await
            .expect("body frame")
            .expect("body read")
            .into_data()
            .expect("data frame");
        assert_eq!(data.as_ref(), b"ordinary body");
    }

    #[tokio::test]
    async fn request_timeout_precedes_json_extraction() {
        let app = Router::new().route(
            "/json",
            post(|Json(_): Json<serde_json::Value>| async { axum::http::StatusCode::OK }),
        );
        let request = axum::extract::Request::builder()
            .method("POST")
            .uri("/json")
            .header(axum::http::header::CONTENT_TYPE, "application/json")
            .body(axum::body::Body::new(PendingBody))
            .expect("request");
        let response = route_request_with_timeout(app, request, Duration::from_millis(1))
            .await
            .expect("infallible service");
        assert_eq!(response.status(), axum::http::StatusCode::REQUEST_TIMEOUT);
    }

    #[tokio::test]
    async fn ordinary_request_keeps_response() {
        let app = Router::new().route(
            "/healthz",
            get(|| async { axum::http::StatusCode::NO_CONTENT }),
        );
        let request = axum::extract::Request::builder()
            .uri("/healthz")
            .body(axum::body::Body::empty())
            .expect("request");
        let response = route_request_with_timeout(app, request, Duration::from_secs(1))
            .await
            .expect("infallible service");
        assert_eq!(response.status(), axum::http::StatusCode::NO_CONTENT);
    }
}

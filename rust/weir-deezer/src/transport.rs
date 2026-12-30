//! Pluggable strict-TLS HTTP transport for `weir-deezer`.
//!
//! [`HyperTransport`] uses the same `hyper` + `hyper-rustls` (`ring`) stack as `weir-http`,
//! verifying TLS certificates against system roots with zero `rejectUnauthorized: false` escapes.
//! When integrating into Weir post-v1, `weir-core` can implement [`HttpTransport`] over its
//! existing `Outbound` client to inherit proxy/VPN routing automatically.

use std::future::Future;
use std::pin::Pin;
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use http::header::{CONTENT_LENGTH, CONTENT_TYPE, COOKIE, SET_COOKIE, USER_AGENT};
use http::{HeaderMap, HeaderName, HeaderValue, Method, Request, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper_rustls::HttpsConnectorBuilder;
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::TokioExecutor;
use url::Url;

use crate::error::{DeezerError, Result};

/// Modern, transparent user-agent string (replaces `deemix`'s stale 2019 Chrome/79 string).
pub const DEFAULT_USER_AGENT: &str = "Weir/0.1 (+https://github.com/scroguard/weir)";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HttpMethod {
    Get,
    Post,
}

/// Outbound HTTP request passed to [`HttpTransport`].
#[derive(Debug, Clone)]
pub struct HttpRequest {
    pub method: HttpMethod,
    pub url: Url,
    pub headers: Vec<(String, String)>,
    pub cookie_header: Option<String>,
    pub body: Option<Bytes>,
    pub content_type: Option<&'static str>,
    pub timeout: Duration,
    pub max_body_bytes: u64,
}

impl HttpRequest {
    #[must_use]
    pub fn get(url: Url, max_body_bytes: u64) -> Self {
        Self {
            method: HttpMethod::Get,
            url,
            headers: Vec::new(),
            cookie_header: None,
            body: None,
            content_type: None,
            timeout: Duration::from_secs(20),
            max_body_bytes,
        }
    }

    #[must_use]
    pub fn post_json(url: Url, body: Bytes, max_body_bytes: u64) -> Self {
        Self {
            method: HttpMethod::Post,
            url,
            headers: Vec::new(),
            cookie_header: None,
            body: Some(body),
            content_type: Some("application/json"),
            timeout: Duration::from_secs(20),
            max_body_bytes,
        }
    }
}

/// Buffered HTTP response returned by [`HttpTransport::send`].
#[derive(Debug, Clone)]
pub struct HttpResponse {
    pub status: StatusCode,
    pub set_cookies: Vec<String>,
    pub content_length: Option<u64>,
    pub body: Bytes,
}

/// Streaming HTTP response returned by [`HttpTransport::send_stream`].
pub struct ResponseStream {
    pub status: StatusCode,
    pub content_length: Option<u64>,
    pub set_cookies: Vec<String>,
    body: Incoming,
    read_timeout: Duration,
}

impl ResponseStream {
    /// Reads the next chunk from the HTTP body with a per-chunk idle timeout.
    pub async fn next_chunk(&mut self) -> Result<Option<Bytes>> {
        let frame = tokio::time::timeout(self.read_timeout, self.body.frame())
            .await
            .map_err(|_| DeezerError::Transport("stream read timed out".to_owned()))?;
        match frame {
            None => Ok(None),
            Some(Ok(frame)) => match frame.into_data() {
                Ok(data) => Ok(Some(data)),
                Err(_) => Ok(Some(Bytes::new())),
            },
            Some(Err(err)) => Err(DeezerError::Transport(format!("stream read error: {err}"))),
        }
    }
}

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Minimal transport interface so `weir-deezer` can run standalone or over `weir-http`.
pub trait HttpTransport: Send + Sync {
    fn send(&self, req: HttpRequest) -> BoxFuture<'_, Result<HttpResponse>>;
    fn send_stream(&self, req: HttpRequest) -> BoxFuture<'_, Result<ResponseStream>>;
}

type HttpsClient = Client<hyper_rustls::HttpsConnector<HttpConnector>, Full<Bytes>>;

/// Strict-TLS HTTP/1.1 client backed by `hyper` and `hyper-rustls` (`ring`).
#[derive(Clone)]
pub struct HyperTransport {
    client: HttpsClient,
    user_agent: String,
    allow_loopback_http: bool,
}

impl HyperTransport {
    /// Builds a strict-TLS transport that refuses plaintext `http://` URLs.
    pub fn new() -> Result<Self> {
        Self::build(DEFAULT_USER_AGENT.to_owned(), false)
    }

    /// Builds a transport that permits plaintext `http://` strictly for loopback (`127.0.0.1`/`localhost`) tests.
    pub fn for_loopback_tests() -> Result<Self> {
        Self::build(DEFAULT_USER_AGENT.to_owned(), true)
    }

    fn build(user_agent: String, allow_loopback_http: bool) -> Result<Self> {
        let mut roots = tokio_rustls::rustls::RootCertStore::empty();
        let native = rustls_native_certs::load_native_certs();
        for cert in native.certs {
            let _ = roots.add(cert);
        }
        // Matches Weir's `weir-http` musl-compatible `ring` crypto provider.
        #[allow(deprecated)]
        let provider = std::sync::Arc::new(tokio_rustls::rustls::crypto::ring::default_provider());
        let tls_config = tokio_rustls::rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| DeezerError::Transport(format!("tls init failed: {e}")))?
            .with_root_certificates(roots)
            .with_no_client_auth();

        let mut http = HttpConnector::new();
        http.enforce_http(false);
        let https = HttpsConnectorBuilder::new()
            .with_tls_config(tls_config)
            .https_or_http()
            .enable_http1()
            .wrap_connector(http);

        let client = Client::builder(TokioExecutor::new()).build(https);
        Ok(Self {
            client,
            user_agent,
            allow_loopback_http,
        })
    }

    fn validate_scheme(&self, url: &Url) -> Result<()> {
        match url.scheme() {
            "https" => Ok(()),
            "http" if self.allow_loopback_http => {
                let is_loopback = matches!(
                    url.host_str(),
                    Some("127.0.0.1" | "localhost" | "::1" | "[::1]")
                );
                if is_loopback {
                    Ok(())
                } else {
                    Err(DeezerError::Transport(
                        "plaintext http:// is forbidden for non-loopback hosts".to_owned(),
                    ))
                }
            }
            other => Err(DeezerError::Transport(format!(
                "refusing non-HTTPS URL scheme '{other}'"
            ))),
        }
    }

    fn build_request(&self, req: &HttpRequest) -> Result<Request<Full<Bytes>>> {
        self.validate_scheme(&req.url)?;
        let method = match req.method {
            HttpMethod::Get => Method::GET,
            HttpMethod::Post => Method::POST,
        };
        let mut builder = Request::builder()
            .method(method)
            .uri(req.url.as_str())
            .header(
                USER_AGENT,
                HeaderValue::from_str(&self.user_agent)
                    .map_err(|e| DeezerError::Transport(format!("invalid user-agent: {e}")))?,
            );
        if let Some(ct) = req.content_type {
            builder = builder.header(CONTENT_TYPE, ct);
        }
        if let Some(ref cookie) = req.cookie_header {
            let val = HeaderValue::from_str(cookie)
                .map_err(|e| DeezerError::Transport(format!("invalid cookie header: {e}")))?;
            builder = builder.header(COOKIE, val);
        }
        for (name, val) in &req.headers {
            let hn = HeaderName::from_bytes(name.as_bytes())
                .map_err(|e| DeezerError::Transport(format!("invalid header name: {e}")))?;
            let hv = HeaderValue::from_str(val)
                .map_err(|e| DeezerError::Transport(format!("invalid header value: {e}")))?;
            builder = builder.header(hn, hv);
        }
        let body = Full::new(req.body.clone().unwrap_or_default());
        builder
            .body(body)
            .map_err(|e| DeezerError::Transport(format!("failed to build request: {e}")))
    }
}

fn extract_meta(headers: &HeaderMap) -> (Option<u64>, Vec<String>) {
    let content_length = headers
        .get(CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u64>().ok());
    let set_cookies = headers
        .get_all(SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok().map(str::to_owned))
        .collect();
    (content_length, set_cookies)
}

impl HttpTransport for HyperTransport {
    fn send(&self, req: HttpRequest) -> BoxFuture<'_, Result<HttpResponse>> {
        Box::pin(async move {
            let hyper_req = self.build_request(&req)?;
            let resp = tokio::time::timeout(req.timeout, self.client.request(hyper_req))
                .await
                .map_err(|_| DeezerError::Transport("request timed out".to_owned()))?
                .map_err(|e| DeezerError::Transport(e.to_string()))?;

            let status = resp.status();
            let (content_length, set_cookies) = extract_meta(resp.headers());
            if let Some(len) = content_length
                && len > req.max_body_bytes
            {
                return Err(DeezerError::SizeLimitExceeded {
                    limit_bytes: req.max_body_bytes,
                });
            }

            let mut body_stream = resp.into_body();
            let mut buf = BytesMut::new();
            while let Some(frame) = tokio::time::timeout(req.timeout, body_stream.frame())
                .await
                .map_err(|_| DeezerError::Transport("response body timed out".to_owned()))?
            {
                let frame = frame.map_err(|e| DeezerError::Transport(e.to_string()))?;
                if let Ok(data) = frame.into_data() {
                    if (buf.len() as u64).saturating_add(data.len() as u64) > req.max_body_bytes {
                        return Err(DeezerError::SizeLimitExceeded {
                            limit_bytes: req.max_body_bytes,
                        });
                    }
                    buf.extend_from_slice(&data);
                }
            }

            Ok(HttpResponse {
                status,
                set_cookies,
                content_length,
                body: buf.freeze(),
            })
        })
    }

    fn send_stream(&self, req: HttpRequest) -> BoxFuture<'_, Result<ResponseStream>> {
        Box::pin(async move {
            let hyper_req = self.build_request(&req)?;
            let resp = tokio::time::timeout(req.timeout, self.client.request(hyper_req))
                .await
                .map_err(|_| DeezerError::Transport("stream request timed out".to_owned()))?
                .map_err(|e| DeezerError::Transport(e.to_string()))?;

            let status = resp.status();
            let (content_length, set_cookies) = extract_meta(resp.headers());
            if let Some(len) = content_length
                && len > req.max_body_bytes
            {
                return Err(DeezerError::SizeLimitExceeded {
                    limit_bytes: req.max_body_bytes,
                });
            }

            Ok(ResponseStream {
                status,
                content_length,
                set_cookies,
                body: resp.into_body(),
                read_timeout: req.timeout,
            })
        })
    }
}

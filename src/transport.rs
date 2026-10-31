//! Byte transports to the BMC: raw TCP, TLS, and WebSocket (binary or base64).
//!
//! Protocol code reads through [`Conn::recv_chunk`], which is cancel-safe so it
//! can sit in a `tokio::select!` next to input and timer branches.

use std::sync::Arc;
use std::time::Duration;

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use bytes::{Buf, BytesMut};
use futures_util::{SinkExt, StreamExt};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::WebSocketStream;

use crate::error::{Error, Result};

pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);

pub trait AsyncStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> AsyncStream for T {}

pub type BoxStream = Box<dyn AsyncStream>;

/// BMCs almost universally present self-signed (often expired) certificates.
#[derive(Debug)]
struct AcceptAnyCert(Arc<rustls::crypto::CryptoProvider>);

impl ServerCertVerifier for AcceptAnyCert {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.0.signature_verification_algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.0.signature_verification_algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

/// An optional client certificate (some ATEN firmware requires mutual TLS on
/// the raw iKVM port).
#[derive(Debug, Clone)]
pub struct ClientIdentity {
    pub chain: Vec<CertificateDer<'static>>,
    pub key: Arc<PrivateKeyDer<'static>>,
}

pub fn tls_config(identity: Option<&ClientIdentity>) -> Result<Arc<rustls::ClientConfig>> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS12, &rustls::version::TLS13])?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAnyCert(provider)));
    let config = match identity {
        Some(id) => builder.with_client_auth_cert(id.chain.clone(), id.key.clone_key())?,
        None => builder.with_no_client_auth(),
    };
    Ok(Arc::new(config))
}

pub async fn tcp_connect(host: &str, port: u16) -> Result<TcpStream> {
    let s = tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect((host, port)))
        .await
        .map_err(|_| Error::Timeout(format!("connecting to {host}:{port}")))??;
    s.set_nodelay(true)?;
    Ok(s)
}

pub async fn tls_connect(host: &str, port: u16, identity: Option<&ClientIdentity>) -> Result<BoxStream> {
    let tcp = tcp_connect(host, port).await?;
    let connector = tokio_rustls::TlsConnector::from(tls_config(identity)?);
    let name =
        ServerName::try_from(host.to_string()).map_err(|_| Error::Protocol(format!("invalid server name {host}")))?;
    let tls = tokio::time::timeout(CONNECT_TIMEOUT, connector.connect(name, tcp))
        .await
        .map_err(|_| Error::Timeout(format!("TLS handshake with {host}:{port}")))??;
    Ok(Box::new(tls))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WsMode {
    Binary,
    Base64,
}

/// Parameters for opening a WebSocket to the BMC.
#[derive(Debug, Clone, Default)]
pub struct WsRequest {
    pub host: String,
    pub port: u16,
    pub path: String,
    pub tls: bool,
    pub protocols: Vec<String>,
    pub cookies: Vec<(String, String)>,
    pub headers: Vec<(String, String)>,
}

pub enum Conn {
    Raw(BoxStream),
    Ws { ws: Box<WebSocketStream<BoxStream>>, mode: WsMode },
}

impl Conn {
    pub async fn websocket(req: WsRequest) -> Result<Conn> {
        let stream: BoxStream = if req.tls {
            tls_connect(&req.host, req.port, None).await?
        } else {
            Box::new(tcp_connect(&req.host, req.port).await?)
        };
        let scheme = if req.tls { "wss" } else { "ws" };
        let default_port = if req.tls { 443 } else { 80 };
        let authority = if req.port == default_port { req.host.clone() } else { format!("{}:{}", req.host, req.port) };
        let path = if req.path.starts_with('/') { req.path.clone() } else { format!("/{}", req.path) };
        let mut request = format!("{scheme}://{authority}{path}").into_client_request()?;
        let headers = request.headers_mut();
        let origin = format!("{}://{authority}", if req.tls { "https" } else { "http" });
        headers.insert(http::header::ORIGIN, header_value(&origin, "origin")?);
        if !req.protocols.is_empty() {
            headers.insert(
                http::header::SEC_WEBSOCKET_PROTOCOL,
                header_value(&req.protocols.join(", "), "protocol list")?,
            );
        }
        if !req.cookies.is_empty() {
            let cookie = req.cookies.iter().map(|(k, v)| format!("{k}={v}")).collect::<Vec<_>>().join("; ");
            headers.insert(http::header::COOKIE, header_value(&cookie, "cookie")?);
        }
        for (k, v) in &req.headers {
            let name =
                http::HeaderName::from_bytes(k.as_bytes()).map_err(|_| Error::Protocol(format!("bad header {k}")))?;
            headers.insert(name, header_value(v, format_args!("header value for {k}"))?);
        }
        let config =
            WebSocketConfig { max_message_size: Some(64 << 20), max_frame_size: Some(64 << 20), ..Default::default() };
        let (ws, resp) = tokio::time::timeout(
            CONNECT_TIMEOUT,
            tokio_tungstenite::client_async_with_config(request, stream, Some(config)),
        )
        .await
        .map_err(|_| Error::Timeout(format!("websocket handshake with {}", req.host)))??;
        let mode = match resp.headers().get(http::header::SEC_WEBSOCKET_PROTOCOL).and_then(|v| v.to_str().ok()) {
            Some(p) if p.eq_ignore_ascii_case("base64") => WsMode::Base64,
            _ => WsMode::Binary,
        };
        tracing::debug!(?mode, "websocket connected");
        Ok(Conn::Ws { ws: Box::new(ws), mode })
    }

    pub async fn send(&mut self, data: &[u8]) -> Result<()> {
        match self {
            Conn::Raw(s) => {
                s.write_all(data).await?;
                s.flush().await?;
            }
            Conn::Ws { ws, mode: WsMode::Binary } => ws.send(Message::Binary(data.to_vec())).await?,
            Conn::Ws { ws, mode: WsMode::Base64 } => ws.send(Message::Text(BASE64.encode(data))).await?,
        }
        Ok(())
    }

    /// Receive the next chunk of bytes. Returns `Ok(None)` on orderly close.
    /// Cancel-safe.
    pub async fn recv_chunk(&mut self) -> Result<Option<Vec<u8>>> {
        match self {
            Conn::Raw(s) => {
                let mut buf = vec![0u8; 64 * 1024];
                let n = s.read(&mut buf).await?;
                if n == 0 {
                    return Ok(None);
                }
                buf.truncate(n);
                Ok(Some(buf))
            }
            Conn::Ws { ws, mode } => loop {
                match ws.next().await {
                    None => return Ok(None),
                    Some(Err(e)) => return Err(e.into()),
                    Some(Ok(Message::Binary(b))) => return Ok(Some(b)),
                    Some(Ok(Message::Text(t))) if *mode == WsMode::Base64 => {
                        let b =
                            BASE64.decode(t.trim()).map_err(|e| Error::Protocol(format!("bad base64 frame: {e}")))?;
                        return Ok(Some(b));
                    }
                    Some(Ok(Message::Text(t))) => return Ok(Some(t.into_bytes())),
                    Some(Ok(Message::Close(frame))) => {
                        let reason = frame.map(|f| {
                            if f.reason.is_empty() {
                                format!("websocket close code {}", u16::from(f.code))
                            } else {
                                f.reason.to_string()
                            }
                        });
                        return Err(Error::Closed(reason));
                    }
                    Some(Ok(_)) => continue,
                }
            },
        }
    }

    pub async fn close(&mut self) {
        match self {
            Conn::Raw(s) => {
                let _ = s.shutdown().await;
            }
            Conn::Ws { ws, .. } => {
                let _ = ws.close(None).await;
            }
        }
    }
}

fn header_value(value: &str, what: impl std::fmt::Display) -> Result<http::HeaderValue> {
    value.parse().map_err(|_| Error::Protocol(format!("bad {what}")))
}

/// A [`Conn`] plus a receive buffer, for sequential handshakes and for
/// incremental message parsing.
pub struct BufConn {
    pub conn: Conn,
    pub buf: BytesMut,
}

impl BufConn {
    pub fn new(conn: Conn) -> Self {
        Self { conn, buf: BytesMut::with_capacity(256 * 1024) }
    }

    /// Pull one more chunk into the buffer. Cancel-safe.
    pub async fn fill(&mut self) -> Result<()> {
        match self.conn.recv_chunk().await? {
            Some(chunk) => {
                self.buf.extend_from_slice(&chunk);
                Ok(())
            }
            None => Err(Error::Closed(None)),
        }
    }

    pub async fn read_exact(&mut self, n: usize) -> Result<Vec<u8>> {
        while self.buf.len() < n {
            self.fill().await?;
        }
        let out = self.buf[..n].to_vec();
        self.buf.advance(n);
        Ok(out)
    }

    pub async fn read_exact_timeout(&mut self, n: usize, t: Duration, what: &str) -> Result<Vec<u8>> {
        tokio::time::timeout(t, self.read_exact(n)).await.map_err(|_| Error::Timeout(what.to_string()))?
    }

    pub async fn send(&mut self, data: &[u8]) -> Result<()> {
        self.conn.send(data).await
    }
}

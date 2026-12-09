//! Cisco UCS C-series CIMC 1.x/2.x (Avocent "nuova" Java viewer).
//!
//! Login is a form POST to `/data/login`; `viewer.jnlp(...)` then hands out a
//! one-time numeric user/password for the KVM. The KVM speaks Avocent AVSP:
//! every channel opens with an APCP session request on the KVM port whose
//! reply says whether to continue in TLS or cleartext, and then carries
//! packets with an 8-byte header (`"BEEF"`, type, total length; big-endian).
//! Control, keyboard and mouse use the primary channel. Video arrives on a
//! secondary channel, as VGA text-mode cells (plus font and palette tables)
//! or as ASPEED AST2100 frames.
//!
//! Both the web UI and the KVM channel offer only static-RSA TLS suites,
//! which rustls does not implement, so this backend uses OpenSSL.

use std::collections::{HashSet, VecDeque};
use std::pin::Pin;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use openssl::ssl::{SslConnector, SslMethod, SslVerifyMode, SslVersion};
use ring::rand::SecureRandom;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use super::{KvmBackend, SessionContext, Vendor};
use crate::codec::ast::{AstDecoder, Flavor, FrameParams};
use crate::codec::dvc::{ColorFormat as DvcColorFormat, DvcDecoder};
use crate::error::{Error, Result};
use crate::framebuffer::{Display, Rect};
use crate::input::{buttons, Command, InputEvent};
use crate::keymap;
use crate::transport::{self, BoxStream, BufConn, Conn};
use crate::BmcConfig;

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(20);
const HTTP_TIMEOUT: Duration = Duration::from_secs(30);
const KEEPALIVE: Duration = Duration::from_secs(20);
const SESSION_COOKIE: &str = "_appwebSessionId_";

const APCP_AVSP_PRIMARY: u8 = 3;
const APCP_AVSP_SECONDARY: u8 = 4;

mod kind {
    pub const VIDEO_ACK: u16 = 0x0000;
    pub const USER_LOGIN: u16 = 0x0100;
    pub const USER_LOGIN_V2: u16 = 0x0102;
    pub const KEYBOARD: u16 = 0x0200;
    pub const MOUSE: u16 = 0x0201;
    pub const KEYBOARD_LED_REQUEST: u16 = 0x0204;
    pub const SCREEN_REFRESH: u16 = 0x0301;
    pub const SET_DISPLAY_AREA: u16 = 0x0302;
    pub const SCALE_ONE_TO_ONE: u16 = 0x0304;
    pub const VIDEO_ENABLE: u16 = 0x030e;
    pub const KEEP_ALIVE: u16 = 0x0400;
    pub const SHARE_RESPONSE: u16 = 0x0413;

    pub const KEYBOARD_LED: u16 = 0x8100;
    pub const DISPLAY_RESOLUTION: u16 = 0x8201;
    pub const LOGIN_RESPONSE: u16 = 0x8300;
    pub const DISCONNECT_PENDING: u16 = 0x8301;
    pub const LOGIN_RESPONSE_V2: u16 = 0x8305;
    pub const SHARE_REQUEST: u16 = 0x8401;

    /// Secondary-channel only; the reply to the video channel login.
    pub const VIDEO_CONNECT_STATUS: u16 = 0x0084;
    pub const VIDEO_STOPPED: u16 = 0x8605;
    pub const DVC15_VIDEO: u16 = 0x8601;
    pub const DVC7_VIDEO: u16 = 0x8602;
    pub const DVC7_GRAY_VIDEO: u16 = 0x8603;
    pub const ASPEED_VIDEO: u16 = 0x8606;
    pub const TEXT_VIDEO: u16 = 0x8607;
    pub const PALETTE: u16 = 0x8608;
    pub const FONT_TABLE: u16 = 0x8609;
}

/// Answer to a sharing request from a second viewer (1 deny, 2 allow, 3 view-only).
const SHARE_DENY: u8 = 1;

fn ssl_err(e: openssl::error::ErrorStack) -> Error {
    Error::Protocol(format!("TLS: {e}"))
}

async fn tls_wrap(tcp: TcpStream, host: &str) -> Result<BoxStream> {
    let mut builder = SslConnector::builder(SslMethod::tls_client()).map_err(ssl_err)?;
    builder.set_verify(SslVerifyMode::NONE);
    builder.set_min_proto_version(Some(SslVersion::TLS1)).map_err(ssl_err)?;
    builder.set_cipher_list("ALL:@SECLEVEL=0").map_err(ssl_err)?;
    let mut config = builder.build().configure().map_err(ssl_err)?;
    config.set_verify_hostname(false);
    let ssl = config.into_ssl(host).map_err(ssl_err)?;
    let mut stream = tokio_openssl::SslStream::new(ssl, tcp).map_err(ssl_err)?;
    tokio::time::timeout(transport::CONNECT_TIMEOUT, Pin::new(&mut stream).connect())
        .await
        .map_err(|_| Error::Timeout(format!("TLS handshake with {host}")))?
        .map_err(|e| Error::Protocol(format!("TLS handshake with {host}: {e}")))?;
    Ok(Box::new(stream))
}

fn random_bytes<const N: usize>() -> Result<[u8; N]> {
    let mut b = [0u8; N];
    ring::rand::SystemRandom::new().fill(&mut b).map_err(|_| Error::Protocol("no system randomness".into()))?;
    Ok(b)
}

fn be16(b: &[u8], at: usize) -> u16 {
    u16::from_be_bytes([b[at], b[at + 1]])
}

fn be32(b: &[u8], at: usize) -> u32 {
    u32::from_be_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}

/// `encodeURIComponent`, as the login page applies to the form fields.
fn form_encode(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'!' | b'~' | b'*' | b'\'' | b'(' | b')' => {
                (b as char).to_string()
            }
            _ => format!("%{b:02X}"),
        })
        .collect()
}

fn xml_value<'a>(xml: &'a str, tag: &str) -> Option<&'a str> {
    let start = xml.find(&format!("<{tag}>"))? + tag.len() + 2;
    let end = start + xml[start..].find(&format!("</{tag}>"))?;
    Some(xml[start..end].trim())
}

struct HttpResponse {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl HttpResponse {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(k, _)| k == name).map(|(_, v)| v.as_str())
    }

    fn set_cookie(&self, name: &str) -> Option<String> {
        self.headers.iter().filter(|(k, _)| k == "set-cookie").find_map(|(_, v)| {
            let (kv, _) = v.split_once(';').unwrap_or((v, ""));
            let (k, val) = kv.split_once('=')?;
            (k.trim() == name && !val.trim().is_empty()).then(|| val.trim().to_string())
        })
    }

    fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
}

fn head_end(raw: &[u8]) -> Option<usize> {
    raw.windows(4).position(|w| w == b"\r\n\r\n").map(|p| p + 4)
}

fn response_complete(raw: &[u8]) -> bool {
    let Some(end) = head_end(raw) else { return false };
    let head = String::from_utf8_lossy(&raw[..end]).to_ascii_lowercase();
    let body = &raw[end..];
    if let Some(len) = head.lines().find_map(|l| l.strip_prefix("content-length:")) {
        return len.trim().parse::<usize>().is_ok_and(|n| body.len() >= n);
    }
    head.contains("transfer-encoding: chunked") && body.ends_with(b"0\r\n\r\n")
}

fn dechunk(mut body: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    while let Some(eol) = body.windows(2).position(|w| w == b"\r\n") {
        let size = String::from_utf8_lossy(&body[..eol]);
        let Ok(n) = usize::from_str_radix(size.split(';').next().unwrap_or("").trim(), 16) else { break };
        body = &body[eol + 2..];
        if n == 0 || body.len() < n {
            out.extend_from_slice(&body[..n.min(body.len())]);
            break;
        }
        out.extend_from_slice(&body[..n]);
        body = body.get(n + 2..).unwrap_or_default();
    }
    out
}

fn parse_response(raw: &[u8]) -> Result<HttpResponse> {
    let end = head_end(raw).ok_or_else(|| Error::Protocol("truncated HTTP response from CIMC".into()))?;
    let head = String::from_utf8_lossy(&raw[..end]);
    let mut lines = head.lines();
    let status = lines
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| Error::Protocol("bad HTTP status line from CIMC".into()))?;
    let headers: Vec<(String, String)> = lines
        .filter_map(|l| l.split_once(':'))
        .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_string()))
        .collect();
    let mut resp = HttpResponse { status, headers, body: raw[end..].to_vec() };
    if resp.header("transfer-encoding").is_some_and(|v| v.eq_ignore_ascii_case("chunked")) {
        resp.body = dechunk(&resp.body);
    }
    if resp.header("content-encoding").is_some_and(|v| v.eq_ignore_ascii_case("gzip")) {
        let mut out = Vec::new();
        std::io::Read::read_to_end(&mut flate2::read::GzDecoder::new(&resp.body[..]), &mut out)?;
        resp.body = out;
    }
    Ok(resp)
}

/// Just enough HTTP/1.1 for the three CIMC requests we need; reqwest can't
/// be pointed at an OpenSSL stream.
struct Web {
    host: String,
    port: u16,
    session: Option<String>,
}

impl Web {
    async fn request(&self, method: &str, path: &str, form: Option<&str>) -> Result<HttpResponse> {
        let tcp = transport::tcp_connect(&self.host, self.port).await?;
        let mut stream = tls_wrap(tcp, &self.host).await?;
        let authority = crate::http::base_url(&self.host, self.port, true);
        let authority = authority.trim_start_matches("https://");
        let mut req = format!(
            "{method} {path} HTTP/1.1\r\nHost: {authority}\r\nConnection: close\r\nUser-Agent: libconsole/0.1\r\n"
        );
        if let Some(s) = &self.session {
            req += &format!("Cookie: {SESSION_COOKIE}={s}\r\n");
        }
        if let Some(f) = form {
            req += &format!("Content-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n", f.len());
        }
        req += "\r\n";
        req += form.unwrap_or_default();
        stream.write_all(req.as_bytes()).await?;
        stream.flush().await?;

        let read = async {
            let mut raw = Vec::new();
            let mut chunk = vec![0u8; 16 * 1024];
            while !response_complete(&raw) {
                match stream.read(&mut chunk).await {
                    Ok(0) => break,
                    Ok(n) => raw.extend_from_slice(&chunk[..n]),
                    // Appweb drops the connection without a TLS close_notify.
                    Err(_) if !raw.is_empty() => break,
                    Err(e) => return Err(Error::Io(e)),
                }
            }
            Ok(raw)
        };
        let raw = tokio::time::timeout(HTTP_TIMEOUT, read)
            .await
            .map_err(|_| Error::Timeout(format!("CIMC {method} {path}")))??;
        parse_response(&raw)
    }

    async fn login(cfg: &BmcConfig) -> Result<Web> {
        let mut web = Web { host: cfg.host.clone(), port: cfg.https_port(), session: None };
        let form = format!("user={}&password={}", form_encode(&cfg.username), form_encode(&cfg.password));
        let resp = web.request("POST", "/data/login", Some(&form)).await?;
        let text = resp.text();
        web.session = resp.set_cookie(SESSION_COOKIE);
        match (xml_value(&text, "authResult"), &web.session) {
            (Some("0"), Some(_)) => Ok(web),
            (Some("4"), _) => Err(Error::Auth("user lacks the CIMC login privilege".into())),
            (Some("5"), _) => Err(Error::SessionRejected("CIMC has reached its maximum number of web sessions".into())),
            _ => Err(Error::Auth(format!("CIMC login failed ({}): {}", resp.status, text.trim()))),
        }
    }

    /// Hostname and firmware version from the unauthenticated `public/cimc.esp`.
    async fn identity(&self) -> Option<(String, String)> {
        let text = self.request("GET", "/public/cimc.esp", None).await.ok()?.text();
        let var = |name: &str| {
            let rest = &text[text.find(&format!("var {name} = \""))? + name.len() + 8..];
            Some(rest[..rest.find('"')?].to_string())
        };
        Some((var("hostname")?, var("fwVersion")?))
    }

    async fn kvm_credentials(&self) -> Result<KvmCredentials> {
        let host = self.host.trim_start_matches('[').trim_end_matches(']');
        let ipv6 = u8::from(host.contains(':'));
        let millis = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis()).unwrap_or_default();
        let resp = self.request("GET", &format!("/viewer.jnlp({host}@{ipv6}@{millis})"), None).await?;
        let text = resp.text();
        let re = regex::Regex::new(r"<argument>\s*(\w+)=([^<]*)</argument>").expect("valid regex");
        let arg = |name: &str| re.captures_iter(&text).find(|c| &c[1] == name).map(|c| c[2].trim().to_string());
        let (Some(user), Some(password)) = (arg("user"), arg("passwd")) else {
            return Err(Error::Protocol(format!(
                "viewer.jnlp ({}) has no KVM credentials; does the user have KVM privilege?",
                resp.status
            )));
        };
        let port = |name: &str| arg(name).and_then(|p| p.parse().ok()).unwrap_or(2068);
        Ok(KvmCredentials { user, password, control_port: port("kmport"), video_port: port("vport") })
    }

    async fn logout(&self) -> Result<()> {
        self.request("GET", "/data/logout", None).await.map(|_| ())
    }
}

/// True if `cfg.host` serves the CIMC 1.x/2.x web UI. Used by detection,
/// since these BMCs can't be reached over rustls at all.
pub(crate) async fn is_cimc(cfg: &BmcConfig) -> bool {
    let web = Web { host: cfg.host.clone(), port: cfg.https_port(), session: None };
    web.request("GET", "/", None).await.is_ok_and(|r| r.text().contains("Cisco Integrated Management Controller"))
}

struct KvmCredentials {
    user: String,
    password: String,
    control_port: u16,
    video_port: u16,
}

/// Open one AVSP channel: APCP session request, then TLS or cleartext as the
/// server's reply demands. Returns the channel and the AVSP major version.
async fn apcp_connect(host: &str, port: u16, protocol: u8) -> Result<(BufConn, u8)> {
    let mut tcp = transport::tcp_connect(host, port).await?;
    let mut req = Vec::with_capacity(53);
    req.extend_from_slice(b"APCP");
    req.extend_from_slice(&53u32.to_be_bytes());
    // Message type 0x0100, then protocol and our version 2.34.
    req.extend_from_slice(&[0x01, 0x00, 0, 0, protocol, 2, 34, 0]);
    // Acceptable connection types: cleartext | anonymous SSL.
    req.extend_from_slice(&5u32.to_be_bytes());
    req.push(32);
    req.extend_from_slice(&random_bytes::<32>()?);
    tcp.write_all(&req).await?;

    let mut reply = [0u8; 53];
    tokio::time::timeout(HANDSHAKE_TIMEOUT, tcp.read_exact(&mut reply))
        .await
        .map_err(|_| Error::Timeout("APCP session setup".into()))??;
    if &reply[..4] != b"APCP" || be16(&reply, 8) != 0x8100 {
        return Err(Error::Protocol("unexpected APCP reply from the CIMC KVM port".into()));
    }
    let (major, minor) = (reply[12], reply[13]);
    let caps = be32(&reply, 14);
    let redirect = be16(&reply, 18);
    tracing::debug!(protocol, version = format_args!("{major}.{minor}"), caps, redirect, "APCP session set up");
    if caps == 0 {
        return Err(Error::SessionRejected("KVM server refused the APCP session".into()));
    }
    if redirect != 0 {
        tcp = transport::tcp_connect(host, redirect).await?;
    }
    let stream: BoxStream = if caps & 1 != 0 {
        Box::new(tcp)
    } else if caps & 4 != 0 {
        tls_wrap(tcp, host).await?
    } else {
        return Err(Error::Unsupported(format!("APCP connection type {caps:#x}")));
    };
    Ok((BufConn::new(Conn::Raw(stream)), major))
}

fn packet(kind: u16, payload: &[u8]) -> Vec<u8> {
    let mut p = Vec::with_capacity(8 + payload.len());
    p.extend_from_slice(b"BEEF");
    p.extend_from_slice(&kind.to_be_bytes());
    p.extend_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
    p.extend_from_slice(payload);
    p
}

fn login_request(v2: bool, user: &str, password: &str, client_random: u32) -> Vec<u8> {
    let field = |s: &str| {
        let mut f = vec![s.len().min(96) as u8];
        f.extend_from_slice(&s.as_bytes()[..s.len().min(96)]);
        f.resize(97, 0);
        f
    };
    let mut body = field(user);
    body.extend(field(password));
    // RIP id (unused), port 1, channel 0.
    body.extend_from_slice(&[0; 8]);
    body.extend_from_slice(&[1, 0]);
    body.extend_from_slice(&client_random.to_be_bytes());
    if v2 {
        // Share mode: none.
        body.push(0);
        packet(kind::USER_LOGIN_V2, &body)
    } else {
        packet(kind::USER_LOGIN, &body)
    }
}

/// The secondary channel identifies itself with the randoms both sides
/// exchanged during the primary login.
fn video_channel_auth(client_random: u32, appliance_random: u32) -> Vec<u8> {
    let mut p = vec![0, 0, 0, 0, 1, 1, 0, 16];
    p.extend_from_slice(&client_random.to_be_bytes());
    p.extend_from_slice(&appliance_random.to_be_bytes());
    p
}

fn key_event(usage: u8, down: bool) -> Vec<u8> {
    packet(kind::KEYBOARD, &[0, u8::from(!down), 0, usage, 0, 0, 0, 0])
}

fn mouse_event(x: u16, y: u16, rfb_buttons: u8, wheel: i16) -> Vec<u8> {
    // RFB: 1=left 2=middle 4=right; AVSP: 1=left 2=right 4=middle.
    let b =
        (rfb_buttons & buttons::LEFT) | ((rfb_buttons & buttons::RIGHT) >> 1) | ((rfb_buttons & buttons::MIDDLE) << 1);
    let mut payload = vec![0, b];
    payload.extend_from_slice(&x.to_be_bytes());
    payload.extend_from_slice(&y.to_be_bytes());
    payload.extend_from_slice(&wheel.to_be_bytes());
    packet(kind::MOUSE, &payload)
}

struct Packet {
    kind: u16,
    body: Vec<u8>,
}

/// Secondary-channel packets carry a one-byte type with no `BEEF` magic;
/// map the video ones onto their primary-channel equivalents.
fn secondary_kind(t: u8) -> u16 {
    match t {
        0x80..=0x8f if t != 0x84 => 0x8600 | u16::from(t & 0x0f),
        t => u16::from(t),
    }
}

fn try_packet(conn: &mut BufConn) -> Result<Option<Packet>> {
    if conn.buf.len() < 8 {
        return Ok(None);
    }
    let len = be16(&conn.buf, 6) as usize;
    if len < 8 {
        return Err(Error::Protocol(format!("bad AVSP packet length {len}")));
    }
    if conn.buf.len() < len {
        return Ok(None);
    }
    let header = conn.buf.split_to(8);
    let body = conn.buf.split_to(len - 8).to_vec();
    let kind = if &header[..4] == b"BEEF" { be16(&header, 4) } else { secondary_kind(header[5]) };
    Ok(Some(Packet { kind, body }))
}

async fn next_packet(conn: &mut BufConn) -> Result<Packet> {
    loop {
        if let Some(p) = try_packet(conn)? {
            return Ok(p);
        }
        conn.fill().await?;
    }
}

struct LoginResponse {
    status: u8,
    appliance_random: u32,
    flags: u16,
}

impl LoginResponse {
    fn parse(p: &Packet) -> Result<Self> {
        let b = &p.body;
        if b.len() < 10 {
            return Err(Error::Protocol("short AVSP login response".into()));
        }
        let flags = if p.kind == kind::LOGIN_RESPONSE_V2 { be16(b, 8) } else { u16::from(b[3]) };
        Ok(LoginResponse { status: b[0], appliance_random: be32(b, 4), flags })
    }

    fn video_over_primary(&self) -> bool {
        self.flags & 1 != 0
    }

    fn view_only(&self) -> bool {
        self.flags & 0x40 != 0
    }

    fn error(&self) -> Error {
        let msg = match self.status {
            1 | 2 => return Error::Auth("CIMC rejected the one-time KVM credentials".into()),
            3 => return Error::Auth("KVM access denied".into()),
            9 => return Error::Auth("user lacks the KVM privilege".into()),
            4 | 12 => "the KVM console is in use",
            8 => "all KVM channels are in use",
            15 => "the active KVM user denied sharing",
            16 => "the sharing request timed out",
            n => return Error::Auth(format!("KVM login failed (status {n})")),
        };
        Error::SessionRejected(msg.into())
    }
}

pub struct Cisco {
    host: String,
    name: Option<String>,
    control: BufConn,
    video: Option<BufConn>,
    pending: VecDeque<Packet>,
}

impl Cisco {
    pub async fn connect(cfg: &BmcConfig) -> Result<Self> {
        let web = Web::login(cfg).await?;
        tracing::info!("CIMC login ok");
        let result = Self::open(&web, cfg).await;
        // The KVM session doesn't depend on the web session, so don't keep
        // one open for the lifetime of the console.
        if let Err(e) = web.logout().await {
            tracing::warn!("CIMC logout failed: {e}");
        }
        result
    }

    async fn open(web: &Web, cfg: &BmcConfig) -> Result<Self> {
        let name = web.identity().await.map(|(hostname, fw)| {
            tracing::info!(%hostname, firmware = %fw, "CIMC identity");
            format!("Cisco {hostname} ({})", cfg.host)
        });
        let creds = web.kvm_credentials().await?;
        let control_port = cfg.kvm_port.unwrap_or(creds.control_port);
        let video_port = cfg.kvm_port.unwrap_or(creds.video_port);

        let (mut control, major) = apcp_connect(&cfg.host, control_port, APCP_AVSP_PRIMARY).await?;
        let client_random = u32::from_be_bytes(random_bytes()?) % 10_000_000;
        control.send(&login_request(major >= 2, &creds.user, &creds.password, client_random)).await?;
        let mut pending = VecDeque::new();
        let login = loop {
            let p = tokio::time::timeout(HANDSHAKE_TIMEOUT, next_packet(&mut control))
                .await
                .map_err(|_| Error::Timeout("AVSP login response".into()))??;
            match p.kind {
                kind::LOGIN_RESPONSE | kind::LOGIN_RESPONSE_V2 => break LoginResponse::parse(&p)?,
                _ => pending.push_back(p),
            }
        };
        if login.status != 0 {
            return Err(login.error());
        }
        tracing::info!(flags = format_args!("{:#x}", login.flags), "AVSP KVM login ok");
        if login.view_only() {
            tracing::warn!("CIMC granted a view-only KVM session");
        }

        let video = if login.video_over_primary() {
            None
        } else {
            let (mut video, _) = apcp_connect(&cfg.host, video_port, APCP_AVSP_SECONDARY).await?;
            video.send(&video_channel_auth(client_random, login.appliance_random)).await?;
            Some(video)
        };
        Ok(Cisco { host: cfg.host.clone(), name, control, video, pending })
    }

    async fn start_video(&mut self) -> Result<()> {
        let mut area = 1024u16.to_be_bytes().to_vec();
        area.extend_from_slice(&768u16.to_be_bytes());
        area.resize(8, 0);
        self.control.send(&packet(kind::SET_DISPLAY_AREA, &area)).await?;
        self.control.send(&packet(kind::SCALE_ONE_TO_ONE, &[0; 8])).await?;
        self.control.send(&packet(kind::VIDEO_ENABLE, &[1, 1, 0, 0, 0, 0, 0, 0])).await?;
        // The viewer asks for the lock-key LEDs when it gains focus; the BMC
        // otherwise only reports some changes.
        self.control.send(&packet(kind::KEYBOARD_LED_REQUEST, &[0; 8])).await
    }

    async fn ack_video(&mut self) -> Result<()> {
        let ack = packet(kind::VIDEO_ACK, &[1, 0, 0, 0, 0, 0, 0, 0]);
        self.video.as_mut().unwrap_or(&mut self.control).send(&ack).await
    }
}

async fn fill(conn: &mut Option<BufConn>) -> Result<()> {
    match conn {
        Some(c) => c.fill().await,
        None => std::future::pending().await,
    }
}

#[async_trait::async_trait]
impl KvmBackend for Cisco {
    fn vendor(&self) -> Vendor {
        Vendor::Cisco
    }

    fn initial_size(&self) -> (u16, u16) {
        (1024, 768)
    }

    fn desktop_name(&self) -> String {
        self.name.clone().unwrap_or_else(|| format!("Cisco CIMC ({})", self.host))
    }

    async fn run(mut self: Box<Self>, mut ctx: SessionContext) -> Result<()> {
        let result = self.stream(&mut ctx).await;
        self.control.conn.close().await;
        if let Some(v) = &mut self.video {
            v.conn.close().await;
        }
        result
    }
}

#[derive(Default)]
struct Input {
    keys: HashSet<u8>,
    buttons: u8,
    pos: (u16, u16),
}

impl Cisco {
    async fn stream(&mut self, ctx: &mut SessionContext) -> Result<()> {
        let mut video = Video::new();
        let mut input = Input::default();
        let mut keepalive = tokio::time::interval_at(tokio::time::Instant::now() + KEEPALIVE, KEEPALIVE);
        if self.video.is_none() {
            self.start_video().await?;
        }
        while let Some(p) = self.pending.pop_front() {
            self.on_packet(p, &mut video, &ctx.display).await?;
        }
        loop {
            tokio::select! {
                res = self.control.fill() => {
                    res?;
                    while let Some(p) = try_packet(&mut self.control)? {
                        self.on_packet(p, &mut video, &ctx.display).await?;
                    }
                }
                res = fill(&mut self.video) => {
                    res?;
                    while let Some(p) = self.video.as_mut().map(try_packet).transpose()?.flatten() {
                        self.on_packet(p, &mut video, &ctx.display).await?;
                    }
                }
                _ = keepalive.tick() => self.control.send(&packet(kind::KEEP_ALIVE, &[0; 8])).await?,
                Some(ev) = ctx.input.recv() => self.on_input(ev, &mut input).await?,
                Some(c) = ctx.commands.recv() => match c {
                    Command::RefreshScreen => self.control.send(&packet(kind::SCREEN_REFRESH, &[0; 8])).await?,
                    Command::Power(a) => tracing::warn!(
                        action = ?a,
                        "power control isn't available over the CIMC KVM channel; use the CIMC web UI or IPMI"
                    ),
                },
                _ = ctx.shutdown.changed() => return Ok(()),
            }
        }
    }

    async fn on_packet(&mut self, p: Packet, video: &mut Video, display: &Display) -> Result<()> {
        match p.kind {
            kind::VIDEO_CONNECT_STATUS => self.start_video().await?,
            kind::TEXT_VIDEO => {
                video.text(&p.body, display);
                self.ack_video().await?;
            }
            kind::PALETTE => {
                video.palette(&p.body, display);
                self.ack_video().await?;
            }
            kind::FONT_TABLE => {
                video.font(&p.body, display);
                self.ack_video().await?;
            }
            kind::ASPEED_VIDEO | kind::DVC15_VIDEO | kind::DVC7_VIDEO | kind::DVC7_GRAY_VIDEO => {
                let start = video.graphics(p.kind, &p.body, display);
                // The viewer acknowledges every DVC packet but only the first
                // packet of each ASPEED frame.
                if start || p.kind != kind::ASPEED_VIDEO {
                    self.ack_video().await?;
                }
            }
            kind::VIDEO_STOPPED => display.fill(0, true),
            0x8600..=0x860f => {
                if !video.warned_unsupported {
                    tracing::warn!(kind = format_args!("{:#x}", p.kind), "unsupported AVSP video encoding");
                    video.warned_unsupported = true;
                }
                self.ack_video().await?;
            }
            kind::DISPLAY_RESOLUTION => self.control.send(&packet(kind::SCREEN_REFRESH, &[0; 8])).await?,
            kind::KEYBOARD_LED => {
                if let Some(&leds) = p.body.first() {
                    tracing::debug!(
                        scroll = leds & 1 != 0,
                        num = leds & 2 != 0,
                        caps = leds & 4 != 0,
                        "host keyboard LEDs"
                    );
                }
            }
            // We hold the console for all our viewers, so refuse a second
            // session the same way the MegaRAC backend does.
            kind::SHARE_REQUEST if p.body.len() >= 3 => {
                let user: String = p.body[3..].iter().filter(|&&b| b != 0).map(|&b| b as char).collect();
                tracing::info!(%user, "refusing KVM sharing request");
                let mut resp = [0u8; 8];
                resp[0] = SHARE_DENY;
                resp[2..4].copy_from_slice(&p.body[..2]);
                self.control.send(&packet(kind::SHARE_RESPONSE, &resp)).await?;
            }
            kind::DISCONNECT_PENDING => {
                tracing::warn!(reason = p.body.first().copied(), "CIMC is about to disconnect this KVM session");
            }
            _ => tracing::trace!(kind = format_args!("{:#x}", p.kind), len = p.body.len(), "AVSP packet"),
        }
        Ok(())
    }

    async fn on_input(&mut self, ev: InputEvent, input: &mut Input) -> Result<()> {
        match ev {
            InputEvent::Key { keysym, down } => {
                let Some((usage, _)) = keymap::keysym_to_hid(keysym) else { return Ok(()) };
                if down {
                    input.keys.insert(usage);
                } else {
                    input.keys.remove(&usage);
                }
                self.control.send(&key_event(usage, down)).await
            }
            InputEvent::Pointer { x, y, buttons: mask } => {
                let pressed = mask & !input.buttons;
                let wheel = if pressed & buttons::WHEEL_UP != 0 {
                    1
                } else if pressed & buttons::WHEEL_DOWN != 0 {
                    -1
                } else {
                    0
                };
                input.buttons = mask;
                input.pos = (x, y);
                self.control.send(&mouse_event(x, y, mask & 0x07, wheel)).await
            }
            InputEvent::ReleaseAll => {
                for usage in std::mem::take(&mut input.keys) {
                    self.control.send(&key_event(usage, false)).await?;
                }
                if input.buttons & 0x07 != 0 {
                    self.control.send(&mouse_event(input.pos.0, input.pos.1, 0, 0)).await?;
                }
                input.buttons = 0;
                Ok(())
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    None,
    Text,
    Graphics,
}

struct Video {
    mode: Mode,
    text: TextScreen,
    aspeed: AstDecoder,
    dvc: DvcDecoder,
    frame: Option<Frame>,
    warned_unsupported: bool,
}

impl Video {
    fn new() -> Self {
        Video {
            mode: Mode::None,
            text: TextScreen::default(),
            aspeed: AstDecoder::new(Flavor::ATEN),
            dvc: DvcDecoder::new(),
            frame: None,
            warned_unsupported: false,
        }
    }

    fn text(&mut self, body: &[u8], display: &Display) {
        let switched = self.mode != Mode::Text;
        if switched {
            self.mode = Mode::Text;
            self.text.full_redraw = true;
        }
        if let Some(dirty) = self.text.message(body) {
            self.text.blit(dirty, display);
        }
    }

    fn palette(&mut self, body: &[u8], display: &Display) {
        self.text.set_palette(body);
        if self.mode == Mode::Text {
            if let Some(dirty) = self.text.redraw() {
                self.text.blit(dirty, display);
            }
        }
    }

    fn font(&mut self, body: &[u8], display: &Display) {
        if self.text.load_font(body) && self.mode == Mode::Text {
            if let Some(dirty) = self.text.redraw() {
                self.text.blit(dirty, display);
            }
        }
    }

    /// Graphics frames span several packets, from one marked start-of-frame
    /// to one marked end-of-frame (or the next start). Returns true on
    /// start-of-frame.
    fn graphics(&mut self, kind: u16, body: &[u8], display: &Display) -> bool {
        if body.len() < 12 {
            return false;
        }
        let (height, width, flags) = (be16(body, 4), be16(body, 6), body[8]);
        let (start, end) = (flags & 1 != 0, flags & 2 != 0);
        if start {
            if let Some(frame) = self.frame.take() {
                self.decode(frame, display);
            }
            tracing::trace!(kind = format_args!("{kind:#x}"), width, height, mode = body[9], "video frame");
            self.frame = Some(Frame { kind, width, height, data: body[12..].to_vec() });
        } else if let Some(frame) = &mut self.frame {
            frame.data.extend_from_slice(&body[12..]);
        }
        if end {
            if let Some(frame) = self.frame.take() {
                self.decode(frame, display);
            }
        }
        start
    }

    fn decode(&mut self, Frame { kind, width, height, data }: Frame, display: &Display) {
        let full = Rect::new(0, 0, width, height);
        let switched = self.mode != Mode::Graphics;
        self.mode = Mode::Graphics;
        let format = match kind {
            kind::DVC15_VIDEO => DvcColorFormat::Rgb15,
            kind::DVC7_VIDEO => DvcColorFormat::Index7,
            kind::DVC7_GRAY_VIDEO => DvcColorFormat::Gray7,
            _ => {
                // The Avocent viewer ignores the per-frame table selectors and
                // always decodes 4:4:4 with luma table 4 and chroma table 7.
                let params = FrameParams {
                    width,
                    height,
                    mode420: false,
                    y_selector: 4,
                    uv_selector: 7,
                    advance_selector: 0,
                    mapping: 0,
                };
                let dirty = match self.aspeed.decode(params, &data[..data.len() & !3]) {
                    Ok(d) if !switched => d,
                    Ok(_) => vec![full],
                    Err(e) => {
                        tracing::debug!("decode error: {e}");
                        vec![full]
                    }
                };
                let d = &self.aspeed;
                display.blit(d.width(), d.height(), d.pixels(), d.stride(), &dirty);
                return;
            }
        };
        let changed = self.dvc.decode(format, width, height, &data);
        let d = &self.dvc;
        match changed {
            _ if switched => display.blit(d.width(), d.height(), d.pixels(), d.width() as usize, &[full]),
            Some(rect) => display.blit(d.width(), d.height(), d.pixels(), d.width() as usize, &[rect]),
            None => {}
        }
    }
}

struct Frame {
    kind: u16,
    width: u16,
    height: u16,
    data: Vec<u8>,
}

/// Standard VGA colours, used until the BMC sends its palette.
const VGA_PALETTE: [u32; 16] = [
    0x000000, 0x0000aa, 0x00aa00, 0x00aaaa, 0xaa0000, 0xaa00aa, 0xaa5500, 0xaaaaaa, 0x555555, 0x5555ff, 0x55ff55,
    0x55ffff, 0xff5555, 0xff55ff, 0xffff55, 0xffffff,
];

const FONT_TABLE_SIZE: usize = 8192;
const GLYPH_BYTES: usize = 32;

#[derive(Debug, Clone, Copy)]
struct Cursor {
    pos: usize,
    first: u8,
    last: u8,
}

/// A VGA text-mode screen rendered with the font the BMC captured from the
/// host, mirroring the Avocent viewer's `TextModeDecoder` (minus blinking).
struct TextScreen {
    fonts: [Vec<u8>; 2],
    font_received: [usize; 2],
    char_sets: u8,
    palette: Vec<u32>,
    rows: usize,
    cols: usize,
    width: u16,
    height: u16,
    cell_w: usize,
    cell_h: usize,
    /// Cells being assembled from the current frame's packets.
    incoming: Vec<u8>,
    filled: usize,
    /// Cells currently on screen: (character, attribute) pairs.
    cells: Vec<u8>,
    blink: bool,
    line_graphics: bool,
    underline_row: u8,
    cursor: Option<Cursor>,
    pixels: Vec<u32>,
    full_redraw: bool,
}

impl Default for TextScreen {
    fn default() -> Self {
        TextScreen {
            fonts: [vec![0; FONT_TABLE_SIZE], vec![0; FONT_TABLE_SIZE]],
            font_received: [0; 2],
            char_sets: 1,
            palette: VGA_PALETTE.to_vec(),
            rows: 0,
            cols: 0,
            width: 0,
            height: 0,
            cell_w: 0,
            cell_h: 0,
            incoming: Vec::new(),
            filled: 0,
            cells: Vec::new(),
            blink: false,
            line_graphics: false,
            underline_row: 0,
            cursor: None,
            pixels: Vec::new(),
            full_redraw: true,
        }
    }
}

impl TextScreen {
    /// Count (u16), bits per channel, then 8-bit R, G, B per entry.
    fn set_palette(&mut self, body: &[u8]) {
        if body.len() < 4 {
            return;
        }
        let count = be16(body, 0) as usize;
        self.palette =
            body[4..].chunks_exact(3).take(count).map(|c| u32::from_be_bytes([0, c[0], c[1], c[2]])).collect();
        self.palette.resize(16, 0);
    }

    /// Font id, number of character sets, offset (u16), then glyph data at
    /// 32 bytes per character. Returns true once a whole set has arrived.
    fn load_font(&mut self, body: &[u8]) -> bool {
        if body.len() < 4 {
            return false;
        }
        let id = usize::from(body[0] != 0);
        self.char_sets = body[1];
        let offset = (be16(body, 2) as usize).min(FONT_TABLE_SIZE);
        let data = &body[4..];
        let n = data.len().min(FONT_TABLE_SIZE - offset);
        self.fonts[id][offset..offset + n].copy_from_slice(&data[..n]);
        self.font_received[id] += data.len();
        let complete = self.font_received[0] >= FONT_TABLE_SIZE
            && (self.char_sets != 2 || self.font_received[1] >= FONT_TABLE_SIZE);
        if complete {
            self.font_received = [0; 2];
        }
        complete
    }

    fn resize(&mut self, rows: usize, cols: usize, width: u16, height: u16) -> bool {
        if rows == 0 || cols == 0 || (width as usize) < cols || (height as usize) < rows {
            return false;
        }
        (self.rows, self.cols, self.width, self.height) = (rows, cols, width, height);
        self.cell_w = width as usize / cols;
        self.cell_h = height as usize / rows;
        self.incoming = vec![0; rows * cols * 2];
        self.cells = vec![0; rows * cols * 2];
        self.pixels = vec![0; width as usize * height as usize];
        self.cursor = None;
        self.full_redraw = true;
        true
    }

    /// Header: 4 reserved, height, width, flags, underline row, rows, columns;
    /// then (character, attribute) pairs. The last packet of a frame ends with
    /// the cursor position and scan lines when they don't fit the cell data.
    fn message(&mut self, body: &[u8]) -> Option<Rect> {
        if body.len() <= 12 {
            return None;
        }
        let (height, width, flags) = (be16(body, 4), be16(body, 6), body[8]);
        let (rows, cols) = (body[10] as usize, body[11] as usize);
        let (start, end) = (flags & 1 != 0, flags & 2 != 0);

        if body.len() == 16 && start && end {
            let mut dirty = self.cursor.take().map(|c| self.render_cell(c.pos));
            let pos = be16(body, 12) as usize;
            if pos < self.rows * self.cols {
                self.cursor = Some(Cursor { pos, first: body[14], last: body[15] });
                dirty = union(dirty, self.draw_cursor());
            }
            return dirty;
        }

        if start {
            self.blink = flags & 0x08 != 0;
            self.line_graphics = flags & 0x10 != 0;
            self.underline_row = body[9];
            self.filled = 0;
            if (rows, cols, width, height) != (self.rows, self.cols, self.width, self.height)
                && !self.resize(rows, cols, width, height)
            {
                return None;
            }
        }
        if self.rows == 0 {
            return None;
        }

        let mut data = &body[12..];
        let total = self.incoming.len();
        let mut cursor = None;
        if end && self.filled + data.len() > total && data.len() >= 4 {
            let tail = &data[data.len() - 4..];
            let pos = be16(tail, 0) as usize;
            if pos < self.rows * self.cols {
                cursor = Some(Cursor { pos, first: tail[2], last: tail[3] });
            }
            data = &data[..data.len() - 4];
        }
        let n = data.len().min(total.saturating_sub(self.filled));
        self.incoming[self.filled..self.filled + n].copy_from_slice(&data[..n]);
        self.filled += n;
        if !end {
            return None;
        }

        let mut dirty = None;
        for i in 0..self.rows * self.cols {
            let cell = &self.incoming[i * 2..i * 2 + 2];
            if self.full_redraw || cell != &self.cells[i * 2..i * 2 + 2] {
                self.cells[i * 2..i * 2 + 2].copy_from_slice(cell);
                dirty = union(dirty, self.render_cell(i));
            }
        }
        self.full_redraw = false;
        if let Some(old) = self.cursor.take() {
            dirty = union(dirty, self.render_cell(old.pos));
        }
        self.cursor = cursor;
        if self.cursor.is_some() {
            dirty = union(dirty, self.draw_cursor());
        }
        dirty
    }

    fn redraw(&mut self) -> Option<Rect> {
        if self.rows == 0 {
            return None;
        }
        for i in 0..self.rows * self.cols {
            self.render_cell(i);
        }
        if self.cursor.is_some() {
            self.draw_cursor();
        }
        Some(Rect::new(0, 0, self.width, self.height))
    }

    fn blit(&self, dirty: Rect, display: &Display) {
        display.blit(self.width, self.height, &self.pixels, self.width as usize, &[dirty]);
    }

    fn color(&self, index: u8) -> u32 {
        self.palette.get(index as usize).copied().unwrap_or(0)
    }

    fn foreground(&self, attr: u8) -> u8 {
        if self.char_sets == 2 {
            attr & 0x07
        } else {
            attr & 0x0f
        }
    }

    fn cell_rect(&self, pos: usize) -> Rect {
        let (x, y) = ((pos % self.cols) * self.cell_w, (pos / self.cols) * self.cell_h);
        Rect::new(x as u16, y as u16, self.cell_w as u16, self.cell_h as u16)
    }

    fn render_cell(&mut self, pos: usize) -> Rect {
        let rect = self.cell_rect(pos);
        let (ch, attr) = (self.cells[pos * 2] as usize, self.cells[pos * 2 + 1]);
        // With two character sets, attribute bit 3 picks the font instead of
        // brightening the foreground.
        let font = if self.char_sets == 2 && attr & 0x08 == 0 { 1 } else { 0 };
        let fg = self.color(self.foreground(attr));
        let bg = self.color(if self.blink { (attr >> 4) & 0x07 } else { attr >> 4 });
        let underline = (attr & 0x77 == 1).then_some(self.underline_row as usize).filter(|&r| r >= 1).map(|r| r - 1);
        // VGA line-drawing characters extend into the ninth column.
        let extends = self.line_graphics && (0xc0..=0xdf).contains(&ch);
        let width = self.width as usize;
        for row in 0..self.cell_h {
            let bits = if row < GLYPH_BYTES { self.fonts[font][ch * GLYPH_BYTES + row] } else { 0 };
            let underlined = underline == Some(row);
            let line = (rect.y as usize + row) * width + rect.x as usize;
            for col in 0..self.cell_w {
                let on = match col {
                    0..=7 => bits & (0x80 >> col) != 0 || underlined,
                    8 => extends && (bits & 1 != 0 || underlined),
                    _ => false,
                };
                self.pixels[line + col] = if on { fg } else { bg };
            }
        }
        rect
    }

    /// The cursor is a solid block covering scan lines `first..=last`, drawn
    /// from the bottom of the cell in the cell's foreground colour.
    fn draw_cursor(&mut self) -> Rect {
        let Some(c) = self.cursor else { return Rect::new(0, 0, 0, 0) };
        let rect = self.cell_rect(c.pos);
        let (first, last) = (c.first as usize, (c.last as usize).min(self.cell_h));
        if first > self.cell_h || last < first {
            return rect;
        }
        let lines = (last - first + 1).min(self.cell_h);
        let color = self.color(self.foreground(self.cells[c.pos * 2 + 1]));
        let width = self.width as usize;
        for row in self.cell_h - lines..self.cell_h {
            let line = (rect.y as usize + row) * width + rect.x as usize;
            self.pixels[line..line + self.cell_w].fill(color);
        }
        rect
    }
}

fn union(a: Option<Rect>, b: Rect) -> Option<Rect> {
    let Some(a) = a else { return Some(b) };
    let (x0, y0) = (a.x.min(b.x), a.y.min(b.y));
    let (x1, y1) = ((a.x + a.w).max(b.x + b.w), (a.y + a.h).max(b.y + b.h));
    Some(Rect::new(x0, y0, x1 - x0, y1 - y0))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wire_formats() {
        assert_eq!(packet(kind::KEEP_ALIVE, &[0; 8])[..8], *b"BEEF\x04\x00\x00\x10");
        let login = login_request(true, "123", "456", 7);
        assert_eq!(login.len(), 217);
        assert_eq!(&login[8..12], &[3, b'1', b'2', b'3']);
        assert_eq!(&login[202..216], &[0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 7]);
        assert_eq!(key_event(0x28, false)[8..12], [0, 1, 0, 0x28]);
        assert_eq!(mouse_event(0x102, 0x304, buttons::RIGHT, -1)[8..], [0, 2, 1, 2, 3, 4, 0xff, 0xff]);
        assert_eq!(secondary_kind(0x87), kind::TEXT_VIDEO);
        assert_eq!(secondary_kind(0x84), kind::VIDEO_CONNECT_STATUS);
        assert_eq!(form_encode("a&b c!"), "a%26b%20c!");
    }

    #[test]
    fn parses_http() {
        let raw = b"HTTP/1.1 200 OK\r\nSet-Cookie: _appwebSessionId_=abc; path=/\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nfoo\r\n2\r\nba\r\n0\r\n\r\n";
        assert!(response_complete(raw));
        let r = parse_response(raw).unwrap();
        assert_eq!((r.status, r.body.as_slice()), (200, &b"fooba"[..]));
        assert_eq!(r.set_cookie(SESSION_COOKIE).as_deref(), Some("abc"));
        assert_eq!(xml_value("<root> <authResult>0</authResult> </root>", "authResult"), Some("0"));
    }

    #[test]
    fn renders_text_mode() {
        let mut t = TextScreen::default();
        // Glyph for 'A': top row fully lit.
        let mut font = vec![0, 1, 0, 0];
        font.extend(vec![0u8; FONT_TABLE_SIZE]);
        font[4 + b'A' as usize * GLYPH_BYTES] = 0xff;
        assert!(t.load_font(&font));
        // 2x1 screen of 9x16 cells; 'A' white on blue, then a blank; cursor at cell 1.
        let mut msg = vec![0xde, 0xad, 0xbe, 0xef, 0, 16, 0, 18, 0x03, 0, 1, 2];
        msg.extend_from_slice(&[b'A', 0x1f, b' ', 0x07]);
        msg.extend_from_slice(&[0, 1, 14, 15]);
        let dirty = t.message(&msg).unwrap();
        assert_eq!((dirty.w, dirty.h), (18, 16));
        assert_eq!(t.pixels[0], VGA_PALETTE[15]);
        assert_eq!(t.pixels[8], VGA_PALETTE[1]);
        assert_eq!(t.pixels[18], VGA_PALETTE[1]);
        // Cursor: bottom two scan lines of cell 1 in its foreground colour.
        assert_eq!(t.pixels[15 * 18 + 9], VGA_PALETTE[7]);
        assert_eq!(t.pixels[13 * 18 + 9], VGA_PALETTE[0]);
    }
}

//! Supermicro X9–X11 (ATEN iKVM).
//!
//! Login is `POST /cgi/login.cgi` (SID cookie). The BMC then mints one-time
//! KVM credentials for its viewer, either in the Java Web Start JNLP
//! (`url_redirect.cgi?url_name=ikvm&url_type=jwsk`) or in the HTML5 viewer
//! page (`man_ikvm_html5_bootstrap`, hidden `entry_value`).
//!
//! The KVM protocol is ATEN's RFB dialect ("RFB 055.008"): security type 16
//! sends a 24-byte username and password, ServerInit carries 12 extra bytes,
//! framebuffer updates use 20-byte rectangle headers with an explicit data
//! length, and the payload is ASPEED AST2100 video (encoding 87). It is
//! reachable as raw TCP on the iKVM port (X9, some X10), TLS with a client
//! certificate on the iKVM port (newer Java-only firmware), or a WebSocket on
//! the HTTPS port (HTML5 viewer).

use std::time::Duration;

use bytes::Buf;
use regex::Regex;

use super::{KvmBackend, SessionContext, Vendor};
use crate::codec::ast::{AstDecoder, Flavor, FrameParams};
use crate::error::{Error, Result};
use crate::framebuffer::Rect;
use crate::input::{Command, InputEvent, PowerAction};
use crate::keymap;
use crate::transport::{self, BufConn, ClientIdentity, Conn, WsRequest};
use crate::BmcConfig;

const ENC_AST2100: i32 = 87;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// How to reach the iKVM server.
#[derive(Debug, Clone, Default)]
pub enum SupermicroTransport {
    /// WebSocket on the HTTPS port if the firmware has the HTML5 viewer,
    /// otherwise the raw iKVM port.
    #[default]
    Auto,
    /// The HTML5 viewer's WebSocket on the HTTPS port.
    WebSocket,
    /// Plain TCP to the iKVM port (default 5900).
    Tcp,
    /// TLS to the iKVM port with the client certificate embedded in the
    /// firmware's Java viewer.
    Tls(ClientIdentity),
}

#[derive(Debug, Clone)]
struct KvmCredentials {
    user: String,
    password: String,
    port: u16,
}

#[derive(Debug, Clone, Default)]
struct ServerInit {
    width: u16,
    height: u16,
    name: String,
    session_id: u32,
    video_enabled: bool,
    input_enabled: bool,
}

pub struct Supermicro {
    web: Web,
    conn: BufConn,
    init: ServerInit,
}

/// Authenticated web session. ATEN session IDs routinely contain characters
/// RFC 6265 forbids in cookie values (`\`, `[`), which cookie jars drop, so
/// the SID is sent as an explicit header.
struct Web {
    http: reqwest::Client,
    base: String,
    sid: String,
}

impl Web {
    async fn get_text(&self, path: &str) -> Result<String> {
        let resp = self
            .http
            .get(format!("{}{path}", self.base))
            .header(reqwest::header::COOKIE, format!("SID={}", self.sid))
            .send()
            .await?;
        Ok(resp.text().await?)
    }

    async fn logout(&self) -> Result<()> {
        self.get_text("/cgi/logout.cgi").await.map(|_| ())
    }
}

impl Supermicro {
    pub async fn connect(cfg: &BmcConfig) -> Result<Self> {
        let http = crate::http::client()?;
        let base = cfg.base_url();
        let resp = http
            .post(format!("{base}/cgi/login.cgi"))
            .form(&[("name", cfg.username.as_str()), ("pwd", cfg.password.as_str())])
            .send()
            .await?;
        let sid = crate::http::set_cookie(&resp, "SID");
        let body = resp.text().await.unwrap_or_default();
        let Some(sid) = sid else {
            return Err(Error::Auth("Supermicro login rejected (no SID issued)".into()));
        };
        if !body.contains("mainmenu") && !body.contains("url_redirect.cgi") {
            tracing::debug!(%body, "unexpected login response");
        }
        tracing::info!("Supermicro login ok");

        let web = Web { http, base, sid };
        match Self::open(&web, cfg).await {
            Ok((conn, init)) => Ok(Self { web, conn, init }),
            Err(e) => {
                let _ = web.logout().await;
                Err(e)
            }
        }
    }

    async fn open(web: &Web, cfg: &BmcConfig) -> Result<(BufConn, ServerInit)> {
        let attempt_ws = |creds: KvmCredentials| async move {
            let conn = Conn::websocket(WsRequest {
                host: cfg.host.clone(),
                port: cfg.https_port(),
                path: "/".into(),
                tls: true,
                cookies: vec![("SID".into(), web.sid.clone())],
                ..Default::default()
            })
            .await?;
            rfb_handshake(BufConn::new(conn), &creds).await
        };
        let attempt_tcp = |creds: KvmCredentials| async move {
            let tcp = transport::tcp_connect(&cfg.host, creds.port).await?;
            rfb_handshake(BufConn::new(Conn::Raw(Box::new(tcp))), &creds).await
        };

        match cfg.supermicro_transport.clone() {
            SupermicroTransport::WebSocket => attempt_ws(html5_credentials(web).await?).await,
            SupermicroTransport::Tcp => attempt_tcp(jnlp_credentials(web, cfg.kvm_port).await?).await,
            SupermicroTransport::Tls(id) => {
                let creds = jnlp_credentials(web, cfg.kvm_port).await?;
                let tls = transport::tls_connect(&cfg.host, creds.port, Some(&id)).await?;
                rfb_handshake(BufConn::new(Conn::Raw(tls)), &creds).await
            }
            SupermicroTransport::Auto => {
                let mut errors = Vec::new();
                match html5_credentials(web).await {
                    Ok(creds) => match attempt_ws(creds).await {
                        Ok(ok) => return Ok(ok),
                        Err(e) => errors.push(format!("HTML5 websocket: {e}")),
                    },
                    Err(e) => errors.push(format!("HTML5 viewer: {e}")),
                }
                match jnlp_credentials(web, cfg.kvm_port).await {
                    Ok(creds) => {
                        let port = creds.port;
                        match attempt_tcp(creds).await {
                            Ok(ok) => return Ok(ok),
                            Err(e) => errors.push(format!(
                                "iKVM port {port} over plain TCP (firmware that wraps this port in TLS needs the Java viewer's client certificate): {e}"
                            )),
                        }
                    }
                    Err(e) => errors.push(format!("Java iKVM launcher: {e}")),
                }
                Err(Error::SessionRejected(errors.join("; ")))
            }
        }
    }
}

async fn html5_credentials(web: &Web) -> Result<KvmCredentials> {
    let page = web.get_text("/cgi/url_redirect.cgi?url_name=man_ikvm_html5_bootstrap").await?;
    let re = Regex::new(r#"id="entry_value"\s+value="([^"]+)""#).expect("static regex");
    let value = re
        .captures(&page)
        .and_then(|c| c.get(1))
        .map(|m| m.as_str().to_string())
        .ok_or_else(|| Error::Unsupported("firmware has no HTML5 iKVM viewer".into()))?;
    // The viewer slices the token at fixed offsets: 15-byte user, 9-byte password.
    if value.len() < 24 {
        return Err(Error::Protocol(format!("unexpected HTML5 KVM token length {}", value.len())));
    }
    Ok(KvmCredentials { user: value[..15].to_string(), password: value[15..24].to_string(), port: 443 })
}

async fn jnlp_credentials(web: &Web, port_override: Option<u16>) -> Result<KvmCredentials> {
    let jnlp = web.get_text("/cgi/url_redirect.cgi?url_name=ikvm&url_type=jwsk").await?;
    let re = Regex::new(r"<argument>([^<]*)</argument>").expect("static regex");
    let args: Vec<&str> = re.captures_iter(&jnlp).filter_map(|c| c.get(1)).map(|m| m.as_str()).collect();
    // Older JNLPs list host, user, password, ... directly; newer ones prefix
    // a codebase and the native-library jar names.
    let host_idx = args.iter().position(|a| !a.contains("://") && !a.ends_with(".jar"));
    let Some(i) = host_idx.filter(|&i| args.len() > i + 2) else {
        return Err(Error::Protocol("could not parse iKVM JNLP launcher".into()));
    };
    let user = args[i + 1].to_string();
    let password = args[i + 2].to_string();
    // The KVM port follows two auxiliary ports and a few flags; default 5900.
    let port = port_override.or_else(|| args.get(i + 9).and_then(|p| p.parse().ok())).unwrap_or(5900);
    Ok(KvmCredentials { user, password, port })
}

async fn rfb_handshake(mut c: BufConn, creds: &KvmCredentials) -> Result<(BufConn, ServerInit)> {
    let version = c.read_exact_timeout(12, HANDSHAKE_TIMEOUT, "iKVM server never sent its RFB version").await?;
    let vs = String::from_utf8_lossy(&version).to_string();
    tracing::debug!(version = vs.trim(), "iKVM version");
    if !vs.starts_with("RFB ") {
        return Err(Error::Protocol(format!("not an RFB server: {vs:?}")));
    }
    c.send(&version).await?;
    let minor: u32 = vs[8..11].parse().unwrap_or(8);
    let major: u32 = vs[4..7].parse().unwrap_or(3);
    let modern = major > 3 || minor >= 7;

    let scheme = if modern {
        let n = c.read_exact(1).await?[0] as usize;
        if n == 0 {
            let len = u32::from_be_bytes(c.read_exact(4).await?.try_into().unwrap()) as usize;
            let reason = String::from_utf8_lossy(&c.read_exact(len).await?).to_string();
            return Err(Error::SessionRejected(reason));
        }
        let types = c.read_exact(n).await?;
        let pick = types.iter().copied().filter(|&t| t == 16 || t == 15).max().or(types.first().copied());
        let pick = pick.unwrap_or(16);
        c.send(&[pick]).await?;
        pick
    } else {
        u32::from_be_bytes(c.read_exact(4).await?.try_into().unwrap()) as u8
    };
    if scheme != 16 && scheme != 15 {
        return Err(Error::Unsupported(format!("iKVM security type {scheme}")));
    }

    let _challenge = c.read_exact_timeout(24, HANDSHAKE_TIMEOUT, "iKVM auth challenge").await?;
    let mut auth = vec![0u8; 48];
    auth[..creds.user.len().min(24)].copy_from_slice(&creds.user.as_bytes()[..creds.user.len().min(24)]);
    auth[24..24 + creds.password.len().min(24)].copy_from_slice(&creds.password.as_bytes()[..creds.password.len().min(24)]);
    c.send(&auth).await?;

    let result = u32::from_be_bytes(c.read_exact_timeout(4, HANDSHAKE_TIMEOUT, "iKVM auth result").await?.try_into().unwrap());
    if result != 0 {
        let mut reason = format!("iKVM authentication failed ({result})");
        if modern && minor >= 8 {
            if let Ok(len) = c.read_exact_timeout(4, Duration::from_secs(1), "reason").await {
                let len = u32::from_be_bytes(len.try_into().unwrap()) as usize;
                if let Ok(r) = c.read_exact_timeout(len.min(4096), Duration::from_secs(1), "reason").await {
                    reason = String::from_utf8_lossy(&r).to_string();
                }
            }
        }
        return Err(Error::Auth(reason));
    }

    c.send(&[1]).await?; // ClientInit: shared
    let si = c.read_exact_timeout(24, HANDSHAKE_TIMEOUT, "iKVM ServerInit").await?;
    let width = u16::from_be_bytes([si[0], si[1]]);
    let height = u16::from_be_bytes([si[2], si[3]]);
    let name_len = u32::from_be_bytes([si[20], si[21], si[22], si[23]]) as usize;
    let name = String::from_utf8_lossy(&c.read_exact(name_len.min(4096)).await?).to_string();
    let ext = c.read_exact(12).await?;
    let init = ServerInit {
        width,
        height,
        name,
        session_id: u32::from_be_bytes([ext[4], ext[5], ext[6], ext[7]]),
        video_enabled: ext[8] != 0,
        input_enabled: ext[9] != 0,
    };
    tracing::info!(
        width = init.width,
        height = init.height,
        name = %init.name,
        session_id = init.session_id,
        video = init.video_enabled,
        input = init.input_enabled,
        "iKVM session established"
    );
    Ok((c, init))
}

enum Msg {
    Update(Vec<RectMsg>),
    Cursor,
    /// User list / session event (ATEN type 57).
    Session { code: u16, text: String },
    Other(u8),
}

struct RectMsg {
    rect: Rect,
    encoding: i32,
    data: Vec<u8>,
}

/// Parse one server message from the buffer. `Ok(None)` means "need more data".
fn try_message(c: &mut BufConn) -> Result<Option<Msg>> {
    let buf = &c.buf;
    let Some(&kind) = buf.first() else { return Ok(None) };
    let need = |n: usize| buf.len() >= n;
    match kind {
        0 => {
            if !need(4) {
                return Ok(None);
            }
            let nrects = u16::from_be_bytes([buf[2], buf[3]]) as usize;
            let mut off = 4;
            for _ in 0..nrects {
                if !need(off + 20) {
                    return Ok(None);
                }
                let len = u32::from_be_bytes([buf[off + 16], buf[off + 17], buf[off + 18], buf[off + 19]]) as usize;
                off += 20 + len;
            }
            if !need(off) {
                return Ok(None);
            }
            c.buf.advance(4);
            let mut rects = Vec::with_capacity(nrects);
            for _ in 0..nrects {
                let h = c.buf.split_to(20);
                let be16 = |o: usize| u16::from_be_bytes([h[o], h[o + 1]]);
                let len = u32::from_be_bytes([h[16], h[17], h[18], h[19]]) as usize;
                rects.push(RectMsg {
                    rect: Rect::new(be16(0), be16(2), be16(4), be16(6)),
                    encoding: i32::from_be_bytes([h[8], h[9], h[10], h[11]]),
                    data: c.buf.split_to(len).to_vec(),
                });
            }
            Ok(Some(Msg::Update(rects)))
        }
        4 => {
            if !need(21) {
                return Ok(None);
            }
            let be32 = |o: usize| u32::from_be_bytes([buf[o], buf[o + 1], buf[o + 2], buf[o + 3]]) as usize;
            let (w, h, valid) = (be32(9), be32(13), be32(17));
            let total = if valid == 1 { 21 + 4 + w * h * 2 } else { 21 };
            if !need(total) {
                return Ok(None);
            }
            c.buf.advance(total);
            Ok(Some(Msg::Cursor))
        }
        2 => {
            c.buf.advance(1);
            Ok(Some(Msg::Other(kind)))
        }
        57 => {
            // Session notice: u32 counter, 4 decimal digits of event code,
            // then "<session id> <user> <ip>" NUL-padded to 256 bytes.
            if !need(1 + 264) {
                return Ok(None);
            }
            let m = c.buf.split_to(1 + 264);
            let code = m[5..9].iter().fold(0u16, |acc, &d| acc * 10 + d as u16);
            let text = String::from_utf8_lossy(&m[9..]).trim_end_matches('\0').to_string();
            Ok(Some(Msg::Session { code, text }))
        }
        22 | 55 => {
            let total = if kind == 22 { 2 } else { 4 };
            if !need(total) {
                return Ok(None);
            }
            c.buf.advance(total);
            Ok(Some(Msg::Other(kind)))
        }
        other => {
            // Lengths of the remaining ATEN messages are undocumented; the
            // vendor viewer discards everything it has buffered, so do the same.
            tracing::debug!(kind = other, buffered = c.buf.len(), "unknown iKVM message, discarding buffer");
            c.buf.clear();
            Ok(Some(Msg::Other(other)))
        }
    }
}

fn fb_request(incremental: bool, w: u16, h: u16) -> Vec<u8> {
    let mut m = vec![3, incremental as u8, 0, 0, 0, 0];
    m.extend(w.to_be_bytes());
    m.extend(h.to_be_bytes());
    m
}

fn key_event(usage: u8, down: bool) -> [u8; 18] {
    let mut m = [0u8; 18];
    m[0] = 4;
    m[2] = down as u8;
    m[5..9].copy_from_slice(&(usage as u32).to_be_bytes());
    m
}

fn pointer_event(x: u16, y: u16, mask: u8) -> [u8; 18] {
    let mut m = [0u8; 18];
    m[0] = 5;
    m[2] = mask;
    m[3..5].copy_from_slice(&x.to_be_bytes());
    m[5..7].copy_from_slice(&y.to_be_bytes());
    m
}

#[async_trait::async_trait]
impl KvmBackend for Supermicro {
    fn vendor(&self) -> Vendor {
        Vendor::Supermicro
    }

    fn initial_size(&self) -> (u16, u16) {
        if self.init.width > 0 && self.init.height > 0 {
            (self.init.width, self.init.height)
        } else {
            (1024, 768)
        }
    }

    fn desktop_name(&self) -> String {
        if self.init.name.is_empty() { "Supermicro iKVM".into() } else { self.init.name.clone() }
    }

    async fn run(mut self: Box<Self>, mut ctx: SessionContext) -> Result<()> {
        let result = self.stream(&mut ctx).await;
        self.conn.conn.close().await;
        if let Err(e) = self.web.logout().await {
            tracing::warn!("Supermicro logout failed: {e}");
        }
        result
    }
}

impl Supermicro {
    async fn stream(&mut self, ctx: &mut SessionContext) -> Result<()> {
        if !self.init.video_enabled {
            tracing::warn!("iKVM reports video disabled for this session");
        }
        if !self.init.input_enabled {
            tracing::warn!("iKVM session is view-only (keyboard/mouse disabled)");
        }
        let mut decoder = AstDecoder::new(Flavor::ATEN);
        let (mut w, mut h) = self.initial_size();
        let mut mode420 = true;
        let mut last_buttons = 0u8;
        let mut last_pos = (0u16, 0u16);
        self.conn.send(&fb_request(false, w, h)).await?;
        let mut retry: Option<tokio::time::Instant> = None;

        loop {
            let sleep_until = retry.unwrap_or_else(|| tokio::time::Instant::now() + Duration::from_secs(3600));
            tokio::select! {
                res = self.conn.fill() => {
                    res?;
                    while let Some(msg) = try_message(&mut self.conn)? {
                        let rects = match msg {
                            Msg::Update(rects) => rects,
                            Msg::Cursor => continue,
                            Msg::Session { code, text } => {
                                let reason = match code {
                                    0 | 1 => { tracing::info!(session = %text, "iKVM user present"); continue }
                                    2 => { tracing::info!(session = %text, "iKVM user left"); continue }
                                    3 => "web session logged out",
                                    4 => "too many iKVM sessions",
                                    8 => "BIOS update in progress",
                                    9 => "BMC firmware update in progress",
                                    10 => "RAID upgrade in progress",
                                    _ => { tracing::debug!(code, session = %text, "iKVM session notice"); continue }
                                };
                                return Err(Error::Closed(Some(reason.into())));
                            }
                            Msg::Other(kind) => {
                                tracing::trace!(kind, "iKVM message");
                                continue;
                            }
                        };
                        let mut signal = true;
                        for r in rects {
                            if r.encoding != ENC_AST2100 {
                                tracing::debug!(encoding = r.encoding, "ignoring non-AST2100 rectangle");
                                continue;
                            }
                            if r.data.is_empty() {
                                signal = false;
                                continue;
                            }
                            if r.data.len() < 4 {
                                continue;
                            }
                            (w, h) = (r.rect.w, r.rect.h);
                            match u16::from_be_bytes([r.data[2], r.data[3]]) {
                                422 => mode420 = true,
                                444 => mode420 = false,
                                _ => {}
                            }
                            let params = FrameParams {
                                width: w,
                                height: h,
                                mode420,
                                y_selector: r.data[0],
                                uv_selector: r.data[1],
                                advance_selector: 0,
                                mapping: 0,
                            };
                            let dirty = match decoder.decode(params, &r.data[4..]) {
                                Ok(d) => d,
                                Err(e) => {
                                    tracing::debug!("decode error: {e}");
                                    vec![Rect::new(0, 0, w, h)]
                                }
                            };
                            ctx.display.blit(decoder.width(), decoder.height(), decoder.pixels(), decoder.stride(), &dirty);
                        }
                        if signal {
                            self.conn.send(&fb_request(true, w, h)).await?;
                        } else {
                            ctx.display.fill(0, true);
                            retry = Some(tokio::time::Instant::now() + Duration::from_secs(1));
                        }
                    }
                }
                _ = tokio::time::sleep_until(sleep_until), if retry.is_some() => {
                    retry = None;
                    self.conn.send(&fb_request(false, w, h)).await?;
                }
                Some(ev) = ctx.input.recv() => {
                    match ev {
                        InputEvent::Key { keysym, down } => {
                            if let Some((usage, _)) = keymap::keysym_to_hid(keysym) {
                                self.conn.send(&key_event(usage, down)).await?;
                            }
                        }
                        InputEvent::Pointer { x, y, buttons } => {
                            last_buttons = buttons;
                            last_pos = (x, y);
                            self.conn.send(&pointer_event(x, y, buttons)).await?;
                        }
                        InputEvent::ReleaseAll => {
                            for usage in (0xe0..=0xe7).chain([0x04]) {
                                self.conn.send(&key_event(usage, false)).await?;
                            }
                            if last_buttons != 0 {
                                last_buttons = 0;
                                self.conn.send(&pointer_event(last_pos.0, last_pos.1, 0)).await?;
                            }
                        }
                    }
                }
                Some(c) = ctx.commands.recv() => {
                    match c {
                        Command::RefreshScreen => self.conn.send(&fb_request(false, w, h)).await?,
                        Command::Power(a) => {
                            let option = match a {
                                PowerAction::Off => 0,
                                PowerAction::On => 1,
                                PowerAction::Reset | PowerAction::Cycle => 2,
                                PowerAction::SoftShutdown => 3,
                            };
                            self.conn.send(&[26, option]).await?;
                        }
                    }
                }
                _ = ctx.shutdown.changed() => return Ok(()),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wire_formats() {
        assert_eq!(key_event(0x04, true)[..9], [4, 0, 1, 0, 0, 0, 0, 0, 4]);
        assert_eq!(pointer_event(0x0102, 0x0304, 1)[..7], [5, 0, 1, 1, 2, 3, 4]);
        assert_eq!(fb_request(true, 1024, 768), vec![3, 1, 0, 0, 0, 0, 4, 0, 3, 0]);
    }
}

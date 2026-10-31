//! AMI MegaRAC SP-X: REST login, `/api/settings/media/h5viewercfg` for the KVM
//! token, then IVTP over `wss://host/kvm`.
//!
//! IVTP packets are `u16 type | u32 length | u16 status` (little-endian)
//! followed by `length` bytes. Video arrives as `CMD_VIDEO_PACKETS` fragments:
//! a 2-byte prefix, an 86-byte ASPEED frame header on the first fragment of
//! each frame, then compressed data until `CompressSize` bytes are collected.
//! Keyboard and mouse are USB HID reports wrapped in an "IUSB" header.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use bytes::Buf;
use serde::Deserialize;

use super::{KvmBackend, SessionContext, Vendor};
use crate::codec::ast::{AstDecoder, Flavor, FrameParams};
use crate::error::{Error, Result};
use crate::input::{buttons, Command, HidKeyboard, InputEvent, PowerAction};
use crate::transport::{BufConn, Conn, WsRequest};
use crate::BmcConfig;

mod cmd {
    pub const SEND_HID_PACKET: u16 = 1;
    pub const REFRESH_VIDEO_SCREEN: u16 = 5;
    pub const RESUME_REDIRECTION: u16 = 6;
    pub const STOP_SESSION_IMMEDIATE: u16 = 8;
    pub const PAINT_BLANK_SCREEN: u16 = 9;
    pub const USB_MOUSE_MODE: u16 = 10;
    pub const GET_FULL_SCREEN: u16 = 11;
    pub const GET_KBD_LED_STATUS: u16 = 20;
    pub const VALIDATE_VIDEO_SESSION: u16 = 18;
    pub const VALIDATED_VIDEO_SESSION: u16 = 19;
    pub const GET_WEB_TOKEN: u16 = 21;
    pub const MAX_SESSION_CLOSE: u16 = 22;
    pub const CONNECTION_ALLOWED: u16 = 23;
    pub const VIDEO_PACKETS: u16 = 25;
    pub const KVM_SHARING: u16 = 32;
    pub const POWER_STATUS: u16 = 34;
    pub const POWER_CTRL_REQUEST: u16 = 35;
    pub const ACTIVE_CLIENTS: u16 = 39;
    pub const GET_USER_MACRO: u16 = 40;
    pub const SET_NEXT_MASTER: u16 = 50;
    pub const DISPLAY_LOCK_SET: u16 = 51;
    pub const MEDIA_LICENSE_STATUS: u16 = 53;
    pub const KEEP_ALIVE_PKT: u16 = 57;
    pub const CONNECTION_COMPLETE_PKT: u16 = 58;
    pub const CONNECTION_FAILED: u16 = 59;
    pub const FPS_DIFF: u16 = 60;
}

const HDR: usize = 8;
const FRAME_HDR: usize = 86;
const IUSB_HDR: usize = 32;
const MOUSE_ABSOLUTE: u8 = 2;
// `CMD_KVM_SHARING` status: low byte is the state, high byte the answer.
const KVM_PRIV_REQ_MASTER: u16 = 1;
/// We are a slave waiting on the master.
const KVM_PRIV_WAIT_SLAVE: u16 = 2;
const KVM_PRIV_REQ_TIMEOUT_TO_MASTER: u16 = 3;
const KVM_PRIV_RESPONSE_TO_SLAVE: u16 = 4;
const KVM_REQ_DENIED: u16 = 1;
const KVM_REQ_PARTIAL: u16 = 2;
const KVM_REQ_BLOCKED_DENIED: u16 = 8;

#[derive(Debug, Deserialize)]
struct SessionResp {
    #[serde(rename = "CSRFToken")]
    csrf: Option<String>,
    #[serde(default)]
    privilege: Option<i64>,
}

#[derive(Debug, Clone, Deserialize)]
struct ViewerCfg {
    token: String,
    session: String,
    #[serde(default)]
    client_ip: String,
    #[serde(default)]
    server_ip: String,
    #[serde(default = "one")]
    kvm_service_status: i64,
}

fn one() -> i64 {
    1
}

#[derive(Debug)]
struct Packet {
    kind: u16,
    status: u16,
    body: Vec<u8>,
}

fn header(kind: u16, len: usize, status: u16) -> [u8; HDR] {
    let mut h = [0u8; HDR];
    h[0..2].copy_from_slice(&kind.to_le_bytes());
    h[2..6].copy_from_slice(&(len as u32).to_le_bytes());
    h[6..8].copy_from_slice(&status.to_le_bytes());
    h
}

fn packet(kind: u16, status: u16, body: &[u8]) -> Vec<u8> {
    let mut p = header(kind, body.len(), status).to_vec();
    p.extend_from_slice(body);
    p
}

/// Fixed-width, NUL-padded string field.
fn cstr(s: &str, width: usize) -> Vec<u8> {
    let mut v = s.as_bytes()[..s.len().min(width)].to_vec();
    v.resize(width, 0);
    v
}

fn try_packet(conn: &mut BufConn) -> Option<Packet> {
    if conn.buf.len() < HDR {
        return None;
    }
    let kind = u16::from_le_bytes([conn.buf[0], conn.buf[1]]);
    let len = u32::from_le_bytes([conn.buf[2], conn.buf[3], conn.buf[4], conn.buf[5]]) as usize;
    let status = u16::from_le_bytes([conn.buf[6], conn.buf[7]]);
    if conn.buf.len() < HDR + len {
        return None;
    }
    conn.buf.advance(HDR);
    let body = conn.buf.split_to(len).to_vec();
    Some(Packet { kind, status, body })
}

/// IUSB-wrapped HID report, as produced by the H5Viewer.
fn hid_packet(device: u8, protocol: u8, interface: u8, seq: u32, len_byte: u8, data: &[u8]) -> Vec<u8> {
    let payload = 1 + data.len();
    let mut p = header(cmd::SEND_HID_PACKET, IUSB_HDR + payload, 0).to_vec();
    let h = p.len();
    p.extend_from_slice(b"IUSB    ");
    p.extend_from_slice(&[1, 0, IUSB_HDR as u8, 0]); // major, minor, header length, checksum
    p.extend_from_slice(&(payload as u32).to_le_bytes());
    p.extend_from_slice(&[0, device, protocol, 0x80, 2, interface, 0, 0]);
    p.extend_from_slice(&seq.to_le_bytes());
    p.extend_from_slice(&[0; 4]);
    let sum = p[h..h + IUSB_HDR].iter().fold(0u8, |a, &b| a.wrapping_add(b));
    p[h + 11] = 0u8.wrapping_sub(sum);
    p.push(len_byte);
    p.extend_from_slice(data);
    p
}

#[derive(Debug, Clone, Copy)]
struct VideoHeader {
    params: FrameParams,
    compress_size: usize,
    encrypted: bool,
}

fn parse_video_header(e: &[u8]) -> Option<VideoHeader> {
    let u16le = |o: usize| u16::from_le_bytes([e[o], e[o + 1]]);
    if e.len() < FRAME_HDR || u16le(2) as usize != FRAME_HDR {
        return None;
    }
    let params = FrameParams {
        width: u16le(4),
        height: u16le(6),
        mode420: e[55] == 1,
        y_selector: e[44],
        uv_selector: e[44],
        advance_selector: e[47],
        mapping: e[45],
    };
    let compress_size = u32::from_le_bytes([e[69], e[70], e[71], e[72]]) as usize;
    Some(VideoHeader { params, compress_size, encrypted: e[53] != 0 })
}

pub struct MegaRac {
    http: reqwest::Client,
    base: String,
    csrf: String,
    username: String,
    viewer: ViewerCfg,
    oem: Option<Oem>,
    conn: BufConn,
    pending: VecDeque<Packet>,
    mouse_mode: u8,
}

/// Who built this MegaRAC, from the BMC's FRU (e.g. "ASRockRack" / "GENOAD12M3/T").
#[derive(Debug, Clone)]
struct Oem {
    manufacturer: String,
    board: String,
}

impl Oem {
    fn vendor(&self) -> Vendor {
        if self.manufacturer.to_ascii_lowercase().contains("asrock") {
            Vendor::AsRockRack
        } else {
            Vendor::MegaRac
        }
    }
}

fn parse_fru(v: &serde_json::Value) -> Option<Oem> {
    let dev = v.as_array()?.first()?;
    let field = |area: &str, key: &str| {
        dev.get(area)?.get(key)?.as_str().map(str::trim).filter(|s| !s.is_empty()).map(String::from)
    };
    let manufacturer = field("board", "manufacturer").or_else(|| field("product", "manufacturer"))?;
    let board = field("board", "product_name").or_else(|| field("product", "product_name")).unwrap_or_default();
    Some(Oem { manufacturer, board })
}

impl MegaRac {
    pub async fn connect(cfg: &BmcConfig) -> Result<Self> {
        let http = crate::http::client()?;
        let base = cfg.base_url();
        let resp = http
            .post(format!("{base}/api/session"))
            .form(&[("username", cfg.username.as_str()), ("password", cfg.password.as_str())])
            .send()
            .await?;
        let status = resp.status();
        let qsession = crate::http::set_cookie(&resp, "QSESSIONID");
        let text = resp.text().await?;
        let session: SessionResp = serde_json::from_str(&text).unwrap_or(SessionResp { csrf: None, privilege: None });
        let (Some(csrf), Some(qsession)) = (session.csrf, qsession) else {
            return Err(Error::Auth(format!("MegaRAC login failed ({status}): {}", text.trim())));
        };
        tracing::info!(privilege = ?session.privilege, "MegaRAC login ok");

        let mut me = Self::open(http.clone(), base.clone(), csrf.clone(), qsession, cfg).await;
        if me.is_err() {
            let _ = logout(&http, &base, &csrf).await;
        }
        if let Ok(m) = me.as_mut() {
            m.username = cfg.username.clone();
        }
        me
    }

    async fn open(http: reqwest::Client, base: String, csrf: String, qsession: String, cfg: &BmcConfig) -> Result<Self> {
        let get = |path: &str| http.get(format!("{base}{path}")).header("X-CSRFTOKEN", &csrf).send();

        let features = match get("/api/configuration/project").await {
            Ok(r) => r.text().await.unwrap_or_default(),
            Err(_) => String::new(),
        };
        let reconnect = features.contains("KVM_SESSION_RECONNECT");

        // Best effort: a KVM session left open elsewhere (another viewer, or one
        // of ours that lost its network before it could log out) blocks or
        // queues ours, so say who holds it.
        if let Some(holders) = kvm_sessions(&http, &base, &csrf).await {
            if !holders.is_empty() {
                tracing::info!(sessions = %holders.join(", "), "BMC already has KVM sessions open");
            }
        }

        // Best effort: only used to name the OEM.
        let oem = match get("/api/fru").await {
            Ok(r) => r.json::<serde_json::Value>().await.ok().as_ref().and_then(parse_fru),
            Err(_) => None,
        };
        if let Some(o) = &oem {
            tracing::info!(manufacturer = %o.manufacturer, board = %o.board, "MegaRAC OEM");
        }

        let resp = get("/api/settings/media/h5viewercfg").await?;
        if !resp.status().is_success() {
            return Err(Error::SessionRejected(format!("h5viewercfg returned {}", resp.status())));
        }
        let viewer: ViewerCfg = resp.json().await?;
        if viewer.kvm_service_status == 0 {
            return Err(Error::SessionRejected("KVM service is disabled on the BMC".into()));
        }

        let req = WsRequest {
            host: cfg.host.clone(),
            port: cfg.https_port(),
            path: "/kvm".into(),
            tls: true,
            protocols: vec!["binary".into(), "base64".into()],
            cookies: vec![("QSESSIONID".into(), qsession)],
            headers: vec![],
        };
        // The KVM websocket occasionally stalls right after a previous session
        // closed; one retry clears it.
        let conn = match Conn::websocket(req.clone()).await {
            Err(Error::Timeout(what)) => {
                tracing::debug!("{what}; retrying");
                tokio::time::sleep(Duration::from_secs(2)).await;
                Conn::websocket(req).await?
            }
            other => other?,
        };
        let mut me = Self {
            http,
            base,
            csrf,
            username: String::new(),
            viewer,
            oem,
            conn: BufConn::new(conn),
            pending: VecDeque::new(),
            mouse_mode: MOUSE_ABSOLUTE,
        };
        me.handshake(reconnect, &cfg.username).await?;
        Ok(me)
    }

    async fn next_packet(&mut self, timeout: Duration) -> Result<Packet> {
        let deadline = Instant::now() + timeout;
        loop {
            if let Some(p) = try_packet(&mut self.conn) {
                return Ok(p);
            }
            tokio::time::timeout_at(deadline.into(), self.conn.fill())
                .await
                .map_err(|_| Error::Timeout("waiting for MegaRAC KVM packet".into()))??;
        }
    }

    async fn handshake(&mut self, reconnect: bool, username: &str) -> Result<()> {
        loop {
            let p = self.next_packet(Duration::from_secs(20)).await?;
            match p.kind {
                cmd::CONNECTION_ALLOWED => break,
                _ => {
                    if let Some(e) = handshake_refusal(&p) {
                        return Err(e);
                    }
                    self.pending.push_back(p);
                }
            }
        }

        let v = &self.viewer;
        let mut body = vec![0u8];
        body.extend(cstr(&v.token, 129));
        body.extend(cstr(&v.client_ip, 65));
        body.extend(cstr(username, 129));
        body.extend(cstr("00-00-00-00-00-00", 49));
        body.extend(cstr(&v.server_ip, 65));
        let mut out = Vec::new();
        if reconnect {
            out.extend(header(cmd::CONNECTION_COMPLETE_PKT, 0, 1));
        }
        out.extend(packet(cmd::VALIDATE_VIDEO_SESSION, 1, &body));
        out.extend(header(cmd::RESUME_REDIRECTION, 0, 0));
        self.conn.send(&out).await?;

        let mut waiting_for_master = false;
        loop {
            let p = match self.next_packet(Duration::from_secs(20)).await {
                // Depending on firmware the BMC either stays silent or hangs up
                // once the active session refuses us.
                Err(Error::Timeout(_) | Error::Closed(_) | Error::WebSocket(_) | Error::Io(_)) if waiting_for_master => {
                    return Err(Error::SessionRejected(
                        "another KVM session holds this console and did not grant access; \
                         share one libconsole session between viewers instead of opening a second"
                            .into(),
                    ))
                }
                other => other?,
            };
            tracing::trace!(kind = p.kind, status = p.status, len = p.body.len(), "handshake packet");
            if p.kind == cmd::KVM_SHARING && p.status & 0xff == KVM_PRIV_WAIT_SLAVE {
                tracing::info!("another KVM session is active; waiting for it to grant access");
                waiting_for_master = true;
                continue;
            }
            if p.kind == cmd::KVM_SHARING
                && p.status & 0xff == KVM_PRIV_RESPONSE_TO_SLAVE
                && matches!(p.status >> 8, KVM_REQ_DENIED | KVM_REQ_BLOCKED_DENIED)
            {
                return Err(Error::SessionRejected(
                    "the active KVM session refused access; share one libconsole session between viewers \
                     instead of opening a second"
                        .into(),
                ));
            }
            if let Some(e) = handshake_refusal(&p) {
                return Err(e);
            }
            if p.kind != cmd::VALIDATED_VIDEO_SESSION {
                self.pending.push_back(p);
                continue;
            }
            return match p.body.first().copied() {
                Some(1) => {
                    tracing::info!(session_index = ?p.body.get(1), "MegaRAC KVM session validated");
                    Ok(())
                }
                Some(2) => Err(Error::SessionRejected("insufficient privilege for KVM".into())),
                Some(3) => Err(Error::SessionRejected("invalid session info".into())),
                Some(8) => Err(Error::SessionRejected("session unregistered".into())),
                other => Err(Error::SessionRejected(format!("session validation failed ({other:?})"))),
            };
        }
    }
}

/// Open KVM sessions as `user@ip (#id)`, from the web UI's service-session list.
async fn kvm_sessions(http: &reqwest::Client, base: &str, csrf: &str) -> Option<Vec<String>> {
    let get = |path: String| http.get(format!("{base}{path}")).header("X-CSRFTOKEN", csrf).send();
    let services: serde_json::Value = get("/api/settings/services".into()).await.ok()?.json().await.ok()?;
    let id = services.as_array()?.iter().find(|s| s["service_name"] == "kvm")?["id"].as_i64()?;
    let sessions: serde_json::Value = get(format!("/api/settings/service-sessions?service_id={id}")).await.ok()?.json().await.ok()?;
    Some(
        sessions
            .as_array()?
            .iter()
            .map(|s| format!("{}@{} (#{})", s["user_name"].as_str().unwrap_or("?"), s["client_ip"].as_str().unwrap_or("?"), s["id"]))
            .collect(),
    )
}

/// Packets that end a KVM handshake.
fn handshake_refusal(p: &Packet) -> Option<Error> {
    let msg = match p.kind {
        cmd::MAX_SESSION_CLOSE if p.status == 1 => "this user already has a KVM session open",
        cmd::MAX_SESSION_CLOSE => "maximum number of KVM sessions reached (stale sessions expire after a few minutes)",
        cmd::CONNECTION_FAILED => "KVM connection failed",
        cmd::STOP_SESSION_IMMEDIATE => "the BMC stopped the KVM session",
        _ => return None,
    };
    Some(Error::SessionRejected(msg.into()))
}

async fn logout(http: &reqwest::Client, base: &str, csrf: &str) -> Result<()> {
    http.delete(format!("{base}/api/session")).header("X-CSRFTOKEN", csrf).send().await?;
    Ok(())
}

struct Runner {
    decoder: AstDecoder,
    frame: Option<VideoHeader>,
    frame_buf: Vec<u8>,
    keyboard: HidKeyboard,
    kbd_seq: u32,
    mouse_seq: u32,
    last_pointer: Option<(u16, u16)>,
    last_buttons: u8,
    out: Vec<u8>,
    warned_encrypted: bool,
}

#[async_trait::async_trait]
impl KvmBackend for MegaRac {
    fn vendor(&self) -> Vendor {
        self.oem.as_ref().map_or(Vendor::MegaRac, Oem::vendor)
    }

    fn initial_size(&self) -> (u16, u16) {
        (1024, 768)
    }

    fn desktop_name(&self) -> String {
        match &self.oem {
            Some(o) if !o.board.is_empty() => format!("{} {} ({})", o.manufacturer, o.board, self.viewer.server_ip),
            Some(o) => format!("{} ({})", o.manufacturer, self.viewer.server_ip),
            None => format!("MegaRAC {}", self.viewer.server_ip),
        }
    }

    async fn run(mut self: Box<Self>, mut ctx: SessionContext) -> Result<()> {
        let result = self.stream(&mut ctx).await;
        let _ = self.conn.send(&header(cmd::STOP_SESSION_IMMEDIATE, 0, 0)).await;
        self.conn.conn.close().await;
        if let Err(e) = logout(&self.http, &self.base, &self.csrf).await {
            tracing::warn!("MegaRAC logout failed: {e}");
        }
        result
    }
}

impl MegaRac {
    async fn stream(&mut self, ctx: &mut SessionContext) -> Result<()> {
        let mut r = Runner {
            decoder: AstDecoder::new(Flavor::AMI),
            frame: None,
            frame_buf: Vec::new(),
            keyboard: HidKeyboard::default(),
            kbd_seq: 0,
            mouse_seq: 0,
            last_pointer: None,
            last_buttons: 0,
            out: Vec::new(),
            warned_encrypted: false,
        };
        let mut fps_tick = tokio::time::interval(Duration::from_millis(500));
        let mut last_rx = Instant::now();
        while let Some(p) = self.pending.pop_front() {
            self.handle(p, &mut r, ctx)?;
        }
        loop {
            if !r.out.is_empty() {
                let out = std::mem::take(&mut r.out);
                self.conn.send(&out).await?;
            }
            tokio::select! {
                res = self.conn.fill() => {
                    res?;
                    last_rx = Instant::now();
                    while let Some(p) = try_packet(&mut self.conn) {
                        self.handle(p, &mut r, ctx)?;
                    }
                }
                Some(ev) = ctx.input.recv() => self.on_input(ev, &mut r, ctx),
                Some(c) = ctx.commands.recv() => self.on_command(c, &mut r),
                _ = fps_tick.tick() => {
                    if last_rx.elapsed() > Duration::from_secs(30) {
                        return Err(Error::Timeout("MegaRAC stopped sending data".into()));
                    }
                    r.out.extend(header(cmd::FPS_DIFF, 0, 0));
                }
                _ = ctx.shutdown.changed() => return Ok(()),
            }
        }
    }

    fn handle(&mut self, p: Packet, r: &mut Runner, ctx: &SessionContext) -> Result<()> {
        match p.kind {
            cmd::VIDEO_PACKETS => self.on_video(&p.body, r, ctx),
            cmd::KEEP_ALIVE_PKT => r.out.extend(header(cmd::KEEP_ALIVE_PKT, 0, 0)),
            cmd::PAINT_BLANK_SCREEN => ctx.display.fill(0, true),
            cmd::USB_MOUSE_MODE => {
                if let Some(&m) = p.body.first() {
                    tracing::debug!(mode = m, "mouse mode");
                    self.mouse_mode = m;
                }
            }
            cmd::MEDIA_LICENSE_STATUS => {
                // Mirror the H5Viewer's post-validation chatter.
                r.out.extend(packet(cmd::DISPLAY_LOCK_SET, 0, &[2]));
                r.out.extend(header(cmd::GET_USER_MACRO, 0, 0));
                r.out.extend(packet(cmd::GET_WEB_TOKEN, 0, &cstr(&self.viewer.session, 35)));
            }
            cmd::ACTIVE_CLIENTS => {
                let text = |b: &[u8]| String::from_utf8_lossy(b).trim_end_matches('\0').to_string();
                let clients: Vec<String> = p
                    .body
                    .chunks_exact(134)
                    .map(|c| format!("#{} {}@{}", c[129], text(&c[..64]), text(&c[64..129])))
                    .collect();
                tracing::info!(count = clients.len(), clients = %clients.join(", "), "active KVM clients on BMC");
                r.out.extend(header(cmd::GET_FULL_SCREEN, 0, 1));
            }
            cmd::STOP_SESSION_IMMEDIATE => {
                let reason = match p.status {
                    2 => "KVM server restarted",
                    5 => "KVM configuration changed",
                    7 => "web session logged out",
                    9 => "session timed out",
                    10 => "session terminated by another user",
                    11 => "web server restarted",
                    12 => "BMC warm reset",
                    _ => "session stopped by BMC",
                };
                return Err(Error::Closed(Some(reason.into())));
            }
            cmd::MAX_SESSION_CLOSE => return Err(Error::Closed(Some("maximum KVM sessions reached".into()))),
            cmd::KVM_SHARING | cmd::SET_NEXT_MASTER => self.on_sharing(&p, r),
            cmd::POWER_STATUS => tracing::debug!(status = p.status, "host power status"),
            cmd::GET_KBD_LED_STATUS => {
                if let Some(&leds) = p.body.first() {
                    tracing::debug!(num = leds & 1 != 0, caps = leds & 2 != 0, scroll = leds & 4 != 0, "host keyboard LEDs");
                }
            }
            _ => tracing::trace!(kind = p.kind, len = p.body.len(), status = p.status, "unhandled IVTP packet"),
        }
        Ok(())
    }

    /// Another session asked for the console. We hold it on behalf of every
    /// viewer we serve, so refuse; ignoring the request lets it time out, and
    /// the BMC then quietly drops our keyboard and mouse input.
    fn on_sharing(&mut self, p: &Packet, r: &mut Runner) {
        let state = p.status & 0xff;
        let text = |b: &[u8]| String::from_utf8_lossy(b).trim_end_matches('\0').trim().to_string();
        let who = text(&p.body[..p.body.len().min(64)]);
        let ip = if p.body.len() > 64 { text(&p.body[64..p.body.len().min(129)]) } else { String::new() };
        match state {
            KVM_PRIV_REQ_MASTER => {
                // A takeover request (SET_NEXT_MASTER) can't be denied outright;
                // the H5Viewer's "cancel" answers it with view-only access.
                let answer = if p.kind == cmd::KVM_SHARING { KVM_REQ_DENIED } else { KVM_REQ_PARTIAL };
                tracing::info!(user = %who, %ip, "refusing KVM access request from another session");
                r.out.extend(packet(cmd::KVM_SHARING, KVM_PRIV_REQ_MASTER | (answer << 8), &p.body));
            }
            KVM_PRIV_REQ_TIMEOUT_TO_MASTER => tracing::warn!(
                "a KVM access request timed out; the BMC may have taken keyboard/mouse control from this session"
            ),
            _ => tracing::debug!(kind = p.kind, status = p.status, "KVM sharing state"),
        }
    }

    fn on_video(&mut self, body: &[u8], r: &mut Runner, ctx: &SessionContext) {
        if body.len() < 2 {
            return;
        }
        let data = if r.frame.is_none() {
            let Some(h) = parse_video_header(&body[2..]) else {
                tracing::debug!("dropping video fragment while waiting for a frame header");
                return;
            };
            if h.encrypted && !r.warned_encrypted {
                tracing::warn!("MegaRAC video is RC4-encrypted; disable KVM encryption on the BMC");
                r.warned_encrypted = true;
            }
            r.frame = Some(h);
            r.frame_buf.clear();
            &body[2 + FRAME_HDR..]
        } else {
            &body[2..]
        };
        r.frame_buf.extend_from_slice(data);
        let h = r.frame.expect("frame header set above");
        if r.frame_buf.len() < h.compress_size {
            return;
        }
        if r.frame_buf.len() > h.compress_size {
            tracing::warn!(got = r.frame_buf.len(), want = h.compress_size, "video frame overrun, resyncing");
            r.frame = None;
            return;
        }
        r.frame = None;
        if h.encrypted {
            return;
        }
        let rects = match r.decoder.decode(h.params, &r.frame_buf) {
            Ok(rects) => rects,
            Err(e) => {
                tracing::debug!("decode error: {e}");
                // Still show whatever decoded before the corruption.
                vec![crate::framebuffer::Rect::new(0, 0, h.params.width, h.params.height)]
            }
        };
        ctx.display.blit(r.decoder.width(), r.decoder.height(), r.decoder.pixels(), r.decoder.stride(), &rects);
    }

    fn on_input(&mut self, ev: InputEvent, r: &mut Runner, ctx: &SessionContext) {
        match ev {
            InputEvent::Key { keysym, down } => {
                if r.keyboard.apply(keysym, down) {
                    self.send_keyboard(r);
                }
            }
            InputEvent::Pointer { x, y, buttons: mask } => {
                let (w, h) = ctx.display.size();
                self.send_pointer(r, x, y, mask, w, h);
            }
            InputEvent::ReleaseAll => {
                if r.keyboard.release_all() {
                    self.send_keyboard(r);
                }
                if r.last_buttons != 0 {
                    let (x, y) = r.last_pointer.unwrap_or((0, 0));
                    let (w, h) = ctx.display.size();
                    self.send_pointer(r, x, y, 0, w, h);
                }
            }
        }
    }

    fn send_keyboard(&self, r: &mut Runner) {
        let report = r.keyboard.report();
        r.out.extend(hid_packet(0x30, 0x10, 0, r.kbd_seq, report.len() as u8, &report));
        r.kbd_seq = r.kbd_seq.wrapping_add(1);
    }

    fn send_pointer(&self, r: &mut Runner, x: u16, y: u16, mask: u8, width: u16, height: u16) {
        // RFB: 1=left 2=middle 4=right; HID: 1=left 2=right 4=middle.
        let hid_buttons = (mask & buttons::LEFT) | ((mask & buttons::RIGHT) >> 1) | ((mask & buttons::MIDDLE) << 1);
        let pressed = mask & !r.last_buttons;
        let wheel: i8 = if pressed & buttons::WHEEL_UP != 0 {
            1
        } else if pressed & buttons::WHEEL_DOWN != 0 {
            -1
        } else {
            0
        };
        r.last_buttons = mask;
        if self.mouse_mode == MOUSE_ABSOLUTE {
            let sx = ((x as f64 * 32767.0 / width.max(1) as f64) + 0.5) as i16;
            let sy = ((y as f64 * 32767.0 / height.max(1) as f64) + 0.5) as i16;
            let mut d = vec![hid_buttons];
            d.extend(sx.to_le_bytes());
            d.extend(sy.to_le_bytes());
            d.push(wheel as u8);
            r.out.extend(hid_packet(0x31, 0x20, 1, r.mouse_seq, 6, &d));
            r.mouse_seq = r.mouse_seq.wrapping_add(1);
        } else {
            let (lx, ly) = r.last_pointer.unwrap_or((x, y));
            let mut dx = x as i32 - lx as i32;
            let mut dy = y as i32 - ly as i32;
            loop {
                let sx = dx.clamp(-127, 127);
                let sy = dy.clamp(-127, 127);
                let d = [hid_buttons, sx as i8 as u8, sy as i8 as u8, wheel as u8];
                // The H5Viewer writes the absolute report size here too.
                r.out.extend(hid_packet(0x31, 0x20, 1, r.mouse_seq, 6, &d));
                r.mouse_seq = r.mouse_seq.wrapping_add(1);
                dx -= sx;
                dy -= sy;
                if dx == 0 && dy == 0 {
                    break;
                }
            }
        }
        r.last_pointer = Some((x, y));
    }

    fn on_command(&mut self, c: Command, r: &mut Runner) {
        match c {
            Command::RefreshScreen => {
                r.out.extend(header(cmd::REFRESH_VIDEO_SCREEN, 0, 0));
                r.out.extend(header(cmd::GET_FULL_SCREEN, 0, 1));
            }
            Command::Power(a) => {
                let code = match a {
                    PowerAction::Off => 0,
                    PowerAction::On => 1,
                    PowerAction::Cycle => 2,
                    PowerAction::Reset => 3,
                    PowerAction::SoftShutdown => 5,
                };
                r.out.extend(header(cmd::POWER_CTRL_REQUEST, 0, code));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hid_checksum_zeroes_header() {
        let p = hid_packet(0x30, 0x10, 0, 7, 8, &[2, 0, 4, 0, 0, 0, 0, 0]);
        assert_eq!(p.len(), HDR + IUSB_HDR + 1 + 8);
        assert_eq!(u32::from_le_bytes(p[2..6].try_into().unwrap()), 41);
        let sum = p[HDR..HDR + IUSB_HDR].iter().fold(0u8, |a, &b| a.wrapping_add(b));
        assert_eq!(sum, 0);
        assert_eq!(&p[HDR..HDR + 8], b"IUSB    ");
        assert_eq!(u32::from_le_bytes(p[HDR + 12..HDR + 16].try_into().unwrap()), 9);
    }

    #[test]
    fn fru_identifies_oem() {
        let asrock = serde_json::json!([{ "board": { "manufacturer": "ASRockRack", "product_name": "GENOAD12M3/T" },
                                          "product": { "manufacturer": "ASRockRack", "product_name": "2U2G-GENOA/T" } }]);
        let o = parse_fru(&asrock).unwrap();
        assert_eq!((o.vendor(), o.board.as_str()), (Vendor::AsRockRack, "GENOAD12M3/T"));
        let gigabyte = serde_json::json!([{ "board": { "manufacturer": "Giga Computing", "product_name": "MZ33-DC1-000" } }]);
        assert_eq!(parse_fru(&gigabyte).unwrap().vendor(), Vendor::MegaRac);
        assert!(parse_fru(&serde_json::json!([{ "board": { "manufacturer": "" } }])).is_none());
    }

    #[test]
    fn parses_frame_header() {
        let hex = "010056000004000300000000000004000300000000000000000000000000000000000000000000000000031004000007170030000000000000000800000000010400000000201201000000000000000000000a0f000000a0";
        let bytes: Vec<u8> = (0..hex.len()).step_by(2).map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap()).collect();
        let mut e = bytes.clone();
        e.resize(FRAME_HDR, 0);
        let h = parse_video_header(&e).unwrap();
        assert_eq!((h.params.width, h.params.height), (1024, 768));
    }
}

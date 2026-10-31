//! A small RFB 3.8 server that re-serves a [`Display`] to any number of VNC
//! clients, over plain TCP or WebSocket (for noVNC).
//!
//! All clients share the single upstream BMC session: video fans out from the
//! shared framebuffer and input from every non-view-only client is forwarded
//! to the backend.

pub mod encoding;
mod ws;

use std::net::SocketAddr;
use std::sync::Arc;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, watch};

use crate::error::{Error, Result};
use crate::framebuffer::{Display, Rect};
use crate::input::{Command, InputEvent};
use crate::SessionState;
use encoding::{Encoder, PixelFormat};

pub use ws::serve_websocket;

/// Options for the VNC side.
#[derive(Debug, Clone, Default)]
pub struct VncOptions {
    /// Require classic VNC authentication with this password (first 8 bytes
    /// are significant). `None` offers no authentication, so bind to a
    /// trusted interface.
    pub password: Option<String>,
    /// Ignore keyboard and pointer input from viewers.
    pub view_only: bool,
}

/// What a viewer needs: the display, input/command senders and the session
/// state to notice when the BMC side goes away.
#[derive(Clone)]
pub struct ViewerHandle {
    pub display: Arc<Display>,
    pub input: mpsc::Sender<InputEvent>,
    pub commands: mpsc::Sender<Command>,
    pub state: watch::Receiver<SessionState>,
    pub options: Arc<VncOptions>,
}

/// Accept plain RFB clients forever.
pub async fn serve_tcp(listener: TcpListener, handle: ViewerHandle) -> Result<()> {
    loop {
        let (sock, peer) = listener.accept().await?;
        let _ = sock.set_nodelay(true);
        let h = handle.clone();
        tokio::spawn(async move {
            tracing::info!(%peer, "VNC client connected");
            match serve_client(sock, h, peer).await {
                Ok(()) => tracing::info!(%peer, "VNC client disconnected"),
                Err(e) => tracing::info!(%peer, "VNC client ended: {e}"),
            }
        });
    }
}

const MAX_RECT_WIDTH: u16 = 1024;

/// Run one RFB session over any byte stream.
pub async fn serve_client<S>(stream: S, h: ViewerHandle, peer: SocketAddr) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (mut rd, mut wr) = tokio::io::split(stream);

    // --- handshake ---
    wr.write_all(b"RFB 003.008\n").await?;
    let mut ver = [0u8; 12];
    rd.read_exact(&mut ver).await?;
    let minor = std::str::from_utf8(&ver[8..11]).ok().and_then(|s| s.parse::<u32>().ok()).unwrap_or(3);
    let sec_type: u8 = if h.options.password.is_some() { 2 } else { 1 };
    if minor >= 7 {
        wr.write_all(&[1, sec_type]).await?;
        let mut chosen = [0u8; 1];
        rd.read_exact(&mut chosen).await?;
        if chosen[0] != sec_type {
            return Err(Error::Protocol(format!("client chose security type {}", chosen[0])));
        }
    } else {
        wr.write_all(&(sec_type as u32).to_be_bytes()).await?;
    }
    if let Some(pw) = &h.options.password {
        let challenge = random_challenge()?;
        wr.write_all(&challenge).await?;
        let mut resp = [0u8; 16];
        rd.read_exact(&mut resp).await?;
        if resp != vnc_auth_response(pw, &challenge) {
            wr.write_all(&1u32.to_be_bytes()).await?;
            if minor >= 8 {
                let msg = b"authentication failed";
                wr.write_all(&(msg.len() as u32).to_be_bytes()).await?;
                wr.write_all(msg).await?;
            }
            return Err(Error::Auth(format!("bad VNC password from {peer}")));
        }
        wr.write_all(&0u32.to_be_bytes()).await?;
    } else if minor >= 8 {
        wr.write_all(&0u32.to_be_bytes()).await?;
    }
    let mut shared = [0u8; 1];
    rd.read_exact(&mut shared).await?;

    let (width, height) = h.display.size();
    let name = h.display.name();
    let mut init = Vec::with_capacity(24 + name.len());
    init.extend_from_slice(&width.to_be_bytes());
    init.extend_from_slice(&height.to_be_bytes());
    init.extend_from_slice(&PixelFormat::SERVER.to_bytes());
    init.extend_from_slice(&(name.len() as u32).to_be_bytes());
    init.extend_from_slice(name.as_bytes());
    wr.write_all(&init).await?;

    // --- client message reader ---
    let (tx, mut rx) = mpsc::channel::<ClientMsg>(256);
    let reader = tokio::spawn(async move {
        let r = read_client(&mut rd, &tx).await;
        let _ = tx.send(ClientMsg::Closed(r.err().map(|e| e.to_string()))).await;
    });

    let result = update_loop(&mut wr, &mut rx, &h, (width, height)).await;
    reader.abort();
    if !h.options.view_only {
        let _ = h.input.send(InputEvent::ReleaseAll).await;
    }
    result
}

enum ClientMsg {
    PixelFormat(PixelFormat),
    Encodings(Vec<i32>),
    Request { incremental: bool },
    Key { keysym: u32, down: bool },
    Pointer { x: u16, y: u16, mask: u8 },
    Closed(Option<String>),
}

async fn read_client<R: AsyncRead + Unpin>(rd: &mut R, tx: &mpsc::Sender<ClientMsg>) -> Result<()> {
    loop {
        let t = match rd.read_u8().await {
            Ok(t) => t,
            // Disconnecting between messages is an orderly close.
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(()),
            Err(e) => return Err(e.into()),
        };
        let msg = match t {
            0 => {
                let mut b = [0u8; 19];
                rd.read_exact(&mut b).await?;
                ClientMsg::PixelFormat(PixelFormat::from_bytes(&b[3..]))
            }
            2 => {
                let _pad = rd.read_u8().await?;
                let n = rd.read_u16().await?;
                let mut v = Vec::with_capacity(n as usize);
                for _ in 0..n {
                    v.push(rd.read_i32().await?);
                }
                ClientMsg::Encodings(v)
            }
            3 => {
                let mut b = [0u8; 9];
                rd.read_exact(&mut b).await?;
                ClientMsg::Request { incremental: b[0] != 0 }
            }
            4 => {
                let down = rd.read_u8().await? != 0;
                let _pad = rd.read_u16().await?;
                ClientMsg::Key { keysym: rd.read_u32().await?, down }
            }
            5 => {
                let mask = rd.read_u8().await?;
                let x = rd.read_u16().await?;
                let y = rd.read_u16().await?;
                ClientMsg::Pointer { x, y, mask }
            }
            6 => {
                let mut pad = [0u8; 3];
                rd.read_exact(&mut pad).await?;
                let len = rd.read_u32().await? as u64;
                tokio::io::copy(&mut rd.take(len), &mut tokio::io::sink()).await?;
                continue;
            }
            other => return Err(Error::Protocol(format!("unsupported client message type {other}"))),
        };
        if tx.send(msg).await.is_err() {
            return Ok(());
        }
    }
}

async fn update_loop<W: AsyncWrite + Unpin>(
    wr: &mut W,
    rx: &mut mpsc::Receiver<ClientMsg>,
    h: &ViewerHandle,
    (mut width, mut height): (u16, u16),
) -> Result<()> {
    let mut enc = Encoder::new();
    let mut caps = encoding::EncodingCaps::default();
    let mut changes = h.display.subscribe();
    let mut state = h.state.clone();
    let mut pending: Option<bool> = None; // Some(incremental)
    let mut sent_gen = 0u64;
    let mut pixels = Vec::new();
    let mut out = Vec::with_capacity(1 << 20);

    loop {
        if let SessionState::Ended(reason) = &*state.borrow() {
            return Err(Error::Closed(reason.clone()));
        }
        if let Some(incremental) = pending {
            out.clear();
            let (size_changed, rects, gen) = h.display.with_frame(|f| {
                let size_changed = (f.width, f.height) != (width, height);
                let since = if !incremental || size_changed { 0 } else { sent_gen };
                let rects = f.damage_since(since, MAX_RECT_WIDTH);
                (size_changed, rects, f.generation)
            });
            if size_changed || !rects.is_empty() {
                let (fw, fh) = h.display.size();
                let resize = size_changed && caps.desktop_size;
                let count = rects.len() + resize as usize;
                out.extend_from_slice(&[0, 0]);
                out.extend_from_slice(&(count as u16).to_be_bytes());
                if resize {
                    encoding::rect_header(Rect::new(0, 0, fw, fh), encoding::DESKTOP_SIZE, &mut out);
                }
                if size_changed {
                    (width, height) = (fw, fh);
                }
                for r in &rects {
                    let Some(r) = r.clip(width, height) else { continue };
                    h.display.with_frame(|f| {
                        if f.width >= r.x + r.w && f.height >= r.y + r.h {
                            f.copy_rect(r, &mut pixels);
                        } else {
                            pixels.clear();
                            pixels.resize(r.area() as usize, 0);
                        }
                    });
                    enc.encode(r, &pixels, &mut out);
                }
                wr.write_all(&out).await?;
                wr.flush().await?;
                sent_gen = gen;
                pending = None;
                continue;
            }
            if !incremental {
                pending = None;
            }
        }

        tokio::select! {
            msg = rx.recv() => match msg {
                Some(ClientMsg::PixelFormat(pf)) => {
                    if !pf.true_color {
                        return Err(Error::Unsupported("colour-mapped pixel formats".into()));
                    }
                    enc.pf = pf;
                }
                Some(ClientMsg::Encodings(list)) => {
                    caps = enc.set_encodings(&list);
                    tracing::debug!(preferred = enc.preferred, jpeg = ?enc.jpeg_quality, desktop_size = caps.desktop_size, "client encodings");
                }
                Some(ClientMsg::Request { incremental }) => {
                    pending = Some(match pending {
                        Some(prev) => prev && incremental,
                        None => incremental,
                    });
                    if !incremental {
                        sent_gen = 0;
                    }
                }
                Some(ClientMsg::Key { keysym, down }) => {
                    if !h.options.view_only {
                        let _ = h.input.send(InputEvent::Key { keysym, down }).await;
                    }
                }
                Some(ClientMsg::Pointer { x, y, mask }) => {
                    if !h.options.view_only {
                        let x = x.min(width.saturating_sub(1));
                        let y = y.min(height.saturating_sub(1));
                        let _ = h.input.send(InputEvent::Pointer { x, y, buttons: mask }).await;
                    }
                }
                Some(ClientMsg::Closed(reason)) => {
                    return match reason {
                        Some(r) => Err(Error::Closed(Some(r))),
                        None => Ok(()),
                    };
                }
                None => return Ok(()),
            },
            r = changes.changed() => {
                if r.is_err() {
                    return Err(Error::Closed(Some("display closed".into())));
                }
            }
            r = state.changed() => {
                if r.is_err() {
                    return Err(Error::Closed(None));
                }
            }
        }
    }
}

fn random_challenge() -> Result<[u8; 16]> {
    use ring::rand::SecureRandom;
    let mut c = [0u8; 16];
    ring::rand::SystemRandom::new().fill(&mut c).map_err(|_| Error::Protocol("rng failure".into()))?;
    Ok(c)
}

/// Classic VNC authentication: DES-ECB of the challenge keyed by the
/// password with each key byte bit-reversed.
fn vnc_auth_response(password: &str, challenge: &[u8; 16]) -> [u8; 16] {
    use des::cipher::{BlockEncrypt, KeyInit};
    let mut key = [0u8; 8];
    for (i, b) in password.bytes().take(8).enumerate() {
        key[i] = b.reverse_bits();
    }
    let cipher = des::Des::new(&key.into());
    let mut out = *challenge;
    for chunk in out.chunks_mut(8) {
        cipher.encrypt_block(chunk.into());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vnc_auth_is_des_ecb() {
        // ECB: identical challenge halves produce identical response halves.
        let r = vnc_auth_response("password", &[0u8; 16]);
        assert_eq!(&r[..8], &r[8..]);
        assert_ne!(r, [0u8; 16]);
    }
}

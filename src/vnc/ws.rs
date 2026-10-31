//! WebSocket front-end for noVNC (`binary` subprotocol), bridged onto the
//! byte-stream RFB server with an in-memory duplex pipe.

use futures_util::{SinkExt, StreamExt};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_tungstenite::tungstenite::handshake::server::{ErrorResponse, Request, Response};
use tokio_tungstenite::tungstenite::Message;

use super::{serve_client, ViewerHandle};
use crate::error::Result;

pub async fn serve_websocket(listener: TcpListener, handle: ViewerHandle) -> Result<()> {
    loop {
        let (sock, peer) = listener.accept().await?;
        let _ = sock.set_nodelay(true);
        let h = handle.clone();
        tokio::spawn(async move {
            let ws = match tokio_tungstenite::accept_hdr_async(sock, select_binary_protocol).await {
                Ok(ws) => ws,
                Err(e) => {
                    tracing::debug!(%peer, "websocket handshake failed: {e}");
                    return;
                }
            };
            tracing::info!(%peer, "noVNC client connected");
            let (rfb_side, bridge_side) = tokio::io::duplex(1 << 20);
            let (mut ws_tx, mut ws_rx) = ws.split();
            let (mut br, mut bw) = tokio::io::split(bridge_side);
            let up = async move {
                while let Some(Ok(msg)) = ws_rx.next().await {
                    let data = match msg {
                        Message::Binary(b) => b,
                        Message::Text(t) => t.into_bytes(),
                        Message::Close(_) => break,
                        _ => continue,
                    };
                    if bw.write_all(&data).await.is_err() {
                        break;
                    }
                }
                let _ = bw.shutdown().await;
            };
            let down = async move {
                let mut buf = vec![0u8; 256 * 1024];
                loop {
                    match br.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if ws_tx.send(Message::Binary(buf[..n].to_vec())).await.is_err() {
                                break;
                            }
                        }
                    }
                }
                let _ = ws_tx.close().await;
            };
            let session = serve_client(rfb_side, h, peer);
            tokio::pin!(session);
            let result = tokio::select! {
                r = &mut session => r,
                _ = async { tokio::join!(up, down) } => Ok(()),
            };
            match result {
                Ok(()) => tracing::info!(%peer, "noVNC client disconnected"),
                Err(e) => tracing::info!(%peer, "noVNC client ended: {e}"),
            }
        });
    }
}

// The error type is dictated by tungstenite's handshake `Callback`.
#[allow(clippy::result_large_err)]
fn select_binary_protocol(req: &Request, mut resp: Response) -> std::result::Result<Response, ErrorResponse> {
    let offered = req.headers().get("sec-websocket-protocol").and_then(|v| v.to_str().ok()).unwrap_or("");
    if offered.split(',').any(|p| p.trim() == "binary") {
        resp.headers_mut().insert("sec-websocket-protocol", http::HeaderValue::from_static("binary"));
    }
    Ok(resp)
}

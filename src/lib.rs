//! # libconsole
//!
//! Talk to baseboard management controller (BMC) KVM consoles and normalize
//! them to plain VNC/RFB.
//!
//! BMC vendors each ship their own remote-console protocol behind a web login:
//! Supermicro's ATEN iKVM (a dialect of RFB carrying ASPEED video), AMI
//! MegaRAC's IVTP-over-WebSocket, and so on. This crate follows the same path
//! the vendor's own viewer does (log in, fetch the one-time KVM credentials
//! from the right CGI/REST endpoint, open the KVM transport), decodes the
//! video into a shared framebuffer, and serves that framebuffer to any number
//! of standard VNC clients, including noVNC over WebSocket.
//!
//! ```no_run
//! # async fn demo() -> libconsole::Result<()> {
//! use libconsole::{BmcConfig, Console, vnc};
//!
//! let console = Console::connect(BmcConfig::new("192.0.2.10", "ADMIN", "secret")).await?;
//! let listener = tokio::net::TcpListener::bind("127.0.0.1:6080").await?;
//! // noVNC can now connect to ws://127.0.0.1:6080
//! vnc::serve_websocket(listener, console.viewer_handle(Default::default())).await?;
//! # Ok(()) }
//! ```

pub mod codec;
pub mod error;
pub mod framebuffer;
mod http;
pub mod input;
pub mod keymap;
pub mod transport;
pub mod vendors;
pub mod vnc;

use std::sync::Arc;
use std::time::Duration;

use tokio::sync::{mpsc, watch};

pub use error::{Error, Result};
pub use framebuffer::{Display, Rect};
pub use input::{Command, InputEvent, PowerAction};
pub use vendors::supermicro::SupermicroTransport;
pub use vendors::Vendor;

/// How to reach and authenticate to a BMC.
#[derive(Debug, Clone)]
pub struct BmcConfig {
    pub host: String,
    pub username: String,
    pub password: String,
    /// `None` to fingerprint the web UI.
    pub vendor: Option<Vendor>,
    /// HTTPS port of the web UI (default 443).
    pub https_port: Option<u16>,
    /// Override the raw iKVM port where the vendor uses one.
    pub kvm_port: Option<u16>,
    pub supermicro_transport: SupermicroTransport,
}

impl BmcConfig {
    pub fn new(host: impl Into<String>, username: impl Into<String>, password: impl Into<String>) -> Self {
        Self {
            host: host.into(),
            username: username.into(),
            password: password.into(),
            vendor: None,
            https_port: None,
            kvm_port: None,
            supermicro_transport: SupermicroTransport::Auto,
        }
    }

    pub fn vendor(mut self, vendor: Vendor) -> Self {
        self.vendor = Some(vendor);
        self
    }

    pub fn https_port(&self) -> u16 {
        self.https_port.unwrap_or(443)
    }

    pub(crate) fn base_url(&self) -> String {
        http::base_url(&self.host, self.https_port(), true)
    }
}

const FIRST_FRAME_WAIT: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionState {
    Running,
    /// The BMC session ended; carries the reason when it was an error.
    Ended(Option<String>),
}

/// A live KVM session with a BMC.
///
/// Dropping the `Console` (or calling [`Console::shutdown`]) closes the KVM
/// session and logs out of the BMC.
pub struct Console {
    vendor: Vendor,
    display: Arc<Display>,
    input: mpsc::Sender<InputEvent>,
    commands: mpsc::Sender<Command>,
    shutdown: watch::Sender<bool>,
    state: watch::Receiver<SessionState>,
}

impl Console {
    /// Log in, open the KVM session and start streaming in the background.
    /// Errors from authentication and the KVM handshake are returned here.
    pub async fn connect(cfg: BmcConfig) -> Result<Console> {
        let vendor = match cfg.vendor {
            Some(v) => v,
            None => vendors::detect(&cfg).await?,
        };
        tracing::info!(host = %cfg.host, %vendor, "connecting");
        let backend = vendors::connect(vendor, &cfg).await?;
        let vendor = backend.vendor();
        let (w, h) = backend.initial_size();
        let display = Display::new(w, h, backend.desktop_name());
        let (input_tx, input_rx) = mpsc::channel(1024);
        let (cmd_tx, cmd_rx) = mpsc::channel(32);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let (state_tx, state_rx) = watch::channel(SessionState::Running);
        let ctx = vendors::SessionContext {
            display: display.clone(),
            input: input_rx,
            commands: cmd_rx,
            shutdown: shutdown_rx,
        };
        let session_display = display.clone();
        let mut first_frame = display.subscribe();
        tokio::spawn(async move {
            let reason = match backend.run(ctx).await {
                Ok(()) => None,
                Err(e) => {
                    tracing::warn!("KVM session ended: {e}");
                    Some(e.to_string())
                }
            };
            session_display.close();
            let _ = state_tx.send(SessionState::Ended(reason));
        });
        // Handshake geometry is unreliable on some firmware (ATEN reports
        // 480x640), so give the first frame a moment to establish the real
        // size before viewers see ServerInit.
        let _ = tokio::time::timeout(FIRST_FRAME_WAIT, first_frame.changed()).await;
        Ok(Console { vendor, display, input: input_tx, commands: cmd_tx, shutdown: shutdown_tx, state: state_rx })
    }

    pub fn vendor(&self) -> Vendor {
        self.vendor
    }

    pub fn display(&self) -> &Arc<Display> {
        &self.display
    }

    pub fn input(&self) -> mpsc::Sender<InputEvent> {
        self.input.clone()
    }

    pub fn commands(&self) -> mpsc::Sender<Command> {
        self.commands.clone()
    }

    pub fn state(&self) -> watch::Receiver<SessionState> {
        self.state.clone()
    }

    /// Wait until the BMC session ends, returning the reason if it failed.
    pub async fn closed(&self) -> Option<String> {
        let mut st = self.state.clone();
        loop {
            if let SessionState::Ended(r) = &*st.borrow_and_update() {
                return r.clone();
            }
            if st.changed().await.is_err() {
                return None;
            }
        }
    }

    /// Ask the backend to end the session and log out. Use [`Console::closed`]
    /// to wait for logout to finish.
    pub fn shutdown(&self) {
        let _ = self.shutdown.send(true);
    }

    /// End the session and wait (up to 10 s) for the backend to log out.
    ///
    /// Prefer this over dropping the `Console`: a drop only *requests*
    /// shutdown, and if the runtime exits right after, the BMC is left with an
    /// open web/KVM session until its idle timeout (often 30 minutes).
    pub async fn close(self) -> Option<String> {
        self.shutdown();
        tokio::time::timeout(Duration::from_secs(10), self.closed()).await.unwrap_or(None)
    }

    /// Bundle what a VNC server needs to serve this console.
    pub fn viewer_handle(&self, options: vnc::VncOptions) -> vnc::ViewerHandle {
        vnc::ViewerHandle {
            display: self.display.clone(),
            input: self.input.clone(),
            commands: self.commands.clone(),
            state: self.state.clone(),
            options: Arc::new(options),
        }
    }
}

impl Drop for Console {
    fn drop(&mut self) {
        self.shutdown();
    }
}

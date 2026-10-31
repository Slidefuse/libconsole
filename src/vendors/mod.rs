//! Vendor backends. Each one logs in over HTTP, obtains whatever KVM
//! credential the BMC's web UI would have handed to its viewer, opens the KVM
//! transport and then decodes video into a shared [`Display`] while turning
//! normalized [`InputEvent`]s into the vendor's wire format.

use std::fmt;
use std::str::FromStr;
use std::sync::Arc;

use tokio::sync::{mpsc, watch};

use crate::error::{Error, Result};
use crate::framebuffer::Display;
use crate::input::{Command, InputEvent};
use crate::BmcConfig;

pub mod megarac;
pub mod supermicro;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Vendor {
    /// Supermicro X9–X11 (ATEN iKVM: Java viewer or HTML5 noVNC fork).
    Supermicro,
    /// AMI MegaRAC SP-X (H5Viewer / IVTP over WebSocket), including OEM
    /// builds such as Gigabyte's.
    MegaRac,
    /// ASRock Rack: an OEM build of MegaRAC SP-X, served by the same backend.
    AsRockRack,
}

impl fmt::Display for Vendor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Vendor::Supermicro => "supermicro",
            Vendor::MegaRac => "megarac",
            Vendor::AsRockRack => "asrockrack",
        })
    }
}

impl FromStr for Vendor {
    type Err = Error;
    fn from_str(s: &str) -> Result<Self> {
        match s.to_ascii_lowercase().as_str() {
            "supermicro" | "smc" | "aten" => Ok(Vendor::Supermicro),
            "megarac" | "ami" | "spx" | "gigabyte" => Ok(Vendor::MegaRac),
            "asrock" | "asrockrack" | "asrr" => Ok(Vendor::AsRockRack),
            other => Err(Error::Unsupported(format!("unknown vendor '{other}'"))),
        }
    }
}

/// Everything a running backend needs from the outside world.
pub struct SessionContext {
    pub display: Arc<Display>,
    pub input: mpsc::Receiver<InputEvent>,
    pub commands: mpsc::Receiver<Command>,
    pub shutdown: watch::Receiver<bool>,
}

#[async_trait::async_trait]
pub trait KvmBackend: Send {
    /// The vendor as determined after login, which may be more specific than
    /// what [`detect`] could tell from the login page.
    fn vendor(&self) -> Vendor;

    /// Geometry and name learned during the handshake, if any.
    fn initial_size(&self) -> (u16, u16);

    fn desktop_name(&self) -> String;

    /// Stream video and forward input until the session ends or `shutdown`
    /// fires. Implementations must log out of the BMC before returning.
    async fn run(self: Box<Self>, ctx: SessionContext) -> Result<()>;
}

/// Log in and open the KVM session for a known vendor.
pub async fn connect(vendor: Vendor, cfg: &BmcConfig) -> Result<Box<dyn KvmBackend>> {
    match vendor {
        Vendor::Supermicro => Ok(Box::new(supermicro::Supermicro::connect(cfg).await?)),
        Vendor::MegaRac | Vendor::AsRockRack => Ok(Box::new(megarac::MegaRac::connect(cfg).await?)),
    }
}

/// Fingerprint the BMC's web interface. MegaRAC OEM builds (ASRock Rack,
/// Gigabyte, ...) look identical before login, so they detect as
/// [`Vendor::MegaRac`]; the backend refines that from FRU data once logged in
/// (see [`KvmBackend::vendor`]).
pub async fn detect(cfg: &BmcConfig) -> Result<Vendor> {
    let http = crate::http::client()?;
    let base = cfg.base_url();
    let body = http.get(format!("{base}/")).send().await?.text().await.unwrap_or_default();
    if body.contains("ATEN International") || body.contains("/cgi/login.cgi") {
        return Ok(Vendor::Supermicro);
    }
    if body.contains("American Megatrends") || body.contains("source.min.js") {
        return Ok(Vendor::MegaRac);
    }
    // MegaRAC answers its REST session endpoint with JSON even when unauthenticated.
    if let Ok(resp) = http.get(format!("{base}/api/session")).send().await {
        if resp.headers().get("content-type").and_then(|v| v.to_str().ok()).is_some_and(|v| v.contains("json")) {
            return Ok(Vendor::MegaRac);
        }
    }
    Err(Error::UnknownVendor(cfg.host.clone()))
}

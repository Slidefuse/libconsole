//! `bmc-console`: log into a BMC and re-serve its KVM as VNC.
//!
//! ```text
//! bmc-console --host 10.0.0.5 --user admin --password secret \
//!     --vnc 127.0.0.1:5901 --ws 127.0.0.1:6080
//! bmc-console --host 10.0.0.5 --user admin --password secret snapshot screen.png
//! ```

use std::fs::File;
use std::io::BufWriter;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{bail, Context};
use clap::{Parser, Subcommand, ValueEnum};
use libconsole::vnc::{self, VncOptions};
use libconsole::{BmcConfig, Command, Console, InputEvent, PowerAction, SupermicroTransport, Vendor};
use tokio::net::TcpListener;

#[derive(Parser)]
#[command(version, about = "Normalize BMC KVM consoles to VNC")]
struct Cli {
    /// BMC hostname or IP.
    #[arg(long, env = "BMC_HOST")]
    host: String,
    #[arg(long, short, env = "BMC_USER")]
    user: String,
    #[arg(long, short, env = "BMC_PASSWORD", hide_env_values = true)]
    password: String,
    /// supermicro | megarac | asrockrack | cisco (auto-detected when omitted).
    #[arg(long)]
    vendor: Option<String>,
    /// HTTPS port of the BMC web UI.
    #[arg(long)]
    https_port: Option<u16>,
    /// Supermicro: how to reach the iKVM server.
    #[arg(long, value_enum, default_value_t = SmcTransport::Auto)]
    smc_transport: SmcTransport,
    #[command(subcommand)]
    cmd: Option<Cmd>,
    #[command(flatten)]
    serve: ServeArgs,
}

#[derive(Clone, Copy, ValueEnum)]
enum SmcTransport {
    Auto,
    Ws,
    Tcp,
}

#[derive(clap::Args)]
struct ServeArgs {
    /// Plain RFB listener (e.g. for TigerVNC / RealVNC).
    #[arg(long, default_value = "127.0.0.1:5901")]
    vnc: Option<String>,
    /// WebSocket listener for noVNC.
    #[arg(long, default_value = "127.0.0.1:6080")]
    ws: Option<String>,
    /// Require this VNC password from viewers.
    #[arg(long, env = "VNC_PASSWORD", hide_env_values = true)]
    vnc_password: Option<String>,
    /// Ignore viewer keyboard and mouse input.
    #[arg(long)]
    view_only: bool,
}

#[derive(Subcommand)]
enum Cmd {
    /// Serve the console over VNC (default).
    Serve,
    /// Grab one frame and write it as PNG.
    Snapshot {
        out: PathBuf,
        /// Seconds to keep collecting updates before writing.
        #[arg(long, default_value_t = 4.0)]
        wait: f64,
    },
    /// Type text on the console (then take a snapshot if --out is given).
    Type {
        text: String,
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Power control through the KVM channel.
    Power {
        #[arg(value_enum)]
        action: Power,
    },
}

#[derive(Clone, Copy, ValueEnum)]
enum Power {
    On,
    Off,
    Cycle,
    Reset,
    Soft,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info,libconsole=info".into()),
        )
        .init();
    let cli = Cli::parse();

    let mut cfg = BmcConfig::new(&cli.host, &cli.user, &cli.password);
    cfg.https_port = cli.https_port;
    cfg.vendor = cli.vendor.as_deref().map(str::parse::<Vendor>).transpose()?;
    cfg.supermicro_transport = match cli.smc_transport {
        SmcTransport::Auto => SupermicroTransport::Auto,
        SmcTransport::Ws => SupermicroTransport::WebSocket,
        SmcTransport::Tcp => SupermicroTransport::Tcp,
    };

    let console = Console::connect(cfg).await.context("connecting to BMC")?;
    tracing::info!(vendor = %console.vendor(), "KVM session open");

    // Run the command in its own future so every exit path, errors included,
    // falls through to the logout below.
    let result = tokio::select! {
        r = run_command(&console, cli.cmd.unwrap_or(Cmd::Serve), cli.serve) => r,
        _ = tokio::signal::ctrl_c() => {
            tracing::info!("interrupted, logging out");
            Ok(())
        }
    };
    if let Some(reason) = console.close().await {
        tracing::debug!("session closed: {reason}");
    }
    result
}

async fn run_command(console: &Console, cmd: Cmd, serve_args: ServeArgs) -> anyhow::Result<()> {
    match cmd {
        Cmd::Serve => serve(console, serve_args).await,
        Cmd::Snapshot { out, wait } => {
            wait_for_frames(console, Duration::from_secs_f64(wait)).await?;
            write_png(console, &out)
        }
        Cmd::Type { text, out } => {
            wait_for_frames(console, Duration::from_secs(2)).await?;
            type_text(console, &text).await?;
            tokio::time::sleep(Duration::from_secs(2)).await;
            match out {
                Some(out) => write_png(console, &out),
                None => Ok(()),
            }
        }
        Cmd::Power { action } => {
            let a = match action {
                Power::On => PowerAction::On,
                Power::Off => PowerAction::Off,
                Power::Cycle => PowerAction::Cycle,
                Power::Reset => PowerAction::Reset,
                Power::Soft => PowerAction::SoftShutdown,
            };
            console.commands().send(Command::Power(a)).await?;
            tokio::time::sleep(Duration::from_secs(2)).await;
            Ok(())
        }
    }
}

async fn serve(console: &Console, args: ServeArgs) -> anyhow::Result<()> {
    let handle = console.viewer_handle(VncOptions { password: args.vnc_password, view_only: args.view_only });
    let mut tasks = tokio::task::JoinSet::new();
    if let Some(addr) = args.vnc {
        let l = TcpListener::bind(&addr).await.with_context(|| format!("binding {addr}"))?;
        tracing::info!("VNC listening on {addr}");
        tasks.spawn(vnc::serve_tcp(l, handle.clone()));
    }
    if let Some(addr) = args.ws {
        let l = TcpListener::bind(&addr).await.with_context(|| format!("binding {addr}"))?;
        tracing::info!("noVNC websocket listening on ws://{addr}");
        tasks.spawn(vnc::serve_websocket(l, handle));
    }
    if tasks.is_empty() {
        bail!("nothing to serve: pass --vnc and/or --ws");
    }
    tokio::select! {
        reason = console.closed() => bail!("BMC session ended: {}", reason.unwrap_or_else(|| "closed".into())),
        Some(r) = tasks.join_next() => { r??; Ok(()) }
    }
}

async fn wait_for_frames(console: &Console, wait: Duration) -> anyhow::Result<()> {
    // A fresh display starts at generation 1; anything later means video arrived.
    let mut changes = console.display().subscribe();
    let first = tokio::time::timeout(Duration::from_secs(20), async {
        while console.display().generation() <= 1 {
            if changes.changed().await.is_err() {
                break;
            }
        }
    });
    tokio::select! {
        r = first => r.context("no video received within 20s")?,
        reason = console.closed() => bail!("BMC session ended: {}", reason.unwrap_or_default()),
    }
    tokio::time::sleep(wait).await;
    Ok(())
}

async fn type_text(console: &Console, text: &str) -> anyhow::Result<()> {
    let input = console.input();
    for ch in text.chars() {
        let (keysym, shift) = match ch {
            '\n' => (0xff0d, false),
            c if c.is_ascii_uppercase() || "~!@#$%^&*()_+{}|:\"<>?".contains(c) => (c as u32, true),
            c => (c as u32, false),
        };
        if shift {
            input.send(InputEvent::Key { keysym: 0xffe1, down: true }).await?;
        }
        input.send(InputEvent::Key { keysym, down: true }).await?;
        input.send(InputEvent::Key { keysym, down: false }).await?;
        if shift {
            input.send(InputEvent::Key { keysym: 0xffe1, down: false }).await?;
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    Ok(())
}

fn write_png(console: &Console, out: &Path) -> anyhow::Result<()> {
    let (w, h, rgb) = console.display().with_frame(|f| {
        let mut rgb = Vec::with_capacity(f.pixels.len() * 3);
        for &p in &f.pixels {
            rgb.extend_from_slice(&[(p >> 16) as u8, (p >> 8) as u8, p as u8]);
        }
        (f.width, f.height, rgb)
    });
    let mut enc = png::Encoder::new(BufWriter::new(File::create(out)?), w as u32, h as u32);
    enc.set_color(png::ColorType::Rgb);
    enc.set_depth(png::BitDepth::Eight);
    enc.write_header()?.write_image_data(&rgb)?;
    tracing::info!("wrote {}x{} snapshot to {}", w, h, out.display());
    Ok(())
}

# libconsole

Talk to BMC KVM consoles in Rust and re-serve them as standard VNC (RFB 3.8),
so noVNC, TigerVNC, or any other VNC client can use them.

Every BMC vendor hides its console behind a web login plus a proprietary
protocol. libconsole follows the same path the vendor's own viewer takes: it
logs in, pulls the one-time KVM credential from the right CGI or REST endpoint,
opens the KVM transport, and decodes the video. All of that stays on the
backend. Viewers only ever see plain VNC, and any number of them can share one
BMC session.

```
 noVNC ──ws──┐                     ┌── Supermicro: login.cgi → entry_value/JNLP → ATEN RFB 55.8 (WSS / TCP)
 TigerVNC ───┼── vnc::serve_* ── Display ── vendor backend ──┼── MegaRAC: /api/session → h5viewercfg → IVTP over wss:/kvm
 your code ──┘   (Raw/Zlib/Tight+JPEG)  (shared FB)           └── Cisco CIMC: /data/login → viewer.jnlp → APCP/AVSP on :2068
```

## Status

| Vendor | Login & token | Transport | Video | Keyboard | Mouse | Tested against |
|---|---|---|---|---|---|---|
| AMI MegaRAC SP-X (H5Viewer) | ✅ | IVTP over `wss://host/kvm` | ✅ AST (4:2:0, 4:4:4, VQ, pass 2) | ✅ USB HID reports | ✅ abs and rel | Gigabyte MZ33-DC1, end to end incl. noVNC |
| ASRock Rack (MegaRAC OEM) | ✅ | same as MegaRAC | ✅ (1920×1200 verified) | ✅ | ✅ | GENOAD12M3/T, end to end incl. noVNC |
| Supermicro X10/X11 (HTML5 iKVM) | ✅ | ATEN RFB over `wss://host/` | ✅ shared AST decoder | ✅ | ✅ | end to end incl. noVNC |
| Supermicro X9 / Java iKVM | ✅ (JNLP) | raw TCP 5900, or TLS with client cert | as above | as above | as above | not yet |
| Cisco UCS C-series CIMC 1.x/2.x (Java KVM) | ✅ (JNLP) | Avocent APCP/AVSP on TCP 2068, legacy TLS via OpenSSL | ✅ VGA text mode and DVC graphics | ✅ USB usages | untested | UCS C200 M2, CIMC 1.4(3z), POST, splash and BIOS setup incl. noVNC |

Supermicro and MegaRAC both use the ASPEED video engine, so one decoder
(`codec::ast`) serves both. It's a port of the vendors' reference decoders,
with two of their JavaScript bugs left out: a truncated range-limit table, and
shift counts that wrap mod 32.

## Quick start

```sh
cargo build --release
./target/release/bmc-console --host 192.168.88.36 --user admin --password '…' \
    --vnc 127.0.0.1:5901 --ws 127.0.0.1:6080
# noVNC: point it at ws://127.0.0.1:6080      VNC client: 127.0.0.1::5901
```

Other subcommands that are handy for scripting and debugging:

```sh
bmc-console --host … --user … --password … snapshot screen.png
bmc-console --host … --user … --password … type $'root\n' --out after.png
bmc-console --host … --user … --password … power cycle
```

`--vendor supermicro|megarac|asrockrack|cisco` skips auto-detection. OEM builds of
MegaRAC (ASRock Rack, Gigabyte) look identical before login, so they detect as
`megarac`. The backend then reads `/api/fru` and reports the real OEM, and uses
the board name in the VNC desktop name. MegaRAC allows only one active KVM
session per BMC, and a second one has to ask the active session for access. A
running `bmc-console` holds the console on behalf of all its viewers, so it
refuses those requests. If it ignored them, the request would time out and the
BMC would silently drop its keyboard and mouse input. A refused second session
fails with a clear error. To share a console, connect all your viewers to one
`bmc-console` instance. `--smc-transport ws|tcp`
forces a Supermicro transport. `--vnc-password` turns on classic VNC auth for
viewers, and `--view-only` drops viewer input. Credentials can also come from
`BMC_HOST`, `BMC_USER`, and `BMC_PASSWORD`. Without `--vnc-password` there is
no viewer authentication, so keep the listeners on a trusted interface.

## Library use

```rust
use libconsole::{BmcConfig, Console, vnc};

let console = Console::connect(BmcConfig::new("10.0.0.5", "ADMIN", "secret")).await?;
let ws = tokio::net::TcpListener::bind("127.0.0.1:6080").await?;
vnc::serve_websocket(ws, console.viewer_handle(Default::default())).await?;
```

You can also skip VNC entirely: read pixels from `console.display()` and send
`InputEvent`s or `Command`s through `console.input()` and `console.commands()`.
Dropping the `Console` logs out of the BMC.

## Layout

- `vendors/megarac.rs`: REST login, h5viewercfg token, IVTP framing, video
  fragment reassembly, and IUSB-wrapped HID keyboard and mouse reports. It
  serves every MegaRAC OEM build and identifies the OEM from FRU data.
- `vendors/cisco.rs`: CIMC form login over OpenSSL, the one-time KVM
  credentials from `viewer.jnlp`, Avocent APCP channel setup and AVSP
  packets, and a VGA text-mode renderer (BMC-supplied font and palette).
  Graphics mode goes through `codec::dvc` or `codec::ast`. It logs out of the web UI as soon as the KVM login succeeds, because the KVM
  session doesn't need it.
- `vendors/supermicro.rs`: CGI login, HTML5 and JNLP credential extraction,
  ATEN RFB handshake (security type 16, extended ServerInit), and 18-byte
  key and pointer events.
- `codec/ast.rs`: ASPEED AST2100-family decoder.
- `codec/dvc.rs`: Avocent DVC decoder (15-bit, 7-bit and grey).
- `framebuffer.rs`: the shared framebuffer, with per-tile generation stamps so
  every viewer tracks its own damage independently.
- `vnc/`: the RFB server (Raw, Zlib, Tight fill/zlib/JPEG, DesktopSize, VNC
  auth) and its WebSocket front-end.
- `keymap.rs`: X11 keysym to USB HID usage mapping, used by every vendor.

## Adding a vendor

Implement `vendors::KvmBackend`. `connect` should do the login and the KVM
handshake, so that auth errors surface from `Console::connect`. `run` streams
video into `ctx.display` with `Display::blit`, maps `InputEvent`s onto the
vendor's wire format, and logs out before it returns. Then add the variant to
`Vendor` and fingerprint it in `vendors::detect`.

## Known gaps

- **Supermicro raw iKVM port:** newer firmware wraps port 5900 in TLS that
  demands Supermicro's client certificate, which ships inside the Java viewer
  JAR. `SupermicroTransport::Tls(ClientIdentity)` is wired up for that case, but
  the certificate isn't bundled. The HTML5 WebSocket path (the default) doesn't
  need it.
- When a Supermicro BMC's iKVM daemon wedges, the WebSocket upgrade still
  succeeds but no `RFB` banner ever arrives. `connect` reports that as a
  timeout, and a BMC reset fixes it.
- ATEN's ServerInit reports a bogus geometry (480x640). `Console::connect`
  waits up to 5 s for the first frame, so viewers get the real size.
- The ATEN message lengths for types 53, 54, 60, and 65 aren't documented. The
  parser resynchronizes the same way the vendor viewer does.
- Hardware cursor overlays (ATEN type 4, AMI `IVTP_HW_CURSOR`) are parsed but
  not yet forwarded as a VNC cursor pseudo-encoding.
- Rustls only supports TLS 1.2 and up with ECDHE key exchange. Old Cisco CIMC
  firmware offers only static-RSA suites on both its web UI and KVM port, so
  the Cisco backend uses OpenSSL with legacy suites allowed. It's behind the
  default `cisco` cargo feature; build with `--no-default-features` to drop
  the OpenSSL dependency.
- **Cisco CIMC:**
  - The test host (a C200 M2) sends 15-bit DVC in graphics mode,
    verified on the splash screen and BIOS setup. The 7-bit and grey DVC
    variants and ASPEED frames (which follow the Java viewer: 4:4:4, luma
    table 4, chroma table 7) are implemented but haven't been seen on
    hardware. Avocent RLE isn't implemented and is logged as unsupported.
  - Mouse input is implemented (absolute pixels) but untested: the test host
    has no OS, and its BIOS setup has no mouse support.
  - Power commands aren't available over the KVM channel; use the CIMC web
    UI or IPMI.
  - CIMC 3.x/4.x and their HTML5 KVM aren't supported yet.
- No virtual media.

//! adb over iroh.
//!
//! One binary, three roles:
//!
//! - `device` runs on Android, as a child process of the app. It accepts iroh
//!   connections from paired computers and forwards each of their streams to
//!   adbd's TCP port. The app drives it over stdin and stdout.
//! - `pair` runs once on a computer, with the text of the QR code the app
//!   shows. The code holds a one-time token; using it makes the device trust
//!   this computer's iroh identity for good.
//! - `gen-pair` asks an already paired device for a fresh token, so another
//!   computer can pair without reaching the device.
//! - `host` is the computer's service. It gives every paired device a local
//!   port and keeps `adb connect`ed to it, so `adb devices` lists them all.
//!
//! Streams start with one byte saying what they're for: [`STREAM_ADB`],
//! [`STREAM_PAIR`], or [`STREAM_WIRELESS`]. A device only accepts
//! [`STREAM_PAIR`] from identities it doesn't trust.
//!
//! adbd only listens on TCP after `adb tcpip`, until the next reboot. With
//! `iroh-adb wireless`, the device pairs itself with Wireless debugging, and
//! then turns adbd's TCP port back on whenever it finds it off; see `adb.rs`.

mod adb;

use std::{
    collections::HashMap,
    fs,
    io::{self, Write as _},
    net::Ipv4Addr,
    path::{Path, PathBuf},
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU16, AtomicUsize, Ordering::Relaxed},
    },
    task::Poll,
    time::{Duration, Instant, SystemTime},
};

use anyhow::{Context as _, bail};
use iroh::{
    Endpoint, EndpointAddr, EndpointId, RelayConfig, RelayMap, RelayMode, RelayUrl, SecretKey,
    TransportAddr,
    endpoint::{
        Builder, ConnectOptions, Connection, ConnectionError, QuicTransportConfig, RecvStream,
        SendStream, VarInt, presets,
    },
};
use tokio::{
    io::{
        AsyncBufReadExt as _, AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _, ReadBuf,
    },
    net::{TcpListener, TcpStream},
    sync::Notify,
    time::{sleep, timeout},
};

// The allocator Android and musl come with costs throughput; see iroh-ssh.
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

/// Each connection starts with a [`STREAM_HELLO`], and adb streams go through
/// [`adb::Proxy`] at both ends.
const ALPN: &[u8] = b"iroh-adb/4";
/// What 0.4.0 speaks: the same, without the hello.
const ALPN_3: &[u8] = b"iroh-adb/3";
/// What versions before 0.4 speak: no hello, and adb's bytes copied as they are.
const ALPN_2: &[u8] = b"iroh-adb/2";
/// This build: Cargo.toml's version.
const VERSION: &str = concat!("v", env!("CARGO_PKG_VERSION"));
const STREAM_ADB: u8 = b'A';
const STREAM_PAIR: u8 = b'P';
/// A connection's first stream, from the computer. Each side sends a welcome
/// header: a 4-byte big-endian length, then that much JSON, `{"version": ...}`.
const STREAM_HELLO: u8 = b'H';
/// More than a welcome header needs.
const MAX_WELCOME: usize = 64 * 1024;
/// Ask a trusted computer's device to make a new pairing token, for another
/// computer to pair with. Reply: [`TOKEN_LEN`] bytes, the token.
const STREAM_GEN_PAIR: u8 = b'G';
/// Pair the device with its own Wireless debugging, with the code it shows.
const STREAM_WIRELESS: u8 = b'W';
/// The device closes a connection with this when it doesn't trust the peer.
const CLOSE_UNTRUSTED: u32 = 1;
/// The device closes a connection with this when a pairing token is wrong.
const CLOSE_BAD_TOKEN: u32 = 2;
/// Pairing tokens are 16 random bytes, in hex.
const TOKEN_LEN: usize = 32;
const COPY_BUFFER_SIZE: usize = 64 * 1024;
/// A stream moves at most this much per round trip: 4 MB would limit it to
/// about 3 MB/s through a relay where the round trip grows to 1.2s under load.
const STREAM_RECEIVE_WINDOW: u32 = 16 * 1024 * 1024;
/// How much a connection may have sent and not yet had acknowledged, over all
/// its streams. The default is 10 MB.
const SEND_WINDOW: u64 = 4 * STREAM_RECEIVE_WINDOW as u64;
/// How much of an adb stream's data [`adb::Proxy`] acknowledges before the far
/// adb has it.
const ADB_WINDOW: usize = 8 * 1024 * 1024;
/// [`splice`] stops reading from one side while this much waits to be written
/// to the other.
const HIGH_WATER: usize = 1024 * 1024;
const DIAL_TIMEOUT: Duration = Duration::from_secs(15);
const SETUP_TIMEOUT: Duration = Duration::from_secs(10);
/// Holepunching is retried every 5s, so this leaves room for a second attempt.
const DIRECT_TIMEOUT: Duration = Duration::from_secs(7);
/// The host closes a connection that has carried no adb session for this long.
const IDLE_CLOSE: Duration = Duration::from_secs(30);
const HOST_TICK: Duration = Duration::from_secs(5);
/// Local ports for devices count up from here, above the 5555-5585 range the
/// adb server probes for emulators.
const FIRST_PORT: u16 = 5600;
const MAX_NAME: usize = 64;
/// Relay settings, as `KEY=VALUE` lines, in the config dir. The environment
/// wins over it.
const RELAY_FILE: &str = "relay.env";

const USAGE: &str = "usage:
  iroh-adb host                     keep adb connected to every paired device
  iroh-adb pair ID TOKEN [--name N] pair with a device, using the text of its QR code
  iroh-adb gen-pair DEVICE          make a paired device show a new pairing code, for
                                    another computer to pair
  iroh-adb wireless DEVICE CODE     let a device turn on adb's TCP port itself, after
                                    every reboot: on the device, turn on Wireless
                                    debugging and open \"Pair device with pairing
                                    code\"; DEVICE is its name or port, CODE the code
  iroh-adb device DIR NAME [FILE]   the Android side, run by the app

The computer keeps its key and paired devices in $XDG_CONFIG_HOME/iroh-adb
(~/.config/iroh-adb), or in $IROH_ADB_DIR. adb is $ADB, or adb on the PATH.

To use your own relays in place of n0's, set IROH_RELAY_URL to them, separated
by commas, and IROH_RELAY_ACCESS_TOKEN to their token if they need one. Either
can instead be a KEY=VALUE line in relay.env in the config dir, or for the
device, in the FILE the app gives.";

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let res = match args.as_slice() {
        ["host"] => host().await,
        ["pair", id, token, rest @ ..] => {
            let name = match rest {
                [] => hostname(),
                ["--name", name] => name.to_string(),
                _ => usage(),
            };
            pair_command(id, token, &name).await
        }
        ["gen-pair", device] => gen_pair_command(device).await,
        ["wireless", device, code] => wireless_command(device, code).await,
        ["device", dir, name] => {
            device(Path::new(dir), name, &Path::new(dir).join(RELAY_FILE)).await
        }
        ["device", dir, name, file] => device(Path::new(dir), name, Path::new(file)).await,
        _ => usage(),
    };
    // Exit rather than return: a blocking read of stdin can't be cancelled and
    // would hang the runtime's shutdown.
    match res {
        Ok(()) => std::process::exit(0),
        Err(e) => {
            eprintln!("error: {e:#}");
            std::process::exit(1)
        }
    }
}

fn usage() -> ! {
    eprintln!("{USAGE}");
    std::process::exit(2)
}

// ---------------------------------------------------------------------------
// Shared

fn builder(secret: SecretKey) -> Builder {
    let window = VarInt::from_u32(STREAM_RECEIVE_WINDOW);
    let transport = QuicTransportConfig::builder()
        .stream_receive_window(window)
        .send_window(SEND_WINDOW);
    // Some Android kernels accept GSO sends that the driver then drops; noq only
    // notices after losing packets, so don't try.
    #[cfg(target_os = "android")]
    let transport = transport.enable_segmentation_offload(false);
    Endpoint::builder(presets::N0)
        .transport_config(transport.build())
        .secret_key(secret)
}

/// An endpoint that finds peers through n0's DNS and, on the local network,
/// mDNS. Only the device accepts connections, and only it announces itself.
/// It uses the relays `relay_file` or the environment set, else n0's.
async fn endpoint(secret: SecretKey, accept: bool, relay_file: &Path) -> anyhow::Result<Endpoint> {
    let alpns = if accept {
        vec![ALPN.to_vec(), ALPN_3.to_vec(), ALPN_2.to_vec()]
    } else {
        vec![]
    };
    let mut builder = builder(secret).alpns(alpns);
    if let Some(relays) = relay_map(relay_file)? {
        let urls: Vec<String> = relays
            .urls::<Vec<_>>()
            .iter()
            .map(|u| u.to_string())
            .collect();
        eprintln!("using relays {}", urls.join(", "));
        builder = builder.relay_mode(RelayMode::Custom(relays));
    }
    // mDNS only finds peers on the same network, so it's optional: some
    // networks or Android builds won't let it bind.
    let mdns = iroh_mdns_peer_lookup::Options::new()
        .announce(accept)
        .build();
    match iroh_mdns_peer_lookup::lookup(mdns).await {
        Ok(lookup) => builder = builder.address_lookup(lookup),
        Err(e) => eprintln!("mDNS unavailable, only finding peers through n0's DNS: {e}"),
    }
    Ok(builder.bind().await?)
}

/// The relays set by IROH_RELAY_URL, with the token in IROH_RELAY_ACCESS_TOKEN
/// (the name iroh-relay reads its own from, so one file can serve both), or
/// `None` for n0's. Each is read from the environment, else from `file`.
fn relay_map(file: &Path) -> anyhow::Result<Option<RelayMap>> {
    let vars = read_env_file(file)?;
    let get = |key: &str| -> Option<(String, String)> {
        match std::env::var(key) {
            Ok(v) if !v.trim().is_empty() => Some((v, format!("${key}"))),
            _ => vars
                .get(key)
                .filter(|v| !v.is_empty())
                .map(|v| (v.clone(), format!("{key} in {}", file.display()))),
        }
    };
    let urls = match get("IROH_RELAY_URL") {
        Some((value, source)) => relay_urls(&value, &source)?,
        None => vec![],
    };
    let token = get("IROH_RELAY_ACCESS_TOKEN").map(|(token, _)| token.trim().to_string());
    Ok(custom_relay_map(&urls, token.as_deref()))
}

/// Relay URLs, separated by commas; `source` says where they came from.
fn relay_urls(value: &str, source: &str) -> anyhow::Result<Vec<RelayUrl>> {
    value
        .split(',')
        .map(str::trim)
        .filter(|url| !url.is_empty())
        .map(|url| {
            url.parse()
                .with_context(|| format!("invalid relay url {url:?} in {source}"))
        })
        .collect()
}

/// A relay map of just `urls`, or `None` to keep n0's. The token only goes to
/// these relays.
fn custom_relay_map(urls: &[RelayUrl], token: Option<&str>) -> Option<RelayMap> {
    if urls.is_empty() {
        return None;
    }
    let map = RelayMap::empty();
    for url in urls {
        let mut config = RelayConfig::from(url.clone());
        if let Some(token) = token {
            config = config.with_auth_token(token);
        }
        map.insert(url.clone(), Arc::new(config));
    }
    Some(map)
}

/// `KEY=VALUE` lines, as systemd's EnvironmentFile and iroh-relay read them:
/// blank lines and `#` comments are skipped, and a value may be quoted. A
/// missing file is the same as an empty one.
fn read_env_file(path: &Path) -> anyhow::Result<HashMap<String, String>> {
    let text = match fs::read_to_string(path) {
        Ok(text) => text,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(HashMap::new()),
        Err(e) => return Err(e).with_context(|| format!("reading {}", path.display())),
    };
    let mut vars = HashMap::new();
    for line in text.lines().map(str::trim) {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let line = line.strip_prefix("export ").unwrap_or(line);
        let Some((key, value)) = line.split_once('=') else {
            bail!("expected KEY=VALUE in {}: {line}", path.display());
        };
        let value = value.trim();
        let value = [('"', '"'), ('\'', '\'')]
            .iter()
            .find_map(|(open, close)| value.strip_prefix(*open)?.strip_suffix(*close))
            .unwrap_or(value);
        vars.insert(key.trim().to_string(), value.to_string());
    }
    Ok(vars)
}

/// Loads the key in `dir`, creating it on first use.
fn load_key(dir: &Path) -> anyhow::Result<SecretKey> {
    let path = dir.join("key");
    match fs::read(&path) {
        Ok(bytes) => {
            let bytes: [u8; 32] = bytes
                .try_into()
                .ok()
                .with_context(|| format!("invalid key in {}", path.display()))?;
            Ok(SecretKey::from_bytes(&bytes))
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            let key = SecretKey::generate();
            fs::create_dir_all(dir)?;
            let mut options = fs::OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
            options.open(&path)?.write_all(&key.to_bytes())?;
            Ok(key)
        }
        Err(e) => Err(e).with_context(|| format!("reading {}", path.display())),
    }
}

/// Replaces `path` with `contents` all at once.
fn write_atomic(path: &Path, contents: impl AsRef<[u8]>) -> io::Result<()> {
    let tmp = path.with_extension("tmp");
    fs::write(&tmp, contents)?;
    fs::rename(tmp, path)
}

/// A peer-supplied name, made safe to show and to store in a line of text.
fn clean_name(raw: &[u8]) -> String {
    let name: String = String::from_utf8_lossy(raw)
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let mut name = name.trim().to_string();
    while name.len() > MAX_NAME {
        name.pop();
    }
    name
}

fn closed_with(conn: &Connection, code: u32) -> bool {
    matches!(
        conn.close_reason(),
        Some(ConnectionError::ApplicationClosed(c)) if c.error_code == VarInt::from_u32(code)
    )
}

/// Copy from a reader to a noq stream, then finish the stream.
async fn copy_to_noq(mut from: impl AsyncRead + Unpin, mut send: SendStream) -> io::Result<()> {
    let res = copy_flushing(&mut from, &mut send).await;
    send.finish().ok();
    res
}

/// Copy from a noq stream to a writer, then shut the writer down.
async fn copy_from_noq(mut recv: RecvStream, mut to: impl AsyncWrite + Unpin) -> io::Result<()> {
    let res = copy_flushing(&mut recv, &mut to).await;
    to.shutdown().await.ok();
    res
}

/// Copies until EOF. Unlike `tokio::io::copy` the buffer is larger than 8K,
/// which is the main limit on throughput.
async fn copy_flushing(
    from: &mut (impl AsyncRead + Unpin),
    to: &mut (impl AsyncWrite + Unpin),
) -> io::Result<()> {
    let mut buf = vec![0; COPY_BUFFER_SIZE];
    loop {
        match from.read(&mut buf).await? {
            0 => return to.flush().await,
            n => {
                to.write_all(&buf[..n]).await?;
                to.flush().await?;
            }
        }
    }
}

/// Joins a TCP connection and a stream until both directions are done.
async fn pump(tcp: TcpStream, send: SendStream, recv: RecvStream) {
    // adb's packets are small and each waits on the last, so Nagle's
    // algorithm would add a round trip to most of them.
    tcp.set_nodelay(true).ok();
    let (tcp_recv, tcp_send) = tcp.into_split();
    let _ = tokio::join!(copy_to_noq(tcp_recv, send), copy_from_noq(recv, tcp_send));
}

/// Connects to a device, in the newest protocol it speaks, returning the
/// connection and the version of the device's app.
async fn dial(
    endpoint: &Endpoint,
    addr: impl Into<EndpointAddr>,
) -> anyhow::Result<(Connection, String)> {
    let older = vec![ALPN_3.to_vec(), ALPN_2.to_vec()];
    let options = ConnectOptions::new().with_additional_alpns(older);
    let conn = endpoint
        .connect_with_opts(addr, ALPN, options)
        .await?
        .await?;
    if let Some(version) = alpn_version(conn.alpn()) {
        return Ok((conn, version.into()));
    }
    let hello = async {
        let (mut send, mut recv) = conn.open_bi().await?;
        let mut req = vec![STREAM_HELLO];
        req.extend_from_slice(&welcome());
        send.write_all(&req).await?;
        send.finish()?;
        read_welcome(&mut recv).await
    };
    let version = timeout(SETUP_TIMEOUT, hello)
        .await
        .context("timed out waiting for the device's welcome")??;
    Ok((conn, version))
}

/// The version of a peer that speaks a protocol without the hello.
fn alpn_version(alpn: &[u8]) -> Option<&'static str> {
    match alpn {
        a if a == ALPN_3 => Some("v0.4.0"),
        a if a == ALPN_2 => Some(FIRST_FORMAT),
        _ => None,
    }
}

/// This side's welcome header; see [`STREAM_HELLO`].
fn welcome() -> Vec<u8> {
    let json = format!(r#"{{"version":{}}}"#, json_str(VERSION));
    let mut out = (json.len() as u32).to_be_bytes().to_vec();
    out.extend_from_slice(json.as_bytes());
    out
}

/// Reads the other side's welcome header, returning its version.
async fn read_welcome(recv: &mut (impl AsyncRead + Unpin)) -> anyhow::Result<String> {
    let mut len = [0; 4];
    recv.read_exact(&mut len).await?;
    let len = u32::from_be_bytes(len) as usize;
    if len > MAX_WELCOME {
        bail!("a welcome header of {len} bytes is too long");
    }
    let mut json = vec![0; len];
    recv.read_exact(&mut json).await?;
    let fields = json_strings(&String::from_utf8_lossy(&json)).context("bad welcome header")?;
    let version = fields.get("version").map(|v| clean_version(v));
    Ok(version
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| "unknown".into()))
}

/// A peer's version, made one word, to be a field of the `devices` file.
fn clean_version(raw: &str) -> String {
    raw.chars()
        .filter(|c| c.is_ascii_graphic())
        .take(64)
        .collect()
}

/// Joins adb's TCP connection and a stream: through an [`adb::Proxy`] if the
/// connection's protocol has one at both ends, else as they are.
async fn tunnel(conn: &Connection, tcp: TcpStream, send: SendStream, recv: RecvStream) {
    if conn.alpn() == ALPN_2 {
        return pump(tcp, send, recv).await;
    }
    tcp.set_nodelay(true).ok();
    let (tcp_recv, tcp_send) = tcp.into_split();
    let res = splice(tcp_recv, tcp_send, recv, send).await;
    if let Err(e) = res
        && e.kind() == io::ErrorKind::InvalidData
    {
        eprintln!("adb connection: {e}");
    }
}

/// Runs an [`adb::Proxy`] between a local adb and the tunnel, until both
/// directions are done.
async fn splice(
    mut from_local: impl AsyncRead + Unpin,
    mut to_local: impl AsyncWrite + Unpin,
    mut from_tunnel: impl AsyncRead + Unpin,
    mut to_tunnel: impl AsyncWrite + Unpin,
) -> io::Result<()> {
    let invalid = |e: adb::DecodeError| io::Error::new(io::ErrorKind::InvalidData, e);
    let mut proxy = adb::Proxy::new(ADB_WINDOW);
    let mut local_buf = vec![0; COPY_BUFFER_SIZE];
    let mut tunnel_buf = vec![0; COPY_BUFFER_SIZE];
    // Each side's read end reached, and write end shut down.
    let (mut local_eof, mut tunnel_eof) = (false, false);
    let (mut local_shut, mut tunnel_shut) = (false, false);
    std::future::poll_fn(|cx| {
        loop {
            let mut progress = false;
            let p = &mut proxy;
            if !p.to_local.is_empty()
                && let Poll::Ready(n) =
                    Pin::new(&mut to_local).poll_write(cx, p.to_local.as_slice())?
            {
                p.to_local.consume(n);
                progress = true;
            }
            if !p.to_tunnel.is_empty()
                && let Poll::Ready(n) =
                    Pin::new(&mut to_tunnel).poll_write(cx, p.to_tunnel.as_slice())?
            {
                p.to_tunnel.consume(n);
                progress = true;
            }
            if local_eof
                && !tunnel_shut
                && p.to_tunnel.is_empty()
                && Pin::new(&mut to_tunnel).poll_shutdown(cx)?.is_ready()
            {
                tunnel_shut = true;
                progress = true;
            }
            // Writes queued for the local adb go as it acknowledges the one
            // it has, unless it's gone.
            if tunnel_eof
                && !local_shut
                && p.to_local.is_empty()
                && (p.delivered() || local_eof)
                && Pin::new(&mut to_local).poll_shutdown(cx)?.is_ready()
            {
                local_shut = true;
                progress = true;
            }
            if local_shut && tunnel_shut {
                return Poll::Ready(Ok(()));
            }
            // Read only as fast as it can be written.
            if !local_eof && p.to_tunnel.len() < HIGH_WATER {
                let mut buf = ReadBuf::new(&mut local_buf);
                if Pin::new(&mut from_local)
                    .poll_read(cx, &mut buf)?
                    .is_ready()
                {
                    match buf.filled() {
                        [] => local_eof = true,
                        bytes => p.recv_local(bytes).map_err(invalid)?,
                    }
                    progress = true;
                }
            }
            if !tunnel_eof && p.to_local.len() < HIGH_WATER {
                let mut buf = ReadBuf::new(&mut tunnel_buf);
                if Pin::new(&mut from_tunnel)
                    .poll_read(cx, &mut buf)?
                    .is_ready()
                {
                    match buf.filled() {
                        [] => tunnel_eof = true,
                        bytes => p.recv_tunnel(bytes).map_err(invalid)?,
                    }
                    progress = true;
                }
            }
            if !progress {
                return Poll::Pending;
            }
        }
    })
    .await
}

/// Resolves on Ctrl-C, or on SIGTERM, which service managers send to stop.
async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let Ok(mut term) = signal(SignalKind::terminate()) else {
            return std::future::pending().await;
        };
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = term.recv() => {}
        }
    }
    #[cfg(not(unix))]
    tokio::signal::ctrl_c().await.ok();
}

// ---------------------------------------------------------------------------
// Device

/// The Android side. Every change to what the app shows is printed to stdout
/// as one line of JSON; see [`Device::json`]. It reads commands from stdin,
/// one per line:
///
/// - `pair`: make a new pairing token, replacing any unused one
/// - `cancel`: drop the unused pairing token
/// - `forget ID`: stop trusting a computer, and close its connections
/// - `status`: check where adbd listens, and print the state
/// - `net`: the network changed (Android won't let the process watch it)
///
/// Whenever it finds adbd not listening on TCP, it tries to turn that on;
/// see [`Device::wireless_enable`].
///
/// It exits when stdin closes, so it doesn't outlive the app.
async fn device(dir: &Path, name: &str, relay_file: &Path) -> anyhow::Result<()> {
    // iroh's DNS resolver and netdev look for a JVM, and fall back when they
    // find none by catching the panic: don't fill the log with it.
    let default_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        if !info
            .to_string()
            .contains("android context was not initialized")
        {
            default_hook(info);
        }
    }));
    let endpoint = endpoint(load_key(dir)?, true, relay_file).await?;
    let dev = Arc::new(Device::new(endpoint, dir, clean_name(name.as_bytes()))?);
    tokio::spawn(dev.clone().accept_loop());
    tokio::spawn(dev.clone().print_loop());
    dev.check_adb().await;
    dev.changed.notify_one();

    let mut lines = tokio::io::BufReader::new(tokio::io::stdin()).lines();
    while let Some(line) = lines.next_line().await? {
        let (cmd, arg) = line.trim().split_once(' ').unwrap_or((line.trim(), ""));
        match cmd {
            "pair" => dev.new_token(),
            "cancel" => dev.state.lock().unwrap().token = None,
            "forget" => match arg.parse() {
                Ok(id) => dev.forget(id)?,
                Err(_) => eprintln!("forget: bad id {arg:?}"),
            },
            "status" => dev.check_adb().await,
            "net" => {
                dev.endpoint.network_change().await;
                // Wireless debugging only runs on Wi-Fi.
                dev.check_adb().await;
            }
            _ => eprintln!("unknown command {cmd:?}"),
        }
        dev.changed.notify_one();
    }
    // Tell connected computers we're gone, rather than leave them to time out.
    timeout(Duration::from_secs(2), dev.endpoint.close())
        .await
        .ok();
    Ok(())
}

struct Device {
    endpoint: Endpoint,
    dir: PathBuf,
    trusted_file: PathBuf,
    name: String,
    state: Mutex<DeviceState>,
    changed: Notify,
    /// The port adbd last answered on, or 0.
    adb_port: AtomicU16,
    wireless: Mutex<Wireless>,
    /// Held while talking to Wireless debugging, one thing at a time.
    wireless_busy: Arc<tokio::sync::Mutex<()>>,
}

/// Turning on adbd's TCP port through Wireless debugging.
#[derive(Default)]
struct Wireless {
    /// Paired with Wireless debugging, so it can turn the port on.
    paired: bool,
    last_try: Option<Instant>,
    /// Why the last try failed.
    error: Option<String>,
}

/// How often to retry turning on adbd's TCP port, while it stays off.
const WIRELESS_RETRY: Duration = Duration::from_secs(30);

#[derive(Default)]
struct DeviceState {
    /// Trusted computers and their names, in the order they paired.
    trusted: Vec<(EndpointId, String)>,
    token: Option<String>,
    /// Open connections and adb sessions of trusted computers.
    live: HashMap<EndpointId, Live>,
    next_conn: u64,
}

#[derive(Default)]
struct Live {
    conns: Vec<LiveConn>,
    streams: usize,
}

struct LiveConn {
    key: u64,
    conn: Connection,
    /// The version of the computer's iroh-adb, once it's said.
    version: Option<String>,
}

impl Device {
    fn new(endpoint: Endpoint, dir: &Path, name: String) -> anyhow::Result<Self> {
        let trusted_file = dir.join("trusted");
        let mut state = DeviceState::default();
        match fs::read_to_string(&trusted_file) {
            Ok(text) => {
                for line in text.lines() {
                    let (id, name) = line.split_once(' ').unwrap_or((line, ""));
                    match id.parse() {
                        Ok(id) => state.trusted.push((id, name.to_string())),
                        Err(_) => {
                            eprintln!("ignoring bad line in {}: {line}", trusted_file.display())
                        }
                    }
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e).context("reading the trusted computers"),
        }
        Ok(Device {
            endpoint,
            dir: dir.to_path_buf(),
            trusted_file,
            name,
            state: Mutex::new(state),
            changed: Notify::new(),
            adb_port: AtomicU16::new(0),
            wireless: Mutex::new(Wireless {
                paired: adb::is_paired(dir),
                ..Default::default()
            }),
            wireless_busy: Default::default(),
        })
    }

    fn save(&self, state: &DeviceState) -> io::Result<()> {
        let text: String = state
            .trusted
            .iter()
            .map(|(id, name)| format!("{id} {name}\n"))
            .collect();
        write_atomic(&self.trusted_file, &text)
    }

    fn is_trusted(&self, id: EndpointId) -> bool {
        self.state
            .lock()
            .unwrap()
            .trusted
            .iter()
            .any(|(t, _)| *t == id)
    }

    fn new_token(&self) {
        // A secret key is 32 bytes from the OS's secure random source; half
        // of one makes a token without another dependency.
        let bytes = SecretKey::generate().to_bytes();
        let token: String = bytes[..TOKEN_LEN / 2]
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        self.state.lock().unwrap().token = Some(token);
    }

    /// Makes a new pairing token, replacing any unused one, and sends it to
    /// the trusted computer that asked. The app shows its QR code meanwhile.
    async fn gen_pair(&self, mut send: SendStream) -> anyhow::Result<()> {
        self.new_token();
        self.changed.notify_one();
        let token = self
            .state
            .lock()
            .unwrap()
            .token
            .clone()
            .context("no pairing token")?;
        send.write_all(token.as_bytes()).await?;
        send.finish()?;
        Ok(())
    }

    fn forget(&self, id: EndpointId) -> io::Result<()> {
        let mut state = self.state.lock().unwrap();
        state.trusted.retain(|(t, _)| *t != id);
        self.save(&state)?;
        if let Some(live) = state.live.remove(&id) {
            for c in live.conns {
                c.conn
                    .close(VarInt::from_u32(CLOSE_UNTRUSTED), b"not trusted");
            }
        }
        Ok(())
    }

    async fn accept_loop(self: Arc<Self>) {
        while let Some(incoming) = self.endpoint.accept().await {
            let Ok(accepting) = incoming.accept() else {
                continue;
            };
            let dev = self.clone();
            tokio::spawn(async move {
                if let Ok(conn) = accepting.await {
                    dev.serve(conn).await;
                }
            });
        }
    }

    async fn serve(self: Arc<Self>, conn: Connection) {
        let peer = conn.remote_id();
        if !self.is_trusted(peer) {
            // A stranger gets a hello and one more stream, to pair, and a
            // little time to read the reply.
            let mut served = false;
            for _ in 0..2 {
                let Ok(Ok((send, recv))) = timeout(SETUP_TIMEOUT, conn.accept_bi()).await else {
                    break;
                };
                served = true;
                if self.clone().stream(conn.clone(), 0, send, recv).await != Some(STREAM_HELLO) {
                    break;
                }
            }
            if served {
                timeout(SETUP_TIMEOUT, conn.closed()).await.ok();
            }
            conn.close(VarInt::from_u32(CLOSE_UNTRUSTED), b"not trusted");
            return;
        }

        let key = {
            let mut state = self.state.lock().unwrap();
            state.next_conn += 1;
            let key = state.next_conn;
            state.live.entry(peer).or_default().conns.push(LiveConn {
                key,
                conn: conn.clone(),
                version: alpn_version(conn.alpn()).map(Into::into),
            });
            key
        };
        self.changed.notify_one();
        while let Ok((send, recv)) = conn.accept_bi().await {
            tokio::spawn(self.clone().stream(conn.clone(), key, send, recv));
        }
        {
            let mut state = self.state.lock().unwrap();
            if let Some(live) = state.live.get_mut(&peer) {
                live.conns.retain(|c| c.key != key);
                if live.conns.is_empty() && live.streams == 0 {
                    state.live.remove(&peer);
                }
            }
        }
        self.changed.notify_one();
    }

    /// Serves a stream of connection `key` (0 for a stranger's), returning
    /// what it was for.
    async fn stream(
        self: Arc<Self>,
        conn: Connection,
        key: u64,
        send: SendStream,
        mut recv: RecvStream,
    ) -> Option<u8> {
        let mut kind = [0];
        if !matches!(
            timeout(SETUP_TIMEOUT, recv.read_exact(&mut kind)).await,
            Ok(Ok(()))
        ) {
            return None;
        }
        let peer = conn.remote_id();
        match kind[0] {
            STREAM_HELLO => {
                if let Err(e) = self.hello(peer, key, send, recv).await {
                    eprintln!("welcome from {peer}: {e:#}");
                }
            }
            STREAM_PAIR => {
                if let Err(e) = self.pair(&conn, send, recv).await {
                    eprintln!("pairing with {peer}: {e:#}");
                }
            }
            STREAM_ADB if self.is_trusted(peer) => self.adb(&conn, send, recv).await,
            STREAM_GEN_PAIR if self.is_trusted(peer) => {
                if let Err(e) = self.gen_pair(send).await {
                    eprintln!("new pairing code for {peer}: {e:#}");
                }
            }
            STREAM_WIRELESS if self.is_trusted(peer) => {
                if let Err(e) = self.wireless_pair(send, recv).await {
                    eprintln!("Wireless debugging pairing for {peer}: {e:#}");
                }
            }
            _ => conn.close(VarInt::from_u32(CLOSE_UNTRUSTED), b"not trusted"),
        }
        Some(kind[0])
    }

    /// Takes a computer's welcome header, noting its version for connection
    /// `key`, and sends this device's.
    async fn hello(
        &self,
        peer: EndpointId,
        key: u64,
        mut send: SendStream,
        mut recv: RecvStream,
    ) -> anyhow::Result<()> {
        let version = timeout(SETUP_TIMEOUT, read_welcome(&mut recv)).await??;
        if let Some(live) = self.state.lock().unwrap().live.get_mut(&peer)
            && let Some(c) = live.conns.iter_mut().find(|c| c.key == key)
        {
            c.version = Some(version);
        }
        self.changed.notify_one();
        send.write_all(&welcome()).await?;
        send.finish()?;
        Ok(())
    }

    /// Request: the token, a length byte, and the computer's name.
    /// Reply: a length byte and the device's name.
    async fn pair(
        &self,
        conn: &Connection,
        mut send: SendStream,
        mut recv: RecvStream,
    ) -> anyhow::Result<()> {
        let (token, name) = timeout(SETUP_TIMEOUT, async {
            let mut token = [0; TOKEN_LEN];
            recv.read_exact(&mut token).await?;
            let mut len = [0];
            recv.read_exact(&mut len).await?;
            let mut name = vec![0; len[0] as usize];
            recv.read_exact(&mut name).await?;
            anyhow::Ok((token, name))
        })
        .await??;

        let peer = conn.remote_id();
        let mut name = clean_name(&name);
        if name.is_empty() {
            name = peer.fmt_short().to_string();
        }
        {
            let mut state = self.state.lock().unwrap();
            let valid = state
                .token
                .as_ref()
                .is_some_and(|t| same(t.as_bytes(), &token));
            if !valid {
                drop(state);
                conn.close(VarInt::from_u32(CLOSE_BAD_TOKEN), b"bad pairing token");
                bail!("wrong or used token");
            }
            state.token = None;
            state.trusted.retain(|(t, _)| *t != peer);
            state.trusted.push((peer, name));
            self.save(&state)?;
        }
        self.changed.notify_one();

        let reply = self.name.as_bytes();
        send.write_all(&[reply.len() as u8]).await?;
        send.write_all(reply).await?;
        send.finish()?;
        Ok(())
    }

    /// Request: a length byte and the pairing code. Reply: a byte, 0 when
    /// adbd listens on TCP now, then a length byte and a message.
    async fn wireless_pair(
        self: &Arc<Self>,
        mut send: SendStream,
        mut recv: RecvStream,
    ) -> anyhow::Result<()> {
        let code = timeout(SETUP_TIMEOUT, async {
            let mut len = [0];
            recv.read_exact(&mut len).await?;
            let mut code = vec![0; len[0] as usize];
            recv.read_exact(&mut code).await?;
            anyhow::Ok(String::from_utf8_lossy(&code).trim().to_string())
        })
        .await??;
        let res = async {
            let _busy = self.wireless_busy.lock().await;
            adb::pair(&self.dir, &code).await?;
            self.wireless.lock().unwrap().paired = true;
            eprintln!("paired with Wireless debugging");
            self.changed.notify_one();
            adb::enable_tcpip(&self.dir).await
        }
        .await;
        let msg = match &res {
            Ok(()) => format!("adbd listens on port {} now", adb::TCP_PORT),
            Err(e) => format!("{e:#}"),
        };
        self.wireless_tried(res.as_ref().err());
        let msg = &msg.as_bytes()[..msg.len().min(255)];
        send.write_all(&[res.is_err() as u8, msg.len() as u8])
            .await?;
        send.write_all(msg).await?;
        send.finish()?;
        send.stopped().await.ok();
        Ok(())
    }

    fn wireless_tried(&self, error: Option<&anyhow::Error>) {
        {
            let mut w = self.wireless.lock().unwrap();
            w.last_try = Some(Instant::now());
            w.error = error.map(|e| format!("{e:#}"));
        }
        if let Some(e) = error {
            eprintln!("turning on adb's TCP port: {e:#}");
        }
        self.changed.notify_one();
    }

    /// When adbd isn't listening on TCP and this device paired with Wireless
    /// debugging, asks it to, in the background, at most every [`WIRELESS_RETRY`].
    fn wireless_enable(self: &Arc<Self>) {
        {
            let w = self.wireless.lock().unwrap();
            if !w.paired || w.last_try.is_some_and(|t| t.elapsed() < WIRELESS_RETRY) {
                return;
            }
        }
        let Ok(busy) = self.wireless_busy.clone().try_lock_owned() else {
            return;
        };
        let dev = self.clone();
        tokio::spawn(async move {
            let res = adb::enable_tcpip(&dev.dir).await;
            drop(busy);
            if res.is_ok() {
                eprintln!("turned on adb's TCP port");
                dev.check_adb().await;
            }
            dev.wireless_tried(res.as_ref().err());
        });
    }

    async fn adb(self: &Arc<Self>, conn: &Connection, mut send: SendStream, recv: RecvStream) {
        let peer = conn.remote_id();
        let tcp = match self.connect_adb().await {
            Ok(tcp) => tcp,
            Err(e) => {
                eprintln!("adb session for {peer}: {e}");
                self.wireless_enable();
                send.reset(VarInt::from_u32(0)).ok();
                self.changed.notify_one();
                return;
            }
        };
        self.count(peer, 1);
        tunnel(conn, tcp, send, recv).await;
        self.count(peer, -1);
    }

    fn count(&self, peer: EndpointId, delta: isize) {
        let mut state = self.state.lock().unwrap();
        let live = state.live.entry(peer).or_default();
        live.streams = live.streams.saturating_add_signed(delta);
        if live.conns.is_empty() && live.streams == 0 {
            state.live.remove(&peer);
        }
        drop(state);
        self.changed.notify_one();
    }

    /// Connects to adbd, on the port it last answered on, or else on any it
    /// might be listening on.
    async fn connect_adb(&self) -> io::Result<TcpStream> {
        let last = self.adb_port.load(Relaxed);
        let mut tried = vec![];
        let mut ports = vec![last];
        let mut looked_up = false;
        while let Some(port) = ports.pop() {
            let connect = TcpStream::connect((Ipv4Addr::LOCALHOST, port));
            if port == 0 || tried.contains(&port) {
            } else if let Ok(Ok(tcp)) = timeout(Duration::from_secs(1), connect).await {
                self.adb_port.store(port, Relaxed);
                return Ok(tcp);
            } else {
                tried.push(port);
            }
            if ports.is_empty() && !looked_up {
                looked_up = true;
                ports = adb::plain_ports();
                ports.reverse();
            }
        }
        self.adb_port.store(0, Relaxed);
        Err(io::Error::new(
            io::ErrorKind::NotFound,
            "adbd isn't listening on TCP; turn on network debugging",
        ))
    }

    async fn check_adb(self: &Arc<Self>) {
        // adbd sees a connection that closes before saying anything, and ignores it.
        if self.connect_adb().await.is_err() {
            self.wireless_enable();
        }
    }

    async fn print_loop(self: Arc<Self>) {
        let mut out = tokio::io::stdout();
        loop {
            self.changed.notified().await;
            // Let a burst of changes settle into one line.
            sleep(Duration::from_millis(50)).await;
            let line = self.json() + "\n";
            if out.write_all(line.as_bytes()).await.is_err() || out.flush().await.is_err() {
                std::process::exit(0);
            }
        }
    }

    /// `{"id", "name", "version", "relay": home relay URL or null, "adb": port
    /// or 0, "wireless": {"paired", "error": null or why turning on adb's TCP
    /// port failed}, "pair": null or {"text", "size", "qr": size*size of '1'
    /// (dark) and '0'}, "peers": [{"id", "name", "connections", "sessions",
    /// "versions", "paths"}]}`, with a version ("?" until it's said) and a path
    /// per connection; see [`path_json`].
    fn json(&self) -> String {
        let state = self.state.lock().unwrap();
        let pair = match &state.token {
            None => "null".to_string(),
            Some(token) => {
                let text = format!("iroh-adb pair {} {token}", self.endpoint.id());
                let code = qrcode::QrCode::with_error_correction_level(&text, qrcode::EcLevel::M)
                    .expect("short text fits in a QR code");
                let bits: String = code
                    .to_colors()
                    .iter()
                    .map(|c| if *c == qrcode::Color::Dark { '1' } else { '0' })
                    .collect();
                format!(
                    r#"{{"text":{},"size":{},"qr":"{bits}"}}"#,
                    json_str(&text),
                    code.width()
                )
            }
        };
        let peers: Vec<String> = state
            .trusted
            .iter()
            .map(|(id, name)| {
                let live = state.live.get(id);
                let conns = live.map_or(&[][..], |l| &l.conns[..]);
                let paths: Vec<String> = conns.iter().map(|c| path_json(&c.conn)).collect();
                let versions: Vec<String> = conns
                    .iter()
                    .map(|c| json_str(c.version.as_deref().unwrap_or("?")))
                    .collect();
                format!(
                    r#"{{"id":"{id}","name":{},"connections":{},"sessions":{},"versions":[{}],"paths":[{}]}}"#,
                    json_str(name),
                    conns.len(),
                    live.map_or(0, |l| l.streams),
                    versions.join(","),
                    paths.join(","),
                )
            })
            .collect();
        let wireless = {
            let w = self.wireless.lock().unwrap();
            let error = w.error.as_deref().map_or("null".into(), json_str);
            format!(r#"{{"paired":{},"error":{error}}}"#, w.paired)
        };
        let relay = self
            .endpoint
            .addr()
            .relay_urls()
            .next()
            .map_or("null".into(), |u| json_str(u.as_str()));
        format!(
            r#"{{"id":"{}","name":{},"version":{},"relay":{relay},"adb":{},"wireless":{wireless},"pair":{pair},"peers":[{}]}}"#,
            self.endpoint.id(),
            json_str(&self.name),
            json_str(VERSION),
            self.adb_port.load(Relaxed),
            peers.join(","),
        )
    }
}

/// The path a connection sends on: `{"direct": bool, "addr": the peer's IP
/// address and port, the relay's URL, or null before one is chosen, "rtt": ms}`.
fn path_json(conn: &Connection) -> String {
    let paths = conn.paths();
    let Some(path) = paths.iter().find(|p| p.is_selected()) else {
        return r#"{"direct":false,"addr":null,"rtt":0}"#.into();
    };
    let addr = match path.remote_addr() {
        TransportAddr::Ip(addr) => addr.to_string(),
        TransportAddr::Relay(url) => url.to_string(),
        other => other.to_string(),
    };
    format!(
        r#"{{"direct":{},"addr":{},"rtt":{}}}"#,
        path.is_ip(),
        json_str(&addr),
        path.rtt().as_millis()
    )
}

/// Compares secrets in time that doesn't depend on where they differ.
fn same(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// The string fields of a flat JSON object, such as a welcome header. Other
/// values are skipped; `None` if it isn't a JSON object.
fn json_strings(text: &str) -> Option<HashMap<String, String>> {
    let mut chars = text.trim().chars().peekable();
    let skip_ws = |c: &mut std::iter::Peekable<std::str::Chars>| {
        while c.next_if(|c| c.is_whitespace()).is_some() {}
    };
    fn string(c: &mut std::iter::Peekable<std::str::Chars>) -> Option<String> {
        let mut s = String::new();
        loop {
            match c.next()? {
                '"' => return Some(s),
                '\\' => match c.next()? {
                    'n' => s.push('\n'),
                    't' => s.push('\t'),
                    'r' => s.push('\r'),
                    'b' => s.push('\u{8}'),
                    'f' => s.push('\u{c}'),
                    'u' => {
                        let hex: String = (0..4).filter_map(|_| c.next()).collect();
                        let code = u32::from_str_radix(&hex, 16).ok()?;
                        s.push(char::from_u32(code).unwrap_or('\u{fffd}'));
                    }
                    other => s.push(other),
                },
                ch => s.push(ch),
            }
        }
    }
    let mut fields = HashMap::new();
    if chars.next()? != '{' {
        return None;
    }
    loop {
        skip_ws(&mut chars);
        match chars.next()? {
            '}' => break,
            '"' => {}
            _ => return None,
        }
        let key = string(&mut chars)?;
        skip_ws(&mut chars);
        if chars.next()? != ':' {
            return None;
        }
        skip_ws(&mut chars);
        if chars.next_if_eq(&'"').is_some() {
            fields.insert(key, string(&mut chars)?);
        } else {
            // Any other value, nested ones too, up to the comma or brace after it.
            let mut depth = 0;
            while let Some(&ch) = chars.peek() {
                match ch {
                    '"' => {
                        chars.next();
                        string(&mut chars)?;
                        continue;
                    }
                    '{' | '[' => depth += 1,
                    '}' | ']' if depth > 0 => depth -= 1,
                    ',' | '}' if depth == 0 => break,
                    _ => {}
                }
                chars.next();
            }
        }
        skip_ws(&mut chars);
        match chars.next()? {
            ',' => {}
            '}' => break,
            _ => return None,
        }
    }
    Some(fields)
}

fn json_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

// ---------------------------------------------------------------------------
// Computer

fn config_dir() -> PathBuf {
    if let Some(dir) = std::env::var_os("IROH_ADB_DIR") {
        return dir.into();
    }
    std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            PathBuf::from(std::env::var_os("HOME").unwrap_or_default()).join(".config")
        })
        .join("iroh-adb")
}

fn hostname() -> String {
    // Linux may not have the hostname command; macOS and Windows do.
    fs::read("/proc/sys/kernel/hostname")
        .or_else(|_| {
            std::process::Command::new("hostname")
                .output()
                .map(|o| o.stdout)
        })
        .map(|name| clean_name(&name))
        .ok()
        .filter(|n| !n.is_empty())
        .unwrap_or_else(|| "computer".into())
}

/// A paired device, as kept in the `devices` file: `ID PORT VERSION NAME` per
/// line, VERSION being the one its app last said, one word; see [`clean_version`].
#[derive(Clone, Debug, PartialEq)]
struct Paired {
    id: EndpointId,
    port: u16,
    name: String,
    version: String,
}

impl Paired {
    /// The same device, on the same port, with the same name: what the host
    /// serves doesn't change with the version.
    fn same_place(&self, other: &Paired) -> bool {
        (self.id, self.port, &self.name) == (other.id, other.port, &other.name)
    }
}

fn read_devices(path: &Path) -> anyhow::Result<Vec<Paired>> {
    let text = match fs::read_to_string(path) {
        Ok(text) => text,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(vec![]),
        Err(e) => return Err(e).with_context(|| format!("reading {}", path.display())),
    };
    let mut devices = vec![];
    for line in text.lines().filter(|l| !l.trim().is_empty()) {
        let mut parts = line.splitn(4, ' ');
        let parsed = (|| {
            Some(Paired {
                id: parts.next()?.parse().ok()?,
                port: parts.next()?.parse().ok()?,
                version: Some(parts.next()?).filter(|v| !v.is_empty())?.to_string(),
                name: parts.next().unwrap_or("").to_string(),
            })
        })();
        match parsed {
            Some(d) => devices.push(d),
            None => eprintln!("ignoring bad line in {}: {line}", path.display()),
        }
    }
    Ok(devices)
}

fn write_devices(path: &Path, devices: &[Paired]) -> io::Result<()> {
    let text: String = devices
        .iter()
        .map(|d| format!("{} {} {} {}\n", d.id, d.port, d.version, d.name))
        .collect();
    write_atomic(path, &text)
}

/// The `version` file says which iroh-adb's format the files in the config
/// directory are in. Without it, they're as [`FIRST_FORMAT`] left them.
const VERSION_FILE: &str = "version";
/// The format before there was a `version` file.
const FIRST_FORMAT: &str = "v0.3.0";

/// Takes the `devices` file in one format and gives it back in the next.
type Migration = fn(&[u8]) -> anyhow::Result<Vec<u8>>;

/// Each migration, with the version whose format it brings the files to, in
/// order. The last version is the current format.
const MIGRATIONS: &[(&str, Migration)] = &[("v0.5.0", devices_with_versions)];

/// v0.5.0 keeps each device's version: `ID PORT NAME` becomes
/// `ID PORT VERSION NAME`, with v0.3.0 for the version, as it's unknown.
fn devices_with_versions(old: &[u8]) -> anyhow::Result<Vec<u8>> {
    let text = std::str::from_utf8(old).context("the devices file isn't text")?;
    let mut new = String::new();
    for line in text.lines().filter(|l| !l.trim().is_empty()) {
        let mut parts = line.splitn(3, ' ');
        let (Some(id), Some(port)) = (parts.next(), parts.next()) else {
            bail!("bad line: {line}");
        };
        let name = parts.next().unwrap_or("");
        new.push_str(&format!("{id} {port} {FIRST_FORMAT} {name}\n"));
    }
    Ok(new.into_bytes())
}

/// `v1.2.3` as (1, 2, 3).
fn parse_version(v: &str) -> Option<(u32, u32, u32)> {
    let mut nums = v.strip_prefix('v')?.splitn(3, '.').map(|n| n.parse().ok());
    Some((nums.next()??, nums.next()??, nums.next()??))
}

/// Brings the config directory's files to the current format, applying the
/// migrations after the version in its `version` file, if any.
fn migrate(dir: &Path) -> anyhow::Result<()> {
    let version_file = dir.join(VERSION_FILE);
    let stored = match fs::read_to_string(&version_file) {
        Ok(text) => text.trim().to_string(),
        Err(e) if e.kind() == io::ErrorKind::NotFound => FIRST_FORMAT.into(),
        Err(e) => return Err(e).with_context(|| format!("reading {}", version_file.display())),
    };
    let from = parse_version(&stored)
        .with_context(|| format!("{} says {stored:?}, not a version", version_file.display()))?;
    let current = MIGRATIONS.last().map_or(FIRST_FORMAT, |(v, _)| v);
    if from > parse_version(current).unwrap() {
        bail!(
            "{} is from iroh-adb {stored}, newer than this one, {VERSION}; update it",
            dir.display()
        );
    }
    if stored == current {
        return Ok(());
    }

    let path = dir.join("devices");
    let mut devices = match fs::read(&path) {
        Ok(bytes) => Some(bytes),
        Err(e) if e.kind() == io::ErrorKind::NotFound => None,
        Err(e) => return Err(e).with_context(|| format!("reading {}", path.display())),
    };
    for (version, migration) in MIGRATIONS {
        if parse_version(version).unwrap() <= from {
            continue;
        }
        if let Some(bytes) = &devices {
            let migrated = migration(bytes)
                .with_context(|| format!("bringing {} to {version}", path.display()))?;
            devices = Some(migrated);
        }
    }
    fs::create_dir_all(dir)?;
    if let Some(bytes) = devices {
        write_atomic(&path, bytes)?;
    }
    write_atomic(&version_file, format!("{current}\n"))?;
    eprintln!("brought {} from {stored} to {current}", dir.display());
    Ok(())
}

/// Asks a device to trust us, returning its name and its app's version.
async fn pair(
    endpoint: &Endpoint,
    addr: impl Into<EndpointAddr>,
    token: &str,
    name: &str,
) -> anyhow::Result<(String, String)> {
    let (conn, version) = timeout(DIAL_TIMEOUT, dial(endpoint, addr))
        .await
        .context("timed out reaching the device")??;
    let reply = async {
        let (mut send, mut recv) = conn.open_bi().await?;
        let mut req = vec![STREAM_PAIR];
        req.extend_from_slice(token.as_bytes());
        req.push(name.len() as u8);
        req.extend_from_slice(name.as_bytes());
        send.write_all(&req).await?;
        send.finish()?;
        let mut len = [0];
        recv.read_exact(&mut len).await?;
        let mut reply = vec![0; len[0] as usize];
        recv.read_exact(&mut reply).await?;
        anyhow::Ok(clean_name(&reply))
    };
    let res = timeout(SETUP_TIMEOUT, reply).await;
    if closed_with(&conn, CLOSE_BAD_TOKEN) {
        bail!("the device didn't take this code: it was used, or replaced by a newer one");
    }
    let res = res.context("timed out waiting for the device")?;
    conn.close(VarInt::from_u32(0), b"paired");
    Ok((res?, version))
}

/// Asks an already trusted device to make a new pairing token, returning it.
async fn gen_pair(endpoint: &Endpoint, addr: impl Into<EndpointAddr>) -> anyhow::Result<String> {
    let (conn, _) = timeout(DIAL_TIMEOUT, dial(endpoint, addr))
        .await
        .context("timed out reaching the device")??;
    let reply = async {
        let (mut send, mut recv) = conn.open_bi().await?;
        send.write_all(&[STREAM_GEN_PAIR]).await?;
        send.finish()?;
        let mut token = vec![0; TOKEN_LEN];
        recv.read_exact(&mut token).await?;
        anyhow::Ok(String::from_utf8(token).context("bad pairing code from the device")?)
    };
    let res = timeout(SETUP_TIMEOUT, reply).await;
    if closed_with(&conn, CLOSE_UNTRUSTED) {
        bail!(
            "the device doesn't trust this computer, or its app is too old; pair again, and \
             update its app"
        );
    }
    let res = res.context("timed out waiting for the device")?;
    conn.close(VarInt::from_u32(0), b"new pairing code");
    res
}

async fn gen_pair_command(device: &str) -> anyhow::Result<()> {
    let dir = config_dir();
    migrate(&dir)?;
    let devices = read_devices(&dir.join("devices"))?;
    let paired = find_paired(&devices, device)?;
    let endpoint = endpoint(load_key(&dir)?, false, &dir.join(RELAY_FILE)).await?;
    let res = gen_pair(&endpoint, paired.id).await;
    endpoint.close().await;
    let token = res?;
    println!("iroh-adb pair {} {token}", paired.id);
    Ok(())
}

async fn pair_command(id: &str, token: &str, name: &str) -> anyhow::Result<()> {
    let id: EndpointId = id.parse().context("invalid device id")?;
    if token.len() != TOKEN_LEN || !token.bytes().all(|b| b.is_ascii_hexdigit()) {
        bail!("invalid token: expected {TOKEN_LEN} hex digits");
    }
    let dir = config_dir();
    migrate(&dir)?;
    let endpoint = endpoint(load_key(&dir)?, false, &dir.join(RELAY_FILE)).await?;
    let res = pair(&endpoint, id, token, &clean_name(name.as_bytes())).await;
    endpoint.close().await;
    let (mut device_name, version) = res?;
    if device_name.is_empty() {
        device_name = id.fmt_short().to_string();
    }

    let path = dir.join("devices");
    let mut devices = read_devices(&path)?;
    let port = match devices.iter_mut().find(|d| d.id == id) {
        Some(d) => {
            d.name = device_name.clone();
            d.version = version.clone();
            d.port
        }
        None => {
            let mut port = devices
                .iter()
                .map(|d| d.port + 1)
                .max()
                .unwrap_or(FIRST_PORT);
            while std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, port)).is_err() {
                port += 1;
            }
            devices.push(Paired {
                id,
                port,
                name: device_name.clone(),
                version: version.clone(),
            });
            port
        }
    };
    write_devices(&path, &devices)?;
    println!(
        "Paired with {device_name}, app {version}. With `iroh-adb host` running, adb lists it as {}.",
        serial(&device_name, port)
    );
    Ok(())
}

/// The paired device named by `device`: its name, port, or id.
fn find_paired<'a>(devices: &'a [Paired], device: &str) -> anyhow::Result<&'a Paired> {
    let found: Vec<&Paired> = devices
        .iter()
        .filter(|d| {
            d.port.to_string() == device
                || d.id.to_string() == device
                || d.name.eq_ignore_ascii_case(device)
        })
        .collect();
    match found.as_slice() {
        [d] => Ok(*d),
        [] if devices.is_empty() => bail!(
            "no devices paired with this computer yet: open the app on the device, and run the \
             `iroh-adb pair ...` command its QR code shows"
        ),
        [] => {
            let names: Vec<_> = devices
                .iter()
                .map(|d| format!("{} ({})", d.name, d.port))
                .collect();
            bail!("no paired device {device:?}; paired: {}", names.join(", "))
        }
        _ => bail!("more than one device is called {device:?}; give its port"),
    }
}

/// Has a device pair with its own Wireless debugging, so it can turn on adbd's
/// TCP port by itself.
async fn wireless_command(device: &str, code: &str) -> anyhow::Result<()> {
    let dir = config_dir();
    migrate(&dir)?;
    let devices = read_devices(&dir.join("devices"))?;
    let paired = find_paired(&devices, device)?;
    let endpoint = endpoint(load_key(&dir)?, false, &dir.join(RELAY_FILE)).await?;
    let res = async {
        let (conn, _) = timeout(DIAL_TIMEOUT, dial(&endpoint, paired.id))
            .await
            .context("timed out reaching the device")??;
        let (mut send, mut recv) = conn.open_bi().await?;
        let mut req = vec![STREAM_WIRELESS, code.len().min(255) as u8];
        req.extend_from_slice(&code.as_bytes()[..code.len().min(255)]);
        send.write_all(&req).await?;
        send.finish()?;
        // Making a key and finding the pairing port take the device a while.
        let reply = timeout(Duration::from_secs(90), async {
            let mut head = [0; 2];
            recv.read_exact(&mut head).await?;
            let mut msg = vec![0; head[1] as usize];
            recv.read_exact(&mut msg).await?;
            anyhow::Ok((head[0], String::from_utf8_lossy(&msg).into_owned()))
        })
        .await;
        let reply = match reply {
            _ if closed_with(&conn, CLOSE_UNTRUSTED) => {
                bail!("the device doesn't trust this computer; pair again")
            }
            Err(_) => bail!("timed out waiting for the device"),
            Ok(r) => r.context("the device hung up; is its app up to date?")?,
        };
        conn.close(VarInt::from_u32(0), b"done");
        anyhow::Ok(reply)
    }
    .await;
    endpoint.close().await;
    match res? {
        (0, msg) => {
            println!(
                "{}: {msg}. It'll turn that back on after reboots.",
                paired.name
            );
            Ok(())
        }
        (_, msg) => bail!("{}: {msg}", paired.name),
    }
}

/// What adb calls a device: `NAME.localhost:PORT`, its name made a host
/// name, if that's a name for this computer, as RFC 6761 has it and systemd's
/// resolver does; else `127.0.0.1:PORT`. adb keeps the name in the serial.
fn serial(name: &str, port: u16) -> String {
    let label = host_label(name);
    let host = format!("{label}.localhost");
    let local = !label.is_empty()
        && std::net::ToSocketAddrs::to_socket_addrs(&(host.as_str(), port))
            .is_ok_and(|mut addrs| addrs.all(|a| a.ip().is_loopback()));
    if local {
        format!("{host}:{port}")
    } else {
        format!("127.0.0.1:{port}")
    }
}

/// A name as one DNS label: "Living Room TV" is living-room-tv.
fn host_label(name: &str) -> String {
    let mut label = String::new();
    for c in name.chars() {
        if c.is_ascii_alphanumeric() {
            label.push(c.to_ascii_lowercase());
        } else if !label.is_empty() && !label.ends_with('-') {
            label.push('-');
        }
    }
    label.truncate(63);
    label.trim_end_matches('-').to_string()
}

/// A paired device, as the host serves it.
struct Remote {
    paired: Paired,
    addr: EndpointAddr,
    conn: tokio::sync::Mutex<Option<Connection>>,
    sessions: AtomicUsize,
    last_session: Mutex<Instant>,
    /// The device said it doesn't trust us: stop asking until it's paired again.
    untrusted: AtomicBool,
    /// The last attempt to reach it worked, so a failure is news.
    reachable: AtomicBool,
    /// An `adb connect` to it is under way.
    connecting: AtomicBool,
    /// It was found to speak only [`ALPN_2`], and that was said.
    old_app: AtomicBool,
    /// The version its app said on the last connection.
    version: Mutex<Option<String>>,
    /// What adb calls it; see [`serial`].
    serial: String,
}

impl Remote {
    fn new(paired: Paired, addr: EndpointAddr) -> Self {
        let serial = serial(&paired.name, paired.port);
        Remote {
            paired,
            addr,
            conn: Default::default(),
            sessions: AtomicUsize::new(0),
            last_session: Mutex::new(Instant::now()),
            untrusted: AtomicBool::new(false),
            reachable: AtomicBool::new(true),
            connecting: AtomicBool::new(false),
            old_app: AtomicBool::new(false),
            version: Mutex::new(None),
            serial,
        }
    }

    fn serial(&self) -> String {
        self.serial.clone()
    }

    fn version(&self) -> Option<String> {
        self.version.lock().unwrap().clone()
    }

    /// Opens an adb stream, over the open connection if there is one.
    async fn open(
        &self,
        endpoint: &Endpoint,
    ) -> anyhow::Result<(Connection, SendStream, RecvStream)> {
        let mut guard = self.conn.lock().await;
        let conn = match guard.as_ref().filter(|c| c.close_reason().is_none()) {
            Some(conn) => conn.clone(),
            None => {
                let (conn, version) = timeout(DIAL_TIMEOUT, dial(endpoint, self.addr.clone()))
                    .await
                    .context("timed out")??;
                *self.version.lock().unwrap() = Some(version);
                tokio::spawn(warn_if_not_direct(conn.clone(), self.paired.name.clone()));
                if conn.alpn() == ALPN_2 && !self.old_app.swap(true, Relaxed) {
                    eprintln!(
                        "{}: its app is older than 0.4; update it for faster installs, push and pull",
                        self.paired.name
                    );
                }
                *guard = Some(conn.clone());
                conn
            }
        };
        drop(guard);
        let (mut send, recv) = conn.open_bi().await?;
        send.write_all(&[STREAM_ADB]).await?;
        Ok((conn, send, recv))
    }

    async fn forward(&self, endpoint: &Endpoint, tcp: TcpStream) {
        let name = &self.paired.name;
        let (conn, send, recv) = match self.open(endpoint).await {
            Ok(opened) => opened,
            Err(e) => {
                if self.reachable.swap(false, Relaxed) {
                    eprintln!("{name}: can't reach it: {e:#}");
                }
                return;
            }
        };
        self.reachable.store(true, Relaxed);
        self.sessions.fetch_add(1, Relaxed);
        tunnel(&conn, tcp, send, recv).await;
        *self.last_session.lock().unwrap() = Instant::now();
        self.sessions.fetch_sub(1, Relaxed);
        if closed_with(&conn, CLOSE_UNTRUSTED) && !self.untrusted.swap(true, Relaxed) {
            eprintln!("{name}: it no longer trusts this computer; pair again to use it");
        }
    }

    /// Lets the device sleep once adb is done with it.
    fn close_if_idle(&self) {
        let recent = self.last_session.lock().unwrap().elapsed() < IDLE_CLOSE;
        if self.sessions.load(Relaxed) > 0 || recent {
            return;
        }
        if let Ok(mut guard) = self.conn.try_lock()
            && let Some(conn) = guard.take()
        {
            conn.close(VarInt::from_u32(0), b"idle");
        }
    }
}

/// Warn if a connection is still on the relay after [`DIRECT_TIMEOUT`]. iroh
/// prefers any working direct path over the relay, so that means holepunching failed.
async fn warn_if_not_direct(conn: Connection, name: String) {
    tokio::select! {
        _ = conn.closed() => return,
        _ = sleep(DIRECT_TIMEOUT) => {}
    }
    if !conn.paths().iter().any(|p| p.is_selected() && p.is_ip()) {
        eprintln!("{name}: still relayed after {DIRECT_TIMEOUT:?}: holepunching failed");
    }
}

/// What the host keeps for each paired device.
struct Served {
    remote: Arc<Remote>,
    listener: tokio::task::JoinHandle<()>,
    /// Consecutive ticks adb has shown it offline.
    offline: u32,
    failures: u32,
    retry_at: Instant,
    /// The last state reported, so each change is logged once.
    reported: String,
}

async fn host() -> anyhow::Result<()> {
    let dir = config_dir();
    migrate(&dir)?;
    let path = dir.join("devices");
    let endpoint = endpoint(load_key(&dir)?, false, &dir.join(RELAY_FILE)).await?;
    eprintln!(
        "iroh-adb host {}: devices from {}",
        endpoint.id(),
        path.display()
    );
    let adb = std::env::var("ADB").unwrap_or_else(|_| "adb".into());

    let mut served: HashMap<EndpointId, Served> = HashMap::new();
    let mut wanted: Vec<Paired> = vec![];
    // Devices whose port is taken, said once, and tried again each tick.
    let mut busy_ports: Vec<EndpointId> = vec![];
    let mut loaded: Option<SystemTime> = None;
    let mut tick = tokio::time::interval(HOST_TICK);
    let shutdown = shutdown_signal();
    tokio::pin!(shutdown);
    loop {
        tokio::select! {
            _ = tick.tick() => {}
            _ = &mut shutdown => break,
        }

        // Pick up devices paired, or removed, since the last tick.
        let modified = fs::metadata(&path).and_then(|m| m.modified()).ok();
        if modified != loaded {
            loaded = modified;
            wanted = read_devices(&path)?;
            busy_ports.clear();
            served.retain(|_, s| {
                let keep = wanted.iter().any(|w| w.same_place(&s.remote.paired));
                if !keep {
                    eprintln!("{}: removed", s.remote.paired.name);
                    s.listener.abort();
                    if let Ok(mut conn) = s.remote.conn.try_lock()
                        && let Some(conn) = conn.take()
                    {
                        conn.close(VarInt::from_u32(0), b"removed");
                    }
                    let disconnect = ["disconnect", &s.remote.serial()];
                    let _ = std::process::Command::new(&adb).args(disconnect).output();
                }
                // It may have been paired again, so let it try.
                s.remote.untrusted.store(false, Relaxed);
                keep
            });
        }
        for paired in &wanted {
            if served.contains_key(&paired.id) {
                continue;
            }
            let remote = Arc::new(Remote::new(paired.clone(), paired.id.into()));
            match listen(&endpoint, remote.clone()).await {
                Ok(listener) => {
                    eprintln!("{}: on {}", paired.name, remote.serial());
                    // Older versions had adb call it 127.0.0.1:PORT.
                    let old = format!("127.0.0.1:{}", paired.port);
                    if remote.serial() != old {
                        let mut cmd = tokio::process::Command::new(&adb);
                        cmd.args(["disconnect", &old]).kill_on_drop(true);
                        cmd.output().await.ok();
                    }
                    busy_ports.retain(|id| *id != paired.id);
                    served.insert(
                        paired.id,
                        Served {
                            remote,
                            listener,
                            offline: 0,
                            failures: 0,
                            retry_at: Instant::now(),
                            reported: String::new(),
                        },
                    );
                }
                Err(e) => {
                    if !busy_ports.contains(&paired.id) {
                        busy_ports.push(paired.id);
                        eprintln!("{}: can't listen on {}: {e}", paired.name, remote.serial());
                    }
                }
            }
        }

        // Keep the version each device's app said in the devices file.
        let mut seen = false;
        for p in &mut wanted {
            if let Some(v) = served.get(&p.id).and_then(|s| s.remote.version())
                && v != p.version
            {
                p.version = v;
                seen = true;
            }
        }
        if seen {
            // From the file as it is, so a device paired meanwhile isn't lost.
            let mut devices = read_devices(&path)?;
            for d in &mut devices {
                if let Some(w) = wanted.iter().find(|w| w.id == d.id) {
                    d.version = w.version.clone();
                }
            }
            write_devices(&path, &devices)?;
        }

        for s in served.values() {
            s.remote.close_if_idle();
        }
        reconcile_adb(&adb, &mut served).await;
    }

    for s in served.values() {
        let disconnect = ["disconnect", &s.remote.serial()];
        let _ = tokio::process::Command::new(&adb)
            .args(disconnect)
            .output()
            .await;
    }
    timeout(Duration::from_secs(2), endpoint.close()).await.ok();
    Ok(())
}

async fn listen(
    endpoint: &Endpoint,
    remote: Arc<Remote>,
) -> io::Result<tokio::task::JoinHandle<()>> {
    let port = remote.paired.port;
    let v4 = TcpListener::bind((Ipv4Addr::LOCALHOST, port)).await?;
    // NAME.localhost may resolve to ::1 first, and adb only tries the first
    // address. Without IPv6, there's no ::1 to listen on, nor to resolve to.
    let v6 = TcpListener::bind((std::net::Ipv6Addr::LOCALHOST, port))
        .await
        .ok();
    let endpoint = endpoint.clone();
    Ok(tokio::spawn(async move {
        loop {
            let accepted = match &v6 {
                Some(v6) => tokio::select! {
                    a = v4.accept() => a,
                    a = v6.accept() => a,
                },
                None => v4.accept().await,
            };
            let Ok((tcp, _)) = accepted else { break };
            let (endpoint, remote) = (endpoint.clone(), remote.clone());
            tokio::spawn(async move { remote.forward(&endpoint, tcp).await });
        }
    }))
}

/// Runs `adb connect` for paired devices adb doesn't list, backing off while
/// one can't be reached.
async fn reconcile_adb(adb: &str, served: &mut HashMap<EndpointId, Served>) {
    let out = match timeout(
        Duration::from_secs(10),
        tokio::process::Command::new(adb)
            .arg("devices")
            .kill_on_drop(true)
            .output(),
    )
    .await
    {
        Ok(Ok(out)) => String::from_utf8_lossy(&out.stdout).into_owned(),
        Ok(Err(e)) => {
            report(served.values_mut(), &format!("can't run {adb}: {e}"));
            return;
        }
        Err(_) => return,
    };
    let states: HashMap<&str, &str> = out.lines().filter_map(|l| l.split_once('\t')).collect();
    let now = Instant::now();
    for s in served.values_mut() {
        let serial = s.remote.serial();
        let state = states.get(serial.as_str()).copied();
        let mut reconnect = false;
        match state {
            Some("offline") => {
                s.offline += 1;
                // adb retries on its own for a while; after that, start over.
                reconnect = s.offline >= 3;
            }
            Some(state) => {
                s.offline = 0;
                s.failures = 0;
                let msg = match (state, s.remote.version()) {
                    ("device", Some(v)) => format!("connected, app {v}"),
                    ("device", None) => "connected".into(),
                    ("unauthorized", _) => {
                        "waiting for you to allow debugging on the device".into()
                    }
                    (other, _) => other.into(),
                };
                report([&mut *s], &msg);
            }
            None => reconnect = true,
        }
        if s.remote.untrusted.load(Relaxed) {
            if state.is_some() && !s.remote.connecting.swap(true, Relaxed) {
                // Don't leave it listed as offline: it's not coming back.
                let (adb, remote) = (adb.to_string(), s.remote.clone());
                tokio::spawn(async move {
                    let mut cmd = tokio::process::Command::new(&adb);
                    cmd.args(["disconnect", &serial]).kill_on_drop(true);
                    timeout(SETUP_TIMEOUT, cmd.output()).await.ok();
                    remote.connecting.store(false, Relaxed);
                });
            }
            continue;
        }
        if !reconnect || now < s.retry_at || s.remote.connecting.swap(true, Relaxed) {
            continue;
        }
        s.failures += 1;
        s.offline = 0;
        s.retry_at = now + HOST_TICK * 2u32.pow(s.failures.min(4) - 1);
        if s.failures == 2 {
            report([&mut *s], "unreachable, retrying");
        }
        let (adb, remote, listed) = (adb.to_string(), s.remote.clone(), state.is_some());
        tokio::spawn(async move {
            let run = |args: [&str; 2]| {
                let mut cmd = tokio::process::Command::new(&adb);
                cmd.args(args).kill_on_drop(true);
                timeout(DIAL_TIMEOUT + SETUP_TIMEOUT, cmd.output())
            };
            if listed {
                run(["disconnect", &serial]).await.ok();
            }
            run(["connect", &serial]).await.ok();
            remote.connecting.store(false, Relaxed);
        });
    }
}

fn report<'a>(served: impl IntoIterator<Item = &'a mut Served>, msg: &str) {
    for s in served {
        if s.reported != msg {
            eprintln!("{}: {msg}", s.remote.paired.name);
            s.reported = msg.to_string();
        }
    }
}

// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use iroh::address_lookup::memory::MemoryLookup;

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("iroh-adb-test-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// Endpoints that only talk over loopback, finding each other in `lookup`.
    async fn local_endpoint(lookup: &MemoryLookup, accept: bool) -> Endpoint {
        let alpns = if accept {
            vec![ALPN.to_vec(), ALPN_3.to_vec(), ALPN_2.to_vec()]
        } else {
            vec![]
        };
        let ep = Endpoint::builder(presets::Minimal)
            .relay_mode(RelayMode::Disabled)
            .address_lookup(lookup.clone())
            .alpns(alpns)
            .bind_addr((Ipv4Addr::LOCALHOST, 0))
            .unwrap()
            .bind()
            .await
            .unwrap();
        let mut addr = EndpointAddr::new(ep.id());
        for a in ep.bound_sockets() {
            addr = addr.with_ip_addr(a);
        }
        lookup.add_endpoint_info(addr);
        ep
    }

    /// A stand-in for adbd that echoes what it's sent.
    async fn echo_server() -> u16 {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut tcp, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let (mut r, mut w) = tcp.split();
                    tokio::io::copy(&mut r, &mut w).await.ok();
                });
            }
        });
        port
    }

    fn token(dev: &Device) -> String {
        dev.state.lock().unwrap().token.clone().unwrap()
    }

    #[tokio::test]
    async fn pair_then_tunnel_then_forget() {
        let lookup = MemoryLookup::new();
        let dir = temp_dir("device");
        let dev_ep = local_endpoint(&lookup, true).await;
        let dev = Arc::new(Device::new(dev_ep.clone(), &dir, "tv".into()).unwrap());
        dev.adb_port.store(echo_server().await, Relaxed);
        tokio::spawn(dev.clone().accept_loop());
        let host_ep = local_endpoint(&lookup, false).await;

        // A made-up token, and then no token, are both refused.
        let bogus = "0".repeat(TOKEN_LEN);
        assert!(pair(&host_ep, dev_ep.id(), &bogus, "laptop").await.is_err());
        dev.new_token();
        assert!(pair(&host_ep, dev_ep.id(), &bogus, "laptop").await.is_err());

        // Untrusted, the computer can't reach adb.
        let paired = Paired {
            id: dev_ep.id(),
            port: 0,
            name: "tv".into(),
            version: FIRST_FORMAT.into(),
        };
        let remote = Remote::new(paired, dev_ep.id().into());
        let (conn, mut send, mut recv) = remote.open(&host_ep).await.unwrap();
        send.write_all(b"x").await.unwrap();
        assert!(recv.read_to_end(10).await.is_err());
        conn.closed().await;
        assert!(closed_with(&conn, CLOSE_UNTRUSTED));

        // The right token works, once.
        let t = token(&dev);
        assert_eq!(
            pair(&host_ep, dev_ep.id(), &t, "lap\ntop").await.unwrap(),
            ("tv".into(), VERSION.into())
        );
        assert!(pair(&host_ep, dev_ep.id(), &t, "laptop").await.is_err());
        assert!(dev.is_trusted(host_ep.id()));
        assert!(dev.json().contains(r#""name":"lap top""#));
        // ...and is saved.
        let saved = Device::new(dev_ep.clone(), &dir, "tv".into()).unwrap();
        assert!(saved.is_trusted(host_ep.id()));

        // Now adb goes through, over one connection however many sessions.
        let (_, mut send, mut recv) = remote.open(&host_ep).await.unwrap();
        let (conn2, mut send2, mut recv2) = remote.open(&host_ep).await.unwrap();
        for (send, recv) in [(&mut send, &mut recv), (&mut send2, &mut recv2)] {
            let payload = vec![7u8; 1 << 20];
            let (_, got) = tokio::join!(async { send.write_all(&payload).await.unwrap() }, async {
                let mut got = vec![0; payload.len()];
                recv.read_exact(&mut got).await.unwrap();
                got
            });
            assert_eq!(got, payload);
        }
        assert!(
            dev.json().contains(r#""connections":1,"sessions":2"#),
            "{}",
            dev.json()
        );
        // Each side knows the other's version from its welcome header.
        let versions = format!(r#""versions":[{}]"#, json_str(VERSION));
        assert!(dev.json().contains(&versions), "{}", dev.json());
        assert_eq!(remote.version().as_deref(), Some(VERSION));
        // Over loopback, with no relays, the path is direct.
        assert!(
            dev.json()
                .contains(r#""paths":[{"direct":true,"addr":"127.0.0.1:"#),
            "{}",
            dev.json()
        );

        // Half-close: the computer finishes, and still gets the rest back.
        send.write_all(b"bye").await.unwrap();
        send.finish().unwrap();
        assert_eq!(recv.read_to_end(10).await.unwrap(), b"bye");

        // Forgetting the computer cuts it off.
        dev.forget(host_ep.id()).unwrap();
        conn2.closed().await;
        assert!(closed_with(&conn2, CLOSE_UNTRUSTED));
        assert!(!dev.is_trusted(host_ep.id()));
        assert!(dev.json().contains(r#""peers":[]"#));
        let (conn, mut send, mut recv) = remote.open(&host_ep).await.unwrap();
        send.write_all(b"x").await.unwrap();
        assert!(recv.read_to_end(10).await.is_err());
        conn.closed().await;
        assert!(closed_with(&conn, CLOSE_UNTRUSTED));
    }

    #[tokio::test]
    async fn gen_pair_needs_trust_and_replaces_the_token() {
        let lookup = MemoryLookup::new();
        let dir = temp_dir("gen-pair");
        let dev_ep = local_endpoint(&lookup, true).await;
        let dev = Arc::new(Device::new(dev_ep.clone(), &dir, "tv".into()).unwrap());
        tokio::spawn(dev.clone().accept_loop());
        let host_ep = local_endpoint(&lookup, false).await;

        // A computer the device doesn't trust can't ask for a code.
        let err = gen_pair(&host_ep, dev_ep.id()).await.unwrap_err();
        assert!(err.to_string().contains("doesn't trust"), "{err:#}");

        // Once paired, the same computer can ask for a new code.
        dev.new_token();
        let old = token(&dev);
        pair(&host_ep, dev_ep.id(), &old, "laptop").await.unwrap();
        let fresh = gen_pair(&host_ep, dev_ep.id()).await.unwrap();
        assert_eq!(fresh.len(), TOKEN_LEN);
        assert!(fresh.bytes().all(|b| b.is_ascii_hexdigit()));
        assert_ne!(fresh, old);
        assert_eq!(token(&dev), fresh);
        // The app shows the new code, and the old one is no longer good.
        assert!(
            dev.json().contains(&format!(
                r#""text":"iroh-adb pair {} {fresh}""#,
                dev_ep.id()
            )),
            "{}",
            dev.json()
        );
        assert!(pair(&host_ep, dev_ep.id(), &old, "other").await.is_err());
        pair(&host_ep, dev_ep.id(), &fresh, "other").await.unwrap();
        assert!(dev.json().contains(r#""pair":null"#));
    }

    /// Two in-memory pipes, one each way, that deliver what's written
    /// `delay` later, at any rate: a tunnel with a round trip of twice that.
    fn slow_tunnel(
        delay: Duration,
    ) -> (
        (impl AsyncRead, impl AsyncWrite),
        (impl AsyncRead, impl AsyncWrite),
    ) {
        fn pipe(delay: Duration) -> (tokio::io::DuplexStream, tokio::io::DuplexStream) {
            let (into, mut inner_r) = tokio::io::duplex(1 << 20);
            let (mut inner_w, out) = tokio::io::duplex(1 << 20);
            let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
            tokio::spawn(async move {
                let mut buf = vec![0; 64 * 1024];
                while let Ok(n @ 1..) = inner_r.read(&mut buf).await {
                    let _ = tx.send((tokio::time::Instant::now() + delay, buf[..n].to_vec()));
                }
            });
            tokio::spawn(async move {
                while let Some((at, bytes)) = rx.recv().await {
                    tokio::time::sleep_until(at).await;
                    if inner_w.write_all(&bytes).await.is_err() {
                        return;
                    }
                }
                inner_w.shutdown().await.ok();
            });
            (into, out)
        }
        let (a_to_b, b_from_a) = pipe(delay);
        let (b_to_a, a_from_b) = pipe(delay);
        ((a_from_b, a_to_b), (b_from_a, b_to_a))
    }

    /// One end of an adb connection, as strict as adb without delayed_ack:
    /// it panics if a stream's next write arrives before it acknowledged the last.
    struct FakeAdb {
        packets: tokio::sync::mpsc::UnboundedReceiver<(Instant, adb::Packet)>,
        w: tokio::io::WriteHalf<tokio::io::DuplexStream>,
        /// When it last acknowledged a write, per stream.
        acked: HashMap<u32, Instant>,
    }

    impl FakeAdb {
        fn new(io: tokio::io::DuplexStream) -> Self {
            let (mut r, w) = tokio::io::split(io);
            let (tx, packets) = tokio::sync::mpsc::unbounded_channel();
            tokio::spawn(async move {
                while let Ok(p) = adb::read_packet(&mut r).await {
                    let _ = tx.send((Instant::now(), p));
                }
            });
            FakeAdb {
                packets,
                w,
                acked: HashMap::new(),
            }
        }

        async fn send(&mut self, cmd: u32, arg0: u32, arg1: u32, data: &[u8]) {
            adb::write_packet(&mut self.w, cmd, arg0, arg1, data)
                .await
                .unwrap();
        }

        async fn recv(&mut self) -> adb::Packet {
            let (at, p) = self.packets.recv().await.expect("a packet");
            if p.cmd == adb::A_WRTE
                && let Some(acked) = self.acked.get(&p.arg1)
            {
                assert!(at >= *acked, "a write before the last was acknowledged");
            }
            p
        }

        async fn ack(&mut self, w: &adb::Packet) {
            // Slow enough that an early write would arrive first.
            sleep(Duration::from_millis(1)).await;
            self.acked.insert(w.arg1, Instant::now());
            self.send(adb::A_OKAY, w.arg1, w.arg0, &[]).await;
        }

        /// Sends `total` bytes on a stream, a write at a time.
        async fn write_all(&mut self, local: u32, remote: u32, total: usize) {
            for i in 0..total / CHUNK {
                self.send(adb::A_WRTE, local, remote, &vec![i as u8; CHUNK])
                    .await;
                let ok = self.recv().await;
                assert_eq!((ok.cmd, ok.arg1), (adb::A_OKAY, local));
            }
        }

        /// Takes writes on a stream until its CLSE, or `limit` bytes,
        /// returning their bytes.
        async fn read_all(&mut self, limit: usize) -> Vec<u8> {
            let mut got = vec![];
            while got.len() < limit {
                let p = self.recv().await;
                match p.cmd {
                    adb::A_WRTE => {
                        got.extend_from_slice(&p.data);
                        self.ack(&p).await;
                    }
                    adb::A_CLSE => break,
                    other => panic!("unexpected {other:08x}"),
                }
            }
            got
        }
    }

    const CHUNK: usize = 256 * 1024;

    /// Whether `data` is what [`FakeAdb::write_all`] sends.
    fn as_written(data: &[u8]) -> bool {
        data.chunks(CHUNK)
            .enumerate()
            .all(|(i, c)| c.iter().all(|b| *b == i as u8))
    }

    /// adbd's side: "sink:N" takes N bytes, says how many and whether they
    /// were right, and closes the stream; "source:N" writes N bytes and closes it.
    async fn fake_adbd(io: tokio::io::DuplexStream) {
        let mut adb = FakeAdb::new(io);
        let cnxn = adb.recv().await;
        assert_eq!(cnxn.cmd, adb::A_CNXN);
        let banner = b"device::features=shell_v2";
        adb.send(adb::A_CNXN, cnxn.arg0, cnxn.arg1, banner).await;
        let mut next_id = 100;
        loop {
            let open = adb.recv().await;
            assert_eq!(open.cmd, adb::A_OPEN);
            next_id += 1;
            adb.send(adb::A_OKAY, next_id, open.arg0, &[]).await;
            let service = String::from_utf8_lossy(&open.data).into_owned();
            let service = service.trim_end_matches('\0');
            if let Some(n) = service.strip_prefix("source:") {
                adb.write_all(next_id, open.arg0, n.parse().unwrap()).await;
            } else if let Some(n) = service.strip_prefix("sink:") {
                let got = adb.read_all(n.parse().unwrap()).await;
                let reply = format!("{} {}", got.len(), as_written(&got));
                adb.send(adb::A_WRTE, next_id, open.arg0, reply.as_bytes())
                    .await;
                assert_eq!(adb.recv().await.cmd, adb::A_OKAY);
            }
            adb.send(adb::A_CLSE, next_id, open.arg0, &[]).await;
            assert_eq!(adb.recv().await.cmd, adb::A_CLSE);
        }
    }

    /// Through a tunnel with a 100ms round trip, one adb stream moves 16 MB
    /// each way in well under the 6.4s that 64 round trips of 256 KB take.
    #[tokio::test]
    async fn proxies_fill_a_slow_tunnel() {
        timeout(Duration::from_secs(30), fill_a_slow_tunnel())
            .await
            .expect("finished");
    }

    async fn fill_a_slow_tunnel() {
        let ((host_r, host_w), (dev_r, dev_w)) = slow_tunnel(Duration::from_millis(50));
        let (server, host_end) = tokio::io::duplex(1 << 20);
        let (adbd, dev_end) = tokio::io::duplex(1 << 20);
        let (hr, hw) = tokio::io::split(host_end);
        let (dr, dw) = tokio::io::split(dev_end);
        tokio::spawn(splice(hr, hw, host_r, host_w));
        tokio::spawn(splice(dr, dw, dev_r, dev_w));
        tokio::spawn(fake_adbd(adbd));

        let mut adb = FakeAdb::new(server);
        adb.send(
            adb::A_CNXN,
            0x0100_0001,
            1 << 20,
            b"host::features=shell_v2\0",
        )
        .await;
        assert_eq!(adb.recv().await.cmd, adb::A_CNXN);
        const TOTAL: usize = 16 << 20;

        // Push: the adb server writes.
        let start = Instant::now();
        let sink = format!("sink:{TOTAL}\0");
        adb.send(adb::A_OPEN, 1, 0, sink.as_bytes()).await;
        let ready = adb.recv().await;
        assert_eq!((ready.cmd, ready.arg1), (adb::A_OKAY, 1));
        adb.write_all(1, ready.arg0, TOTAL).await;
        let reply = adb.read_all(usize::MAX).await;
        assert_eq!(reply, format!("{TOTAL} true").as_bytes(), "adbd got it all");
        adb.send(adb::A_CLSE, 1, ready.arg0, &[]).await;
        let push = start.elapsed();

        // Pull: adbd writes.
        let start = Instant::now();
        adb.send(adb::A_OPEN, 2, 0, format!("source:{TOTAL}\0").as_bytes())
            .await;
        let ready = adb.recv().await;
        assert_eq!(ready.cmd, adb::A_OKAY);
        let got = adb.read_all(usize::MAX).await;
        adb.send(adb::A_CLSE, 2, ready.arg0, &[]).await;
        let pull = start.elapsed();
        assert_eq!(got.len(), TOTAL);
        assert!(as_written(&got));

        eprintln!("16 MB at a 100ms round trip: push {push:?}, pull {pull:?}");
        assert!(push < Duration::from_secs(2), "push took {push:?}");
        assert!(pull < Duration::from_secs(2), "pull took {pull:?}");
    }

    /// A new computer speaks the old protocols to devices that only have them,
    /// and knows them for the versions that did. The newest, with its welcome
    /// headers, is in `pair_then_tunnel_then_forget`.
    #[tokio::test]
    async fn dials_old_devices_in_their_protocol() {
        let lookup = MemoryLookup::new();
        let host = local_endpoint(&lookup, false).await;
        for (alpn, version) in [(ALPN_3, "v0.4.0"), (ALPN_2, "v0.3.0")] {
            let old = local_endpoint(&lookup, false).await;
            old.set_alpns(vec![alpn.to_vec()]);
            let accept = async {
                let conn = old.accept().await.unwrap().await.unwrap();
                conn.alpn().to_vec()
            };
            let (dialed, accepted) = tokio::join!(dial(&host, old.id()), accept);
            let (conn, said) = dialed.unwrap();
            assert_eq!((conn.alpn(), said.as_str()), (alpn, version));
            assert_eq!(accepted, alpn);
        }
    }

    #[test]
    fn qr_code_in_json() {
        let id = SecretKey::generate().public();
        let text = format!("iroh-adb pair {id} {}", "a".repeat(TOKEN_LEN));
        let code = qrcode::QrCode::with_error_correction_level(&text, qrcode::EcLevel::M).unwrap();
        assert!(
            code.width() <= 45,
            "{} modules is hard to photograph",
            code.width()
        );
    }

    #[test]
    fn welcome_headers_are_read() {
        let fields =
            json_strings(r#" { "n": 1, "x": {"y": [1, "}"]}, "version" : "v1\"\u00e9" } "#);
        assert_eq!(fields.unwrap()["version"], "v1\"é");
        assert!(json_strings("[]").is_none());
        assert!(json_strings(r#"{"a":"b""#).is_none());
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let mine = welcome();
        assert_eq!(
            u32::from_be_bytes(mine[..4].try_into().unwrap()) as usize,
            mine.len() - 4
        );
        assert_eq!(rt.block_on(read_welcome(&mut &mine[..])).unwrap(), VERSION);
        let huge = (MAX_WELCOME as u32 + 1).to_be_bytes();
        assert!(rt.block_on(read_welcome(&mut &huge[..])).is_err());
    }

    #[test]
    fn devices_file_round_trips() {
        let path = temp_dir("devices").join("devices");
        let devices = vec![
            Paired {
                id: SecretKey::generate().public(),
                port: 5600,
                name: "Living room".into(),
                version: "v0.4.0-3-gabc1234-dirty".into(),
            },
            Paired {
                id: SecretKey::generate().public(),
                port: 5601,
                name: String::new(),
                version: FIRST_FORMAT.into(),
            },
        ];
        write_devices(&path, &devices).unwrap();
        assert_eq!(read_devices(&path).unwrap(), devices);
    }

    #[test]
    fn config_migrates_once() {
        let dir = temp_dir("migrate");
        let (a, b) = (
            SecretKey::generate().public(),
            SecretKey::generate().public(),
        );
        // As v0.3.0 and v0.4.0 wrote it, with no version file.
        fs::write(
            dir.join("devices"),
            format!("{a} 5600 Living room\n{b} 5601\n"),
        )
        .unwrap();
        migrate(&dir).unwrap();
        let current = MIGRATIONS.last().unwrap().0;
        assert_eq!(
            fs::read_to_string(dir.join(VERSION_FILE)).unwrap(),
            format!("{current}\n")
        );
        let want = format!("{a} 5600 v0.3.0 Living room\n{b} 5601 v0.3.0 \n");
        assert_eq!(fs::read_to_string(dir.join("devices")).unwrap(), want);
        let devices = read_devices(&dir.join("devices")).unwrap();
        assert_eq!(
            (devices[0].name.as_str(), devices[0].version.as_str()),
            ("Living room", "v0.3.0")
        );
        assert_eq!(devices[1].name, "");
        // Up to date, it's left alone.
        migrate(&dir).unwrap();
        assert_eq!(fs::read_to_string(dir.join("devices")).unwrap(), want);

        // A newer iroh-adb's files, or a version file that isn't one, stop it.
        fs::write(dir.join(VERSION_FILE), "v99.0.0\n").unwrap();
        assert!(migrate(&dir).is_err());
        fs::write(dir.join(VERSION_FILE), "latest\n").unwrap();
        assert!(migrate(&dir).is_err());

        // A new install, with no devices yet, just gets the version file.
        let fresh = temp_dir("fresh");
        migrate(&fresh).unwrap();
        assert!(!fresh.join("devices").exists());
        assert!(fresh.join(VERSION_FILE).exists());
    }

    #[test]
    fn names_make_host_names() {
        assert_eq!(host_label("Living Room TV"), "living-room-tv");
        assert_eq!(host_label("krikit"), "krikit");
        assert_eq!(host_label("  Pixel 9 (Pro) "), "pixel-9-pro");
        assert_eq!(host_label("Télé"), "t-l");
        assert_eq!(host_label("…"), "");
        assert!(serial("…", 5600) == "127.0.0.1:5600");
    }

    #[test]
    fn names_are_one_safe_line() {
        assert_eq!(clean_name(b" a\nb\"c\x00 "), "a b\"c");
        assert_eq!(clean_name(&[b'x'; 100]).len(), MAX_NAME);
        assert_eq!(json_str("a\"b\\c\n"), r#""a\"b\\c\u000a""#);
    }

    fn url(s: &str) -> RelayUrl {
        s.parse().unwrap()
    }

    #[test]
    fn env_file_reads_key_value_lines() {
        let path = temp_dir("env").join(RELAY_FILE);
        assert!(read_env_file(&path).unwrap().is_empty());
        fs::write(
            &path,
            "# relays\n\nIROH_RELAY_URL = https://a.example.com\nexport B=\"x y\"\nC='z'\nD=\n",
        )
        .unwrap();
        let vars = read_env_file(&path).unwrap();
        assert_eq!(vars["IROH_RELAY_URL"], "https://a.example.com");
        assert_eq!(vars["B"], "x y");
        assert_eq!(vars["C"], "z");
        assert_eq!(vars["D"], "");
        fs::write(&path, "not a setting\n").unwrap();
        assert!(read_env_file(&path).is_err());
    }

    #[test]
    fn relay_urls_are_comma_separated() {
        let urls = relay_urls("https://a.example.com, ,https://b.example.com", "x").unwrap();
        assert_eq!(
            urls,
            [url("https://a.example.com"), url("https://b.example.com")]
        );
        let err = relay_urls("not a url", "IROH_RELAY_URL in f").unwrap_err();
        assert!(format!("{err:#}").contains("IROH_RELAY_URL in f"));
    }

    #[test]
    fn relay_file_sets_relays_and_token() {
        let dir = temp_dir("relay");
        let path = dir.join(RELAY_FILE);
        // The test's environment could set these, and would win.
        if std::env::var_os("IROH_RELAY_URL").is_some() {
            return;
        }
        assert!(relay_map(&path).unwrap().is_none());
        fs::write(&path, "IROH_RELAY_URL=\n").unwrap();
        assert!(relay_map(&path).unwrap().is_none());
        fs::write(
            &path,
            "IROH_RELAY_URL=https://a.example.com\nIROH_RELAY_ACCESS_TOKEN=secret\n",
        )
        .unwrap();
        let map = relay_map(&path).unwrap().unwrap();
        assert_eq!(map.len(), 1);
        let relay = map.get(&url("https://a.example.com")).unwrap();
        if std::env::var_os("IROH_RELAY_ACCESS_TOKEN").is_none() {
            assert_eq!(relay.auth_token.as_deref(), Some("secret"));
        }
        fs::write(&path, "IROH_RELAY_URL=nope\n").unwrap();
        let err = relay_map(&path).unwrap_err();
        assert!(format!("{err:#}").contains(&path.display().to_string()));
    }

    #[test]
    fn no_token_leaves_relays_unauthenticated() {
        assert!(custom_relay_map(&[], Some("secret")).is_none());
        let a = url("https://a.example.com");
        let map = custom_relay_map(std::slice::from_ref(&a), None).unwrap();
        assert_eq!(map.get(&a).unwrap().auth_token, None);
    }

    #[test]
    fn keys_persist() {
        let dir = temp_dir("key");
        let key = load_key(&dir).unwrap();
        assert_eq!(load_key(&dir).unwrap().public(), key.public());
        fs::write(dir.join("key"), b"short").unwrap();
        assert!(load_key(&dir).is_err());
    }
}

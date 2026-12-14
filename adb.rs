//! adb's own protocols, as far as the tunnel needs them: its packets, parsed
//! without IO, and [`Proxy`], which acknowledges writes at each end of the
//! tunnel so a stream isn't held to one packet per round trip (see
//! "Acknowledging writes locally" below); and turning on adb's TCP port from
//! the device itself, without root, so it survives reboots.
//!
//! `adb tcpip 5555` asks adbd to listen on port 5555, until the next reboot.
//! Wireless debugging (Android 11+) lets any client whose key is paired with
//! the device ask that, over TLS on a random port. So the tunnel pairs its own
//! key once, with the code from "Pair device with pairing code", and after
//! every boot connects to Wireless debugging and asks for port 5555.
//!
//! That takes three of adb's protocols, implemented here as far as needed:
//!
//! - Pairing: TLS, then SPAKE2 keyed by the code and the TLS session, then an
//!   exchange of public keys encrypted with the result.
//!   (AOSP packages/modules/adb/pairing_connection, pairing_auth.)
//! - adb's packets: a 24 byte header, then data. The client says CNXN,
//!   Wireless debugging answers STLS, and both switch to TLS, in which the
//!   device checks the client's certificate against its paired keys.
//! - adb's form of an RSA public key, which pairing hands over.
//!
//! Ports: adbd's Wireless debugging and pairing ports are random. Android may
//! not let apps read the property with the first, and doesn't publish the
//! second other than by mDNS, so both are found by trying the ports on
//! 127.0.0.1 in the range the kernel picks them from.

use std::{
    collections::{HashMap, VecDeque},
    fs,
    future::Future,
    io::{self, Write as _},
    net::{IpAddr, Ipv4Addr},
    path::Path,
    sync::Arc,
    time::Duration,
};

use anyhow::{Context as _, bail};
use curve25519_dalek::{
    constants::ED25519_BASEPOINT_POINT,
    edwards::{CompressedEdwardsY, EdwardsPoint},
    scalar::Scalar,
};
use ring::{
    aead, digest, hkdf,
    rand::{SecureRandom as _, SystemRandom},
};
use rsa::{
    RsaPrivateKey,
    pkcs8::{DecodePrivateKey as _, EncodePrivateKey as _},
    traits::PublicKeyParts as _,
};
use rustls::{
    ClientConfig, DigitallySignedStruct, SignatureScheme,
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    crypto::CryptoProvider,
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _},
    net::TcpStream,
    task::JoinSet,
    time::{sleep, timeout},
};
use tokio_rustls::{TlsConnector, client::TlsStream};

/// The port to turn on, as `adb tcpip` does by default.
pub const TCP_PORT: u16 = 5555;
const KEY_FILE: &str = "adbkey";
/// How this device's key is listed under Wireless debugging's paired devices.
const KEY_NAME: &str = "iroh-adb";

/// The ports adbd may listen on without TLS, most likely first: the one set
/// by `adb tcpip` or the device's settings, then the usual 5555.
pub fn plain_ports() -> Vec<u16> {
    let mut ports = vec![];
    ports.extend(getprop("service.adb.tcp.port"));
    ports.extend(getprop("persist.adb.tcp.port"));
    ports.push(TCP_PORT);
    ports
}

fn getprop(name: &str) -> Option<u16> {
    let out = std::process::Command::new("/system/bin/getprop")
        .arg(name)
        .output()
        .ok()?;
    String::from_utf8_lossy(&out.stdout)
        .trim()
        .parse()
        .ok()
        .filter(|p| *p > 0)
}

/// Whether this device has paired its own key with Wireless debugging.
pub fn is_paired(dir: &Path) -> bool {
    dir.join(KEY_FILE).exists()
}

/// Pairs this device's key with Wireless debugging, using the code shown by
/// "Pair device with pairing code", which has to stay on screen meanwhile.
pub async fn pair(dir: &Path, code: &str) -> anyhow::Result<()> {
    let key = match Key::load(dir)? {
        Some(key) => key,
        // A 2048 bit RSA key takes a moment to make, on a TV's CPU.
        None => tokio::task::spawn_blocking(Key::generate).await??,
    };
    let tls = key.tls()?;
    // The pairing port is the one that speaks TLS straight away. Each port
    // gets one connection, so the pairing server only ever sees a handshake.
    let found = scan(move |_, tcp| {
        let tls = tls.clone();
        async move {
            timeout(Duration::from_secs(3), tls.connect(localhost(), tcp))
                .await
                .ok()?
                .ok()
        }
    })
    .await;
    if found.is_empty() {
        bail!("no pairing port found: is \"Pair device with pairing code\" still on screen?");
    }
    let mut error = None;
    for (port, stream) in found {
        match pair_over(stream, &key, code).await {
            Ok(()) => {
                key.save(dir)?;
                return Ok(());
            }
            Err(e) => error = Some(e.context(format!("pairing on port {port}"))),
        }
    }
    Err(error.unwrap())
}

/// Asks adbd, through Wireless debugging, to listen on [`TCP_PORT`], and
/// waits until it does.
pub async fn enable_tcpip(dir: &Path) -> anyhow::Result<()> {
    let key = Key::load(dir)?.context("this device isn't paired with Wireless debugging")?;
    let tls = key.tls()?;

    // Android may tell us the port; else find the port that asks for TLS.
    let mut tcp = None;
    if let Some(port) = getprop("service.adb.tls.port")
        && let Ok(Ok(stream)) = timeout(Duration::from_secs(1), connect(port)).await
    {
        tcp = start_tls(stream).await;
    }
    if tcp.is_none() {
        tcp = scan(|_, stream| start_tls(stream))
            .await
            .into_iter()
            .next()
            .map(|(_, s)| s);
    }
    let tcp = tcp.context("Wireless debugging isn't on")?;

    let mut adb = timeout(Duration::from_secs(5), tls.connect(localhost(), tcp))
        .await
        .context("timed out")?
        .context("Wireless debugging refused this device's key; pair it again")?;
    let banner = timeout(Duration::from_secs(5), read_packet(&mut adb)).await??;
    if banner.cmd != A_CNXN {
        bail!("adbd sent {:08x} instead of CNXN", banner.cmd);
    }

    let service = format!("tcpip:{TCP_PORT}\0");
    write_packet(&mut adb, A_OPEN, 1, 0, service.as_bytes()).await?;
    let mut reply = Vec::new();
    let res = timeout(Duration::from_secs(10), async {
        loop {
            // adbd restarts to apply it, so it may hang up before closing the stream.
            let Ok(p) = read_packet(&mut adb).await else {
                return;
            };
            match p.cmd {
                A_WRTE => {
                    reply.extend_from_slice(&p.data);
                    write_packet(&mut adb, A_OKAY, 1, p.arg0, &[]).await.ok();
                }
                A_CLSE => return,
                _ => {}
            }
        }
    })
    .await;
    if res.is_err() {
        bail!(
            "adbd didn't answer tcpip: {}",
            String::from_utf8_lossy(&reply).trim()
        );
    }

    for _ in 0..20 {
        if connect(TCP_PORT).await.is_ok() {
            return Ok(());
        }
        sleep(Duration::from_millis(500)).await;
    }
    bail!(
        "adbd said {:?}, but isn't listening on {TCP_PORT}",
        String::from_utf8_lossy(&reply).trim()
    )
}

fn localhost() -> ServerName<'static> {
    // An IP address, so no name goes in the TLS hello.
    ServerName::IpAddress(IpAddr::V4(Ipv4Addr::LOCALHOST).into())
}

async fn connect(port: u16) -> io::Result<TcpStream> {
    TcpStream::connect((Ipv4Addr::LOCALHOST, port)).await
}

/// Tries every port in the kernel's range for random ports, giving `probe`
/// a connection to each one that's open, and returns what it found.
async fn scan<T, F, Fut>(probe: F) -> Vec<(u16, T)>
where
    F: Fn(u16, TcpStream) -> Fut + Clone + Send + 'static,
    Fut: Future<Output = Option<T>> + Send,
    T: Send + 'static,
{
    let (low, high) = fs::read_to_string("/proc/sys/net/ipv4/ip_local_port_range")
        .ok()
        .and_then(|s| {
            let mut it = s.split_whitespace().map(|p| p.parse::<u16>().ok());
            Some((it.next()??, it.next()??))
        })
        .unwrap_or((32768, 60999));
    let mut tasks = JoinSet::new();
    let mut found = vec![];
    for port in low..=high {
        // Connections to closed ports on 127.0.0.1 fail at once, so this
        // takes a second or two.
        while tasks.len() >= 256 {
            if let Some(Ok(Some(f))) = tasks.join_next().await {
                found.push(f);
            }
        }
        let probe = probe.clone();
        tasks.spawn(async move {
            let tcp = timeout(Duration::from_millis(500), connect(port))
                .await
                .ok()?
                .ok()?;
            Some((port, probe(port, tcp).await?))
        });
    }
    while let Some(res) = tasks.join_next().await {
        if let Ok(Some(f)) = res {
            found.push(f);
        }
    }
    found.sort_by_key(|(port, _)| *port);
    found
}

// ---------------------------------------------------------------------------
// adb packets
//
// A packet is a header of six little-endian words, then `len` bytes of data:
//
//     cmd, arg0, arg1, len, check (the bytes of data summed), magic (!cmd)
//
// (AOSP packages/modules/adb/protocol.txt.) [`Decoder`] parses them without
// doing any IO: bytes go in as they arrive, whole packets come out.

pub const A_CNXN: u32 = 0x4e58_4e43;
pub const A_OPEN: u32 = 0x4e45_504f;
pub const A_OKAY: u32 = 0x5941_4b4f;
pub const A_CLSE: u32 = 0x4553_4c43;
pub const A_WRTE: u32 = 0x4554_5257;
pub const A_STLS: u32 = 0x534c_5453;
const A_VERSION: u32 = 0x0100_0001;
const A_STLS_VERSION: u32 = 0x0100_0000;
/// The most data adb puts in a packet.
pub const MAX_PAYLOAD: u32 = 1024 * 1024;
pub const HEADER_LEN: usize = 24;

/// A packet's header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Header {
    pub cmd: u32,
    pub arg0: u32,
    pub arg1: u32,
    pub len: u32,
    /// The sum of the data's bytes. adb stopped checking it in version
    /// 0x01000001, and some senders leave it 0, so it's kept as sent.
    pub check: u32,
}

impl Header {
    pub fn decode(b: &[u8; HEADER_LEN], max_payload: u32) -> Result<Header, DecodeError> {
        let word = |i: usize| u32::from_le_bytes(b[i * 4..i * 4 + 4].try_into().unwrap());
        let h = Header {
            cmd: word(0),
            arg0: word(1),
            arg1: word(2),
            len: word(3),
            check: word(4),
        };
        if word(5) != !h.cmd {
            return Err(DecodeError::BadMagic(h.cmd));
        }
        if h.len > max_payload {
            return Err(DecodeError::TooLong(h.len));
        }
        Ok(h)
    }

    pub fn encode(&self) -> [u8; HEADER_LEN] {
        let mut b = [0; HEADER_LEN];
        let words = [
            self.cmd, self.arg0, self.arg1, self.len, self.check, !self.cmd,
        ];
        for (i, w) in words.iter().enumerate() {
            b[i * 4..i * 4 + 4].copy_from_slice(&w.to_le_bytes());
        }
        b
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Packet {
    pub cmd: u32,
    pub arg0: u32,
    pub arg1: u32,
    pub check: u32,
    pub data: Vec<u8>,
}

impl Packet {
    pub fn new(cmd: u32, arg0: u32, arg1: u32, data: Vec<u8>) -> Self {
        let check = data.iter().fold(0u32, |s, b| s.wrapping_add(*b as u32));
        Packet {
            cmd,
            arg0,
            arg1,
            check,
            data,
        }
    }

    pub fn header(&self) -> Header {
        Header {
            cmd: self.cmd,
            arg0: self.arg0,
            arg1: self.arg1,
            len: self.data.len() as u32,
            check: self.check,
        }
    }

    /// Appends the packet, as sent, to `out`.
    pub fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.header().encode());
        out.extend_from_slice(&self.data);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecodeError {
    /// The magic word isn't the command's complement: not an adb packet.
    BadMagic(u32),
    /// More data than any adb sends.
    TooLong(u32),
}

impl std::fmt::Display for DecodeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            DecodeError::BadMagic(cmd) => write!(f, "not an adb packet (command {cmd:08x})"),
            DecodeError::TooLong(len) => write!(f, "adb packet of {len} bytes is too long"),
        }
    }
}

impl std::error::Error for DecodeError {}

/// Where the decoder is in the stream.
#[derive(Clone, Copy, Debug)]
enum DecodeState {
    /// Between packets, waiting for a header.
    Header,
    /// Past this header, waiting for its data.
    Data(Header),
}

/// An incremental parser for a stream of adb packets, with no IO of its
/// own: [`feed`](Decoder::feed) it bytes as they arrive, and take whole
/// packets out with [`decode`](Decoder::decode).
pub struct Decoder {
    state: DecodeState,
    buf: Vec<u8>,
    /// How much of `buf` has been parsed.
    pos: usize,
    max_payload: u32,
}

impl Decoder {
    pub fn new(max_payload: u32) -> Self {
        Decoder {
            state: DecodeState::Header,
            buf: Vec::new(),
            pos: 0,
            max_payload,
        }
    }

    pub fn feed(&mut self, bytes: &[u8]) {
        // Drop what's parsed once it's most of the buffer, so each byte is
        // moved a bounded number of times.
        if self.pos > 0 && self.pos >= self.buf.len() / 2 {
            self.buf.drain(..self.pos);
            self.pos = 0;
        }
        self.buf.extend_from_slice(bytes);
    }

    /// The next whole packet, or `None` until more bytes are fed. After an
    /// error the decoder stays where it was, at the bad header.
    pub fn decode(&mut self) -> Result<Option<Packet>, DecodeError> {
        loop {
            let avail = &self.buf[self.pos..];
            match self.state {
                DecodeState::Header => {
                    let Some(bytes) = avail.first_chunk::<HEADER_LEN>() else {
                        return Ok(None);
                    };
                    let header = Header::decode(bytes, self.max_payload)?;
                    self.pos += HEADER_LEN;
                    self.state = DecodeState::Data(header);
                }
                DecodeState::Data(h) => {
                    let Some(data) = avail.get(..h.len as usize) else {
                        return Ok(None);
                    };
                    let packet = Packet {
                        cmd: h.cmd,
                        arg0: h.arg0,
                        arg1: h.arg1,
                        check: h.check,
                        data: data.to_vec(),
                    };
                    self.pos += h.len as usize;
                    self.state = DecodeState::Header;
                    return Ok(Some(packet));
                }
            }
        }
    }

    /// The bytes fed but not yet returned as a packet, from the start of the
    /// packet under way, so the stream can be handed to something else.
    pub fn take_rest(&mut self) -> Vec<u8> {
        let mut start = self.pos;
        if let DecodeState::Data(_) = self.state {
            start -= HEADER_LEN;
        }
        let rest = self.buf[start..].to_vec();
        *self = Decoder::new(self.max_payload);
        rest
    }
}

pub(crate) async fn write_packet(
    w: &mut (impl AsyncWrite + Unpin),
    cmd: u32,
    arg0: u32,
    arg1: u32,
    data: &[u8],
) -> io::Result<()> {
    let mut buf = Vec::with_capacity(HEADER_LEN + data.len());
    Packet::new(cmd, arg0, arg1, data.to_vec()).encode(&mut buf);
    w.write_all(&buf).await?;
    w.flush().await
}

/// Reads exactly one packet, and nothing past it.
pub(crate) async fn read_packet(r: &mut (impl AsyncRead + Unpin)) -> io::Result<Packet> {
    let mut h = [0; HEADER_LEN];
    r.read_exact(&mut h).await?;
    let h = Header::decode(&h, MAX_PAYLOAD)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    let mut data = vec![0; h.len as usize];
    r.read_exact(&mut data).await?;
    Ok(Packet {
        cmd: h.cmd,
        arg0: h.arg0,
        arg1: h.arg1,
        check: h.check,
        data,
    })
}

// ---------------------------------------------------------------------------
// Acknowledging writes locally
//
// Without the delayed_ack feature, which few devices have, each adb stream
// sends a WRTE and waits for the other end's OKAY before sending the next,
// so a stream moves one packet per round trip. Over a tunnel with a long
// round trip, that, and not the tunnel, limits push, pull, and installs.
//
// So both ends of the tunnel run a [`Proxy`] between adb and the tunnel. One
// end answers its adb's WRTE with an OKAY at once, and sends the WRTE on.
// The other end hands WRTEs to its adb one at a time, as adb expects, and
// sends adb's real OKAYs back, where they tell the first end the data is
// through. Up to [`Proxy`]'s window of data per stream can be on its way.
//
//     adb server ⇄ Proxy ⇄ tunnel ⇄ Proxy ⇄ adbd
//
// Either end does either job, for the data its adb sends and receives.

/// One adb stream, as a [`Proxy`] sees it, by its local adb's id for it.
#[derive(Default)]
struct Stream {
    /// The far adb's id for the stream, from its writes.
    far_id: u32,
    /// The lengths of writes sent on, that the far adb hasn't acknowledged.
    unconfirmed: VecDeque<usize>,
    in_flight: usize,
    /// Writes the local adb is waiting for an OKAY for, held back while the
    /// window is full.
    owed: usize,
    /// Writes (and then perhaps the CLSE) for the local adb, after the one
    /// it has.
    pending: VecDeque<Packet>,
    /// The local adb has a write it hasn't acknowledged yet.
    delivering: bool,
    /// The far adb closed it; it's forgotten once `pending` is delivered.
    far_closed: bool,
    /// The local adb closed it; it's forgotten once the far adb has
    /// acknowledged what's in flight, so its OKAYs don't reach the local adb.
    local_closed: bool,
}

/// What both adbs' CNXN said about acknowledging writes.
#[derive(Clone, Copy, PartialEq, Debug)]
enum Mode {
    /// Before both CNXNs: everything is passed on as it is.
    Undecided {
        local: Option<bool>,
        far: Option<bool>,
    },
    /// The proxy acknowledges writes.
    Acking,
    /// Both have delayed_ack, and do it themselves, so the bytes are passed
    /// on as they are.
    Raw,
}

/// One direction of the connection: the bytes from the local adb, or from
/// the tunnel.
struct Direction {
    decoder: Decoder,
    /// Not parsed any more: after STLS, or when it didn't start like adb.
    raw: bool,
    /// A packet has been parsed, so a bad one is an error, not another protocol.
    started: bool,
}

impl Direction {
    fn new() -> Self {
        Direction {
            decoder: Decoder::new(PROXY_MAX_PAYLOAD),
            raw: false,
            started: false,
        }
    }
}

/// adb's limit, with room for a future one, as a bigger packet is passed on
/// fine.
const PROXY_MAX_PAYLOAD: u32 = 16 * MAX_PAYLOAD;

/// Bytes waiting to be written, from the front.
#[derive(Default)]
pub struct Outbox {
    buf: Vec<u8>,
    pos: usize,
}

impl Outbox {
    pub fn as_slice(&self) -> &[u8] {
        &self.buf[self.pos..]
    }

    pub fn len(&self) -> usize {
        self.buf.len() - self.pos
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Takes `n` written bytes off the front.
    pub fn consume(&mut self, n: usize) {
        self.pos += n;
        if self.pos == self.buf.len() {
            self.buf.clear();
            self.pos = 0;
        }
    }

    fn extend(&mut self, bytes: &[u8]) {
        if self.pos > 0 && self.pos >= self.buf.len() / 2 {
            self.buf.drain(..self.pos);
            self.pos = 0;
        }
        self.buf.extend_from_slice(bytes);
    }

    fn push(&mut self, p: &Packet) {
        self.extend(&p.header().encode());
        self.extend(&p.data);
    }
}

/// The adb protocol between a local adb (adbd on the device, the adb server
/// on the computer) and the tunnel, acknowledging the local adb's writes
/// itself. It does no IO: bytes read from either side go in with
/// [`recv_local`](Proxy::recv_local) and [`recv_tunnel`](Proxy::recv_tunnel),
/// and what to write to each comes out in [`to_local`](Proxy::to_local) and
/// [`to_tunnel`](Proxy::to_tunnel).
///
/// It only changes anything once both adbs have said CNXN without
/// delayed_ack. A stream that starts with something other than adb's
/// packets, or switches to TLS, is passed on as it is from then on; both ends
/// of the tunnel see the same bytes, so they agree on that.
pub struct Proxy {
    local: Direction,
    tunnel: Direction,
    pub to_local: Outbox,
    pub to_tunnel: Outbox,
    mode: Mode,
    streams: HashMap<u32, Stream>,
    /// How much of a stream's data may be acknowledged before the far adb has it.
    window: usize,
}

impl Proxy {
    pub fn new(window: usize) -> Self {
        Proxy {
            local: Direction::new(),
            tunnel: Direction::new(),
            to_local: Outbox::default(),
            to_tunnel: Outbox::default(),
            mode: Mode::Undecided {
                local: None,
                far: None,
            },
            streams: HashMap::new(),
            window,
        }
    }

    pub fn recv_local(&mut self, bytes: &[u8]) -> Result<(), DecodeError> {
        self.receive(true, bytes)
    }

    pub fn recv_tunnel(&mut self, bytes: &[u8]) -> Result<(), DecodeError> {
        self.receive(false, bytes)
    }

    /// Whether every write from the tunnel is with the local adb, so the
    /// connection to it may be closed once [`to_local`](Proxy::to_local) is written.
    pub fn delivered(&self) -> bool {
        self.streams.values().all(|s| s.pending.is_empty())
    }

    fn receive(&mut self, from_local: bool, bytes: &[u8]) -> Result<(), DecodeError> {
        let (dir, out) = if from_local {
            (&mut self.local, &mut self.to_tunnel)
        } else {
            (&mut self.tunnel, &mut self.to_local)
        };
        if dir.raw {
            out.extend(bytes);
            return Ok(());
        }
        dir.decoder.feed(bytes);
        loop {
            let dir = if from_local {
                &mut self.local
            } else {
                &mut self.tunnel
            };
            let packet = match dir.decoder.decode() {
                Ok(Some(p)) => p,
                Ok(None) => return Ok(()),
                Err(e) if dir.started => return Err(e),
                // Not adb: pass it on as it is.
                Err(_) => {
                    self.raw(from_local);
                    return Ok(());
                }
            };
            dir.started = true;
            let stls = packet.cmd == A_STLS;
            if from_local {
                self.local_packet(packet);
            } else {
                self.tunnel_packet(packet);
            }
            // What follows STLS is TLS, which only the adbs can read.
            if stls {
                self.raw(from_local);
                return Ok(());
            }
        }
    }

    /// Passes the rest of a direction on as it is.
    fn raw(&mut self, from_local: bool) {
        let (dir, out) = if from_local {
            (&mut self.local, &mut self.to_tunnel)
        } else {
            (&mut self.tunnel, &mut self.to_local)
        };
        dir.raw = true;
        out.extend(&dir.decoder.take_rest());
    }

    fn cnxn(&mut self, from_local: bool, p: &Packet) {
        let Mode::Undecided { mut local, mut far } = self.mode else {
            return;
        };
        let delayed_ack = has_feature(&p.data, "delayed_ack");
        if from_local {
            local = Some(delayed_ack);
        } else {
            far = Some(delayed_ack);
        }
        self.mode = match (local, far) {
            (Some(true), Some(true)) => {
                self.raw(true);
                self.raw(false);
                Mode::Raw
            }
            (Some(_), Some(_)) => Mode::Acking,
            _ => Mode::Undecided { local, far },
        };
    }

    /// A packet from the local adb.
    fn local_packet(&mut self, p: Packet) {
        if p.cmd == A_CNXN {
            self.to_tunnel.push(&p);
            return self.cnxn(true, &p);
        }
        if self.mode != Mode::Acking {
            return self.to_tunnel.push(&p);
        }
        // arg0 is the local adb's id for the stream.
        let id = p.arg0;
        match p.cmd {
            // Its own stream, or its OKAY to one the far adb opened.
            A_OPEN => {
                self.streams.entry(id).or_default();
            }
            A_OKAY => {
                let s = self.streams.entry(id).or_default();
                if s.delivering {
                    s.delivering = false;
                    // The real OKAY goes on, to free the far end's window,
                    // and the next write for it comes off the queue.
                    self.to_tunnel.push(&p);
                    return self.deliver(id);
                }
            }
            A_WRTE => {
                let window = self.window;
                let Some(s) = self.streams.get_mut(&id).filter(|s| !s.local_closed) else {
                    return self.to_tunnel.push(&p);
                };
                s.far_id = p.arg1;
                s.unconfirmed.push_back(p.data.len());
                s.in_flight += p.data.len();
                self.to_tunnel.push(&p);
                if s.in_flight <= window || s.unconfirmed.len() == 1 {
                    self.to_local.push(&Packet::new(A_OKAY, p.arg1, id, vec![]));
                } else {
                    s.owed += 1;
                }
                return;
            }
            // It's done with the stream: what's queued for it can go.
            A_CLSE => {
                if let Some(s) = self.streams.get_mut(&id) {
                    s.pending.clear();
                    s.delivering = false;
                    s.owed = 0;
                    s.local_closed = true;
                    if s.unconfirmed.is_empty() {
                        self.streams.remove(&id);
                    }
                }
            }
            _ => {}
        }
        self.to_tunnel.push(&p);
    }

    /// A packet from the tunnel.
    fn tunnel_packet(&mut self, p: Packet) {
        if p.cmd == A_CNXN {
            self.to_local.push(&p);
            return self.cnxn(false, &p);
        }
        if self.mode != Mode::Acking {
            return self.to_local.push(&p);
        }
        // arg1 is the local adb's id for the stream.
        let id = p.arg1;
        let Some(s) = self.streams.get_mut(&id) else {
            // A stream it isn't tracking: an OPEN, or stragglers after a CLSE.
            return self.to_local.push(&p);
        };
        match p.cmd {
            // Written before the far adb heard the local one closed it.
            A_WRTE if s.local_closed => {}
            A_WRTE => {
                s.pending.push_back(p);
                if !s.delivering {
                    self.deliver(id);
                }
            }
            // The far adb has a write this end acknowledged already.
            A_OKAY if !s.unconfirmed.is_empty() => {
                let len = s.unconfirmed.pop_front().unwrap();
                s.in_flight -= len;
                if s.local_closed && s.unconfirmed.is_empty() {
                    self.streams.remove(&id);
                } else if s.owed > 0 && s.in_flight <= self.window {
                    s.owed -= 1;
                    let ok = Packet::new(A_OKAY, s.far_id, id, vec![]);
                    self.to_local.push(&ok);
                }
            }
            A_CLSE if s.local_closed => {
                self.streams.remove(&id);
                self.to_local.push(&p);
            }
            // Its writes won't be acknowledged now. Its CLSE goes after
            // whatever writes the local adb hasn't had yet.
            A_CLSE => {
                s.unconfirmed.clear();
                s.in_flight = 0;
                s.owed = 0;
                s.far_closed = true;
                s.pending.push_back(p);
                if !s.delivering {
                    self.deliver(id);
                }
            }
            _ => self.to_local.push(&p),
        }
    }

    /// Hands the local adb the next write queued for stream `id`, if it has
    /// none outstanding, and a CLSE once the writes before it are through.
    fn deliver(&mut self, id: u32) {
        let Some(s) = self.streams.get_mut(&id) else {
            return;
        };
        while !s.delivering
            && let Some(p) = s.pending.pop_front()
        {
            s.delivering = p.cmd == A_WRTE;
            self.to_local.push(&p);
        }
        if s.far_closed && s.pending.is_empty() && !s.delivering {
            self.streams.remove(&id);
        }
    }
}

/// Whether a CNXN's banner, `<kind>::<props>;features=a,b`, lists `feature`.
fn has_feature(banner: &[u8], feature: &str) -> bool {
    let banner = String::from_utf8_lossy(banner);
    let props = banner.split_once("::").map_or(&*banner, |(_, props)| props);
    props
        .trim_end_matches('\0')
        .split(';')
        .filter_map(|prop| prop.strip_prefix("features="))
        .any(|list| list.split(',').any(|f| f == feature))
}

/// Says CNXN, and if the answer is Wireless debugging's STLS, agrees to TLS.
async fn start_tls(mut tcp: TcpStream) -> Option<TcpStream> {
    write_packet(&mut tcp, A_CNXN, A_VERSION, MAX_PAYLOAD, b"host::\0")
        .await
        .ok()?;
    let p = timeout(Duration::from_secs(1), read_packet(&mut tcp))
        .await
        .ok()?
        .ok()?;
    if p.cmd != A_STLS {
        return None;
    }
    write_packet(&mut tcp, A_STLS, A_STLS_VERSION, 0, &[])
        .await
        .ok()?;
    Some(tcp)
}

// ---------------------------------------------------------------------------
// Keys

struct Key(RsaPrivateKey);

impl Key {
    fn load(dir: &Path) -> anyhow::Result<Option<Key>> {
        let path = dir.join(KEY_FILE);
        match fs::read(&path) {
            Ok(der) => Ok(Some(Key(
                RsaPrivateKey::from_pkcs8_der(&der).context("bad adbkey")?
            ))),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e).with_context(|| format!("reading {}", path.display())),
        }
    }

    fn generate() -> anyhow::Result<Key> {
        Ok(Key(RsaPrivateKey::new(&mut rand_core::OsRng, 2048)?))
    }

    fn save(&self, dir: &Path) -> anyhow::Result<()> {
        let mut options = fs::OpenOptions::new();
        options.write(true).create(true).truncate(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        options
            .open(dir.join(KEY_FILE))?
            .write_all(self.0.to_pkcs8_der()?.as_bytes())?;
        Ok(())
    }

    /// adb's form of the public key: base64 of a little-endian struct of the
    /// modulus with the values its RSA code precomputes, then a name.
    fn adb_public_key(&self) -> String {
        let n = self.0.n();
        let words = 2048 / 32;
        let le = |v: &rsa::BigUint| {
            let mut b = v.to_bytes_le();
            b.resize(words * 4, 0);
            b
        };
        let n0 = u32::from_le_bytes(le(n)[..4].try_into().unwrap());
        // -1 / n0 mod 2^32, by Newton's method: each step doubles the bits.
        let mut inv = 1u32;
        for _ in 0..5 {
            inv = inv.wrapping_mul(2u32.wrapping_sub(n0.wrapping_mul(inv)));
        }
        let rr = (rsa::BigUint::from(1u32) << 4096) % n;
        let e = u32::from_le_bytes(le(self.0.e())[..4].try_into().unwrap());

        let mut raw = Vec::with_capacity(524);
        raw.extend_from_slice(&(words as u32).to_le_bytes());
        raw.extend_from_slice(&inv.wrapping_neg().to_le_bytes());
        raw.extend_from_slice(&le(n));
        raw.extend_from_slice(&le(&rr));
        raw.extend_from_slice(&e.to_le_bytes());
        format!("{} {KEY_NAME}", base64(&raw))
    }

    /// TLS with a self-signed certificate for the key: adbd looks only at
    /// the key. adbd's own certificate is self-signed, and this only ever
    /// talks to 127.0.0.1, so it's taken as is.
    fn tls(&self) -> anyhow::Result<TlsConnector> {
        let der = self.0.to_pkcs8_der()?.as_bytes().to_vec();
        let pkcs8 = PrivatePkcs8KeyDer::from(der.clone());
        let pair = rcgen::KeyPair::from_pkcs8_der_and_sign_algo(&pkcs8, &rcgen::PKCS_RSA_SHA256)?;
        let cert = rcgen::CertificateParams::new(Vec::<String>::new())?.self_signed(&pair)?;
        let provider = provider();
        let config = ClientConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AnyCert(provider)))
            .with_client_auth_cert(vec![cert.der().clone()], PrivateKeyDer::Pkcs8(der.into()))?;
        Ok(TlsConnector::from(Arc::new(config)))
    }
}

/// rustls with ring, which iroh already builds. ring lacks post-quantum key
/// exchange, which doesn't matter on 127.0.0.1.
#[allow(deprecated)]
fn provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

fn base64(bytes: &[u8]) -> String {
    const ABC: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = u32::from_be_bytes([0, b[0], b[1], b[2]]);
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(ABC[(n >> (18 - 6 * i) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

#[derive(Debug)]
struct AnyCert(Arc<CryptoProvider>);

impl ServerCertVerifier for AnyCert {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General("adb only uses TLS 1.3".into()))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

// ---------------------------------------------------------------------------
// Pairing

const PAIRING_VERSION: u8 = 1;
const PAIRING_SPAKE2: u8 = 0;
const PAIRING_PEER_INFO: u8 = 1;
const PEER_INFO_SIZE: usize = 8192;
const CLIENT_NAME: &[u8] = b"adb pair client\0";
const SERVER_NAME: &[u8] = b"adb pair server\0";

async fn pair_over(mut tls: TlsStream<TcpStream>, key: &Key, code: &str) -> anyhow::Result<()> {
    // The code alone is guessable; with this, it's only good on this connection.
    let mut exported = [0; 64];
    tls.get_ref()
        .1
        .export_keying_material(&mut exported, b"adb-label\0", None)?;
    let mut password = code.as_bytes().to_vec();
    password.extend_from_slice(&exported);

    let spake = Spake2::new(Role::Client, &password);
    write_frame(&mut tls, PAIRING_SPAKE2, &spake.msg).await?;
    let theirs = read_frame(&mut tls, PAIRING_SPAKE2).await?;
    let cipher = Cipher::new(&spake.finish(&theirs)?);

    let mut info = vec![0; PEER_INFO_SIZE];
    let public = key.adb_public_key();
    info[1..1 + public.len()].copy_from_slice(public.as_bytes()); // type 0: an RSA key
    write_frame(&mut tls, PAIRING_PEER_INFO, &cipher.seal(info)?).await?;
    // With the wrong code, adbd can't decrypt ours, and hangs up.
    let theirs = read_frame(&mut tls, PAIRING_PEER_INFO)
        .await
        .context("the device didn't take the pairing code")?;
    cipher
        .open(theirs)
        .context("the device didn't take the pairing code")?;
    Ok(())
}

async fn write_frame(w: &mut (impl AsyncWrite + Unpin), kind: u8, data: &[u8]) -> io::Result<()> {
    let mut buf = vec![PAIRING_VERSION, kind];
    buf.extend_from_slice(&(data.len() as u32).to_be_bytes());
    buf.extend_from_slice(data);
    w.write_all(&buf).await?;
    w.flush().await
}

async fn read_frame(r: &mut (impl AsyncRead + Unpin), kind: u8) -> anyhow::Result<Vec<u8>> {
    let mut h = [0; 6];
    timeout(Duration::from_secs(10), r.read_exact(&mut h)).await??;
    let len = u32::from_be_bytes(h[2..].try_into().unwrap()) as usize;
    if h[0] != PAIRING_VERSION || h[1] != kind || len > 2 * PEER_INFO_SIZE {
        bail!("unexpected pairing message");
    }
    let mut data = vec![0; len];
    timeout(Duration::from_secs(10), r.read_exact(&mut data)).await??;
    Ok(data)
}

/// AES-128-GCM keyed from SPAKE2's result. Each side sends one message, so
/// each direction's nonce, a counter from 0, is 0.
struct Cipher(aead::LessSafeKey);

impl Cipher {
    fn new(key_material: &[u8; 64]) -> Self {
        let prk = hkdf::Salt::new(hkdf::HKDF_SHA256, &[]).extract(key_material);
        let okm = prk
            .expand(&[b"adb pairing_auth aes-128-gcm key"], &aead::AES_128_GCM)
            .expect("16 bytes is a valid HKDF length");
        Cipher(aead::LessSafeKey::new(aead::UnboundKey::from(okm)))
    }

    fn seal(&self, mut data: Vec<u8>) -> anyhow::Result<Vec<u8>> {
        let nonce = aead::Nonce::assume_unique_for_key([0; 12]);
        self.0
            .seal_in_place_append_tag(nonce, aead::Aad::empty(), &mut data)
            .map_err(|_| anyhow::anyhow!("encrypting"))?;
        Ok(data)
    }

    fn open(&self, mut data: Vec<u8>) -> anyhow::Result<Vec<u8>> {
        let nonce = aead::Nonce::assume_unique_for_key([0; 12]);
        let len = self
            .0
            .open_in_place(nonce, aead::Aad::empty(), &mut data)
            .map_err(|_| anyhow::anyhow!("decrypting"))?
            .len();
        data.truncate(len);
        Ok(data)
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Role {
    Client,
    #[cfg_attr(not(test), allow(dead_code))]
    Server,
}

/// SPAKE2 over edwards25519 as BoringSSL does it (crypto/curve25519/spake25519.c),
/// which isn't quite the SPAKE2 of other libraries: its own M and N points,
/// its own transcript, and a fix for a bug in how the password becomes a
/// scalar that has to be copied exactly.
struct Spake2 {
    role: Role,
    private: Scalar,
    password_hash: [u8; 64],
    /// The password scalar, over 8; see [`Spake2::mask`].
    password: Scalar,
    msg: [u8; 32],
}

impl Spake2 {
    fn new(role: Role, password: &[u8]) -> Self {
        let mut random = [0; 64];
        SystemRandom::new()
            .fill(&mut random)
            .expect("the OS's random source works");
        // BoringSSL multiplies its random scalar by the cofactor, 8.
        let private = Scalar::from_bytes_mod_order_wide(&random);
        let public = ED25519_BASEPOINT_POINT * (private * Scalar::from(8u8));

        let mut password_hash = [0; 64];
        password_hash.copy_from_slice(digest::digest(&digest::SHA512, password).as_ref());
        let password =
            Scalar::from_bytes_mod_order_wide(&password_hash) * Scalar::from(8u8).invert();

        let mut s = Spake2 {
            role,
            private,
            password_hash,
            password,
            msg: [0; 32],
        };
        let mine = if role == Role::Client {
            point_m()
        } else {
            point_n()
        };
        s.msg = (public + s.mask(mine)).compress().to_bytes();
        s
    }

    /// The password scalar times `p`. BoringSSL adds multiples of the group
    /// order l to the scalar until it's a multiple of 8, so the product
    /// drops any small-order part of `p`. That's (scalar mod l) times p's
    /// prime-order part, which is (scalar / 8 mod l) times 8p.
    fn mask(&self, p: EdwardsPoint) -> EdwardsPoint {
        self.password * p.mul_by_cofactor()
    }

    /// The 64 byte key both sides arrive at.
    fn finish(&self, theirs: &[u8]) -> anyhow::Result<[u8; 64]> {
        let theirs: [u8; 32] = theirs
            .try_into()
            .ok()
            .context("bad SPAKE2 message length")?;
        let star = CompressedEdwardsY(theirs)
            .decompress()
            .context("bad SPAKE2 point")?;
        let their_point = if self.role == Role::Client {
            point_n()
        } else {
            point_m()
        };
        let q = star - self.mask(their_point);
        // Times the private scalar, which BoringSSL keeps multiplied by 8.
        let shared = (q.mul_by_cofactor() * self.private).compress().to_bytes();

        let (client_msg, server_msg) = match self.role {
            Role::Client => (&self.msg[..], &theirs[..]),
            Role::Server => (&theirs[..], &self.msg[..]),
        };
        let mut hash = digest::Context::new(&digest::SHA512);
        for part in [
            CLIENT_NAME,
            SERVER_NAME,
            client_msg,
            server_msg,
            &shared,
            &self.password_hash,
        ] {
            hash.update(&(part.len() as u64).to_le_bytes());
            hash.update(part);
        }
        let mut key = [0; 64];
        key.copy_from_slice(hash.finish().as_ref());
        Ok(key)
    }
}

/// BoringSSL's points come from hashing a seed until it's a point's encoding.
fn seed_point(seed: &[u8]) -> EdwardsPoint {
    let mut v = digest::digest(&digest::SHA256, seed);
    loop {
        let bytes: [u8; 32] = v.as_ref().try_into().unwrap();
        if let Some(p) = CompressedEdwardsY(bytes).decompress() {
            return p;
        }
        v = digest::digest(&digest::SHA256, &bytes);
    }
}

fn point_m() -> EdwardsPoint {
    seed_point(b"edwards25519 point generation seed (M)")
}

fn point_n() -> EdwardsPoint {
    seed_point(b"edwards25519 point generation seed (N)")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// $ADB, else the SDK's, as build.sh finds it.
    fn adb() -> String {
        std::env::var("ADB").unwrap_or_else(|_| {
            let home = std::env::var("HOME").unwrap();
            let sdk = std::env::var("ANDROID_HOME").unwrap_or(format!("{home}/Android/Sdk"));
            format!("{sdk}/platform-tools/adb")
        })
    }

    fn hex(b: &[u8]) -> String {
        b.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn spake2_points_are_boringssls() {
        // As listed in BoringSSL's spake25519.c.
        assert_eq!(
            hex(point_m().compress().as_bytes()),
            "5ada7e4bf6ddd9adb6626d32131c6b5c51a1e347a3478f53cfcf441b88eed12e"
        );
        assert_eq!(
            hex(point_n().compress().as_bytes()),
            "10e3df0ae37d8e7a99b5fe74b44672103dbddcbd06af680d71329a11693bc778"
        );
    }

    #[test]
    fn spake2_agrees_only_on_the_same_password() {
        let (a, b) = (
            Spake2::new(Role::Client, b"123456"),
            Spake2::new(Role::Server, b"123456"),
        );
        assert_eq!(a.finish(&b.msg).unwrap(), b.finish(&a.msg).unwrap());
        let c = Spake2::new(Role::Server, b"654321");
        assert_ne!(a.finish(&c.msg).unwrap(), c.finish(&a.msg).unwrap());
    }

    fn packets(bytes: &[u8]) -> Vec<Packet> {
        let mut d = Decoder::new(PROXY_MAX_PAYLOAD);
        d.feed(bytes);
        let mut out = vec![];
        while let Some(p) = d.decode().unwrap() {
            out.push(p);
        }
        assert!(d.take_rest().is_empty(), "a partial packet is left");
        out
    }

    fn encode(ps: &[Packet]) -> Vec<u8> {
        let mut out = vec![];
        for p in ps {
            p.encode(&mut out);
        }
        out
    }

    /// Takes what's waiting in an outbox, as packets.
    fn take(out: &mut Outbox) -> Vec<Packet> {
        let ps = packets(out.as_slice());
        out.consume(out.len());
        ps
    }

    fn pkt(cmd: u32, arg0: u32, arg1: u32, data: &[u8]) -> Packet {
        Packet::new(cmd, arg0, arg1, data.to_vec())
    }

    fn okay(arg0: u32, arg1: u32) -> Packet {
        pkt(A_OKAY, arg0, arg1, b"")
    }

    fn wrte(arg0: u32, arg1: u32, len: usize) -> Packet {
        pkt(A_WRTE, arg0, arg1, &vec![arg0 as u8; len])
    }

    const HOST_CNXN: &[u8] = b"host::features=shell_v2,cmd,stat_v2\0";
    const DEVICE_CNXN: &[u8] = b"device::ro.product.name=x;features=shell_v2,cmd";

    /// A proxy past the CNXNs, acknowledging writes.
    fn acking(window: usize) -> Proxy {
        let mut p = Proxy::new(window);
        p.recv_local(&encode(&[pkt(A_CNXN, A_VERSION, MAX_PAYLOAD, HOST_CNXN)]))
            .unwrap();
        p.recv_tunnel(&encode(&[pkt(A_CNXN, A_VERSION, MAX_PAYLOAD, DEVICE_CNXN)]))
            .unwrap();
        take(&mut p.to_local);
        take(&mut p.to_tunnel);
        assert_eq!(p.mode, Mode::Acking);
        p
    }

    #[test]
    fn decoder_takes_bytes_in_any_pieces() {
        let ps = vec![
            pkt(A_CNXN, A_VERSION, MAX_PAYLOAD, HOST_CNXN),
            okay(1, 2),
            wrte(3, 4, 70_000),
            pkt(A_CLSE, 3, 4, b""),
        ];
        let bytes = encode(&ps);
        for piece in [1, 7, 24, 25, 4096, bytes.len()] {
            let mut d = Decoder::new(MAX_PAYLOAD);
            let mut got = vec![];
            for chunk in bytes.chunks(piece) {
                d.feed(chunk);
                while let Some(p) = d.decode().unwrap() {
                    got.push(p);
                }
            }
            assert_eq!(got, ps, "fed {piece} bytes at a time");
        }
        // The checksum is kept as sent, even when it's wrong.
        let mut odd = okay(1, 2);
        odd.check = 99;
        assert_eq!(packets(&encode(std::slice::from_ref(&odd))), [odd]);
    }

    #[test]
    fn decoder_rejects_what_isnt_adb() {
        let mut d = Decoder::new(MAX_PAYLOAD);
        d.feed(&[7; 30]);
        assert!(matches!(d.decode(), Err(DecodeError::BadMagic(_))));
        // ...and gives back everything, to pass on as it is.
        assert_eq!(d.take_rest(), [7; 30]);

        let mut long = wrte(1, 2, 0).header();
        long.len = MAX_PAYLOAD + 1;
        d.feed(&long.encode());
        assert_eq!(d.decode(), Err(DecodeError::TooLong(MAX_PAYLOAD + 1)));
    }

    #[test]
    fn decoder_gives_back_a_partial_packet_whole() {
        let mut d = Decoder::new(MAX_PAYLOAD);
        let bytes = encode(&[okay(1, 2), wrte(3, 4, 100)]);
        d.feed(&bytes[..50]);
        assert_eq!(d.decode().unwrap(), Some(okay(1, 2)));
        assert_eq!(d.decode().unwrap(), None);
        assert_eq!(d.take_rest(), bytes[24..50]);
    }

    #[test]
    fn banners_list_features() {
        assert!(has_feature(
            b"host::features=a,delayed_ack,b\0",
            "delayed_ack"
        ));
        assert!(has_feature(
            b"device::ro.x=1;features=delayed_ack",
            "delayed_ack"
        ));
        assert!(!has_feature(
            b"device::ro.x=delayed_ack;features=a",
            "delayed_ack"
        ));
        assert!(!has_feature(b"host::", "delayed_ack"));
    }

    /// The local adb's writes are acknowledged at once, up to the window, and
    /// the far adb's OKAYs for them make room for more.
    #[test]
    fn proxy_acknowledges_local_writes() {
        let mut p = acking(3000);
        // The local adb opens stream 1; the far adb calls it 7.
        p.recv_local(&encode(&[pkt(A_OPEN, 1, 0, b"sink:\0")]))
            .unwrap();
        assert_eq!(take(&mut p.to_tunnel), [pkt(A_OPEN, 1, 0, b"sink:\0")]);
        p.recv_tunnel(&encode(&[okay(7, 1)])).unwrap();
        assert_eq!(take(&mut p.to_local), [okay(7, 1)], "ready passes through");

        for _ in 0..3 {
            p.recv_local(&encode(&[wrte(1, 7, 1000)])).unwrap();
            assert_eq!(take(&mut p.to_local), [okay(7, 1)]);
        }
        // The window is full: this one waits.
        p.recv_local(&encode(&[wrte(1, 7, 1000)])).unwrap();
        assert!(take(&mut p.to_local).is_empty());
        assert_eq!(take(&mut p.to_tunnel), vec![wrte(1, 7, 1000); 4]);

        // The far adb's OKAYs are kept from the local adb, and free the window.
        p.recv_tunnel(&encode(&[okay(7, 1)])).unwrap();
        assert_eq!(take(&mut p.to_local), [okay(7, 1)]);
        p.recv_tunnel(&encode(&[okay(7, 1), okay(7, 1), okay(7, 1)]))
            .unwrap();
        assert!(take(&mut p.to_local).is_empty());

        // Its CLSE closes the stream; an OKAY after that is the local adb's business.
        p.recv_tunnel(&encode(&[pkt(A_CLSE, 7, 1, b"")])).unwrap();
        assert_eq!(take(&mut p.to_local), [pkt(A_CLSE, 7, 1, b"")]);
        assert!(p.streams.is_empty());
        p.recv_tunnel(&encode(&[okay(7, 1)])).unwrap();
        assert_eq!(take(&mut p.to_local), [okay(7, 1)]);
    }

    /// One packet bigger than the window still goes, alone.
    #[test]
    fn proxy_acknowledges_a_write_bigger_than_the_window() {
        let mut p = acking(100);
        p.recv_local(&encode(&[pkt(A_OPEN, 1, 0, b"x\0")])).unwrap();
        p.recv_local(&encode(&[wrte(1, 7, 1000)])).unwrap();
        assert_eq!(take(&mut p.to_local), [okay(7, 1)]);
    }

    /// Writes from the tunnel reach the local adb one at a time, with its
    /// OKAYs going back, and the far adb's CLSE after the last of them.
    #[test]
    fn proxy_hands_writes_over_one_at_a_time() {
        let mut p = acking(1 << 20);
        // The far adb opens a stream it calls 7; the local adb calls it 1.
        p.recv_tunnel(&encode(&[pkt(A_OPEN, 7, 0, b"sink:\0")]))
            .unwrap();
        assert_eq!(take(&mut p.to_local), [pkt(A_OPEN, 7, 0, b"sink:\0")]);
        p.recv_local(&encode(&[okay(1, 7)])).unwrap();
        assert_eq!(take(&mut p.to_tunnel), [okay(1, 7)]);

        let writes = [wrte(7, 1, 10), wrte(7, 1, 20), wrte(7, 1, 30)];
        let mut sent = encode(&writes);
        pkt(A_CLSE, 7, 1, b"").encode(&mut sent);
        p.recv_tunnel(&sent).unwrap();
        assert_eq!(take(&mut p.to_local), [writes[0].clone()]);
        assert!(!p.delivered());
        for next in &writes[1..] {
            p.recv_local(&encode(&[okay(1, 7)])).unwrap();
            assert_eq!(take(&mut p.to_tunnel), [okay(1, 7)]);
            assert_eq!(take(&mut p.to_local), std::slice::from_ref(next));
        }
        p.recv_local(&encode(&[okay(1, 7)])).unwrap();
        assert_eq!(take(&mut p.to_tunnel), [okay(1, 7)]);
        assert_eq!(take(&mut p.to_local), [pkt(A_CLSE, 7, 1, b"")]);
        assert!(p.delivered());
        assert!(p.streams.is_empty());
    }

    /// When the local adb closes a stream, what's queued for it is dropped,
    /// and the far adb's OKAYs for what's in flight don't reach it.
    #[test]
    fn proxy_forgets_a_stream_the_local_adb_closes() {
        let mut p = acking(1 << 20);
        p.recv_local(&encode(&[pkt(A_OPEN, 1, 0, b"x\0")])).unwrap();
        p.recv_tunnel(&encode(&[okay(7, 1)])).unwrap();
        p.recv_local(&encode(&[wrte(1, 7, 10), wrte(1, 7, 10)]))
            .unwrap();
        p.recv_tunnel(&encode(&[wrte(7, 1, 5), wrte(7, 1, 5)]))
            .unwrap();
        take(&mut p.to_local);
        take(&mut p.to_tunnel);

        p.recv_local(&encode(&[pkt(A_CLSE, 1, 7, b"")])).unwrap();
        assert_eq!(take(&mut p.to_tunnel), [pkt(A_CLSE, 1, 7, b"")]);
        assert!(p.delivered());
        // Written before the far adb heard: dropped, and so are its OKAYs.
        p.recv_tunnel(&encode(&[wrte(7, 1, 5), okay(7, 1), okay(7, 1)]))
            .unwrap();
        assert!(take(&mut p.to_local).is_empty());
        assert!(p.streams.is_empty());
    }

    /// With delayed_ack on both sides adb needs no help: bytes pass as they are.
    #[test]
    fn proxy_leaves_delayed_ack_alone() {
        let mut p = Proxy::new(100);
        let host = pkt(
            A_CNXN,
            A_VERSION,
            MAX_PAYLOAD,
            b"host::features=delayed_ack\0",
        );
        let dev = pkt(
            A_CNXN,
            A_VERSION,
            MAX_PAYLOAD,
            b"device::features=cmd,delayed_ack",
        );
        p.recv_local(&encode(std::slice::from_ref(&host))).unwrap();
        p.recv_tunnel(&encode(std::slice::from_ref(&dev))).unwrap();
        assert_eq!(p.mode, Mode::Raw);
        let writes = encode(&[pkt(A_OPEN, 1, 0, b"x\0"), wrte(1, 7, 1000)]);
        p.recv_local(&writes).unwrap();
        assert!(take(&mut p.to_local).iter().all(|p| p.cmd != A_OKAY));
        assert_eq!(
            &p.to_tunnel.as_slice()[encode(&[host]).len()..],
            &writes[..]
        );
    }

    /// Something other than adb, or TLS after STLS, passes as it is.
    #[test]
    fn proxy_passes_on_what_it_cant_read() {
        let mut p = Proxy::new(100);
        p.recv_local(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n").unwrap();
        p.recv_local(&[0xff; 40]).unwrap();
        let mut want = b"GET / HTTP/1.1\r\nHost: x\r\n\r\n".to_vec();
        want.extend_from_slice(&[0xff; 40]);
        assert_eq!(p.to_tunnel.as_slice(), want);

        let mut p = Proxy::new(100);
        let mut bytes = encode(&[pkt(A_STLS, A_STLS_VERSION, 0, b"")]);
        bytes.extend_from_slice(&[0x16, 0x03, 0x01, 0, 5, 1, 2, 3, 4, 5]);
        p.recv_tunnel(&bytes[..30]).unwrap();
        p.recv_tunnel(&bytes[30..]).unwrap();
        assert_eq!(p.to_local.as_slice(), bytes);

        // Once it's been adb, garbage is an error.
        let mut p = acking(100);
        assert!(p.recv_local(&[0xff; 24]).is_err());
    }

    #[test]
    fn base64_pads() {
        assert_eq!(base64(b"f"), "Zg==");
        assert_eq!(base64(b"fo"), "Zm8=");
        assert_eq!(base64(b"foo"), "Zm9v");
        assert_eq!(base64(b"foob"), "Zm9vYg==");
    }

    /// Our encoding of adb's own key matches what adb makes of it.
    #[test]
    #[ignore = "reads ~/.android/adbkey and runs adb"]
    fn public_key_matches_adbs() {
        let path = format!("{}/.android/adbkey", std::env::var("HOME").unwrap());
        let pem = fs::read_to_string(&path).unwrap();
        let key = Key(RsaPrivateKey::from_pkcs8_pem(&pem).unwrap());
        let out = std::process::Command::new(adb())
            .args(["pubkey", &path])
            .output()
            .unwrap();
        let theirs = String::from_utf8(out.stdout).unwrap();
        let ours = key.adb_public_key();
        assert_eq!(ours.split(' ').next(), theirs.split(' ').next());
    }

    /// Plays the device's side of pairing against the real `adb pair`. If
    /// adb's BoringSSL agrees with this SPAKE2, cipher, and framing, the
    /// client side, which is the same code, agrees with adbd's.
    #[tokio::test]
    #[ignore = "runs adb pair"]
    async fn adb_pair_accepts_our_server() {
        let key = Key::generate().unwrap();
        let der = key.0.to_pkcs8_der().unwrap().as_bytes().to_vec();
        let pkcs8 = PrivatePkcs8KeyDer::from(der.clone());
        let pair =
            rcgen::KeyPair::from_pkcs8_der_and_sign_algo(&pkcs8, &rcgen::PKCS_RSA_SHA256).unwrap();
        let cert = rcgen::CertificateParams::new(Vec::<String>::new())
            .unwrap()
            .self_signed(&pair)
            .unwrap();
        let provider = provider();
        let config = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert.der().clone()], PrivateKeyDer::Pkcs8(der.into()))
            .unwrap();
        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let port = listener.local_addr().unwrap().port();

        let adb = tokio::process::Command::new(adb())
            .args(["pair", &format!("127.0.0.1:{port}"), "246810"])
            .kill_on_drop(true)
            .output();
        let server = async {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut tls = tokio_rustls::TlsAcceptor::from(Arc::new(config))
                .accept(tcp)
                .await
                .unwrap();
            let mut exported = [0; 64];
            tls.get_ref()
                .1
                .export_keying_material(&mut exported, b"adb-label\0", None)
                .unwrap();
            let mut password = b"246810".to_vec();
            password.extend_from_slice(&exported);
            let spake = Spake2::new(Role::Server, &password);
            let theirs = read_frame(&mut tls, PAIRING_SPAKE2).await.unwrap();
            write_frame(&mut tls, PAIRING_SPAKE2, &spake.msg)
                .await
                .unwrap();
            let cipher = Cipher::new(&spake.finish(&theirs).unwrap());
            let info = cipher
                .open(read_frame(&mut tls, PAIRING_PEER_INFO).await.unwrap())
                .unwrap();
            let mut ours = vec![0; PEER_INFO_SIZE];
            ours[0] = 1; // a device GUID
            ours[1..1 + 14].copy_from_slice(b"adb-iroh-test\0");
            write_frame(&mut tls, PAIRING_PEER_INFO, &cipher.seal(ours).unwrap())
                .await
                .unwrap();
            tls.shutdown().await.ok();
            info
        };
        let (out, info) = timeout(Duration::from_secs(30), async { tokio::join!(adb, server) })
            .await
            .expect("adb pair finished");
        let out = out.unwrap();
        let said = String::from_utf8_lossy(&out.stdout).into_owned()
            + &String::from_utf8_lossy(&out.stderr);
        assert!(said.contains("Successfully paired"), "{said}");
        assert_eq!(info[0], 0, "an RSA key");
    }
}

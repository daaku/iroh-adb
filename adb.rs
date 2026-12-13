//! Turning on adb's TCP port from the device itself, without root, so it
//! survives reboots.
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

const A_CNXN: u32 = 0x4e58_4e43;
const A_OPEN: u32 = 0x4e45_504f;
const A_OKAY: u32 = 0x5941_4b4f;
const A_CLSE: u32 = 0x4553_4c43;
const A_WRTE: u32 = 0x4554_5257;
const A_STLS: u32 = 0x534c_5453;
const A_VERSION: u32 = 0x0100_0001;
const A_STLS_VERSION: u32 = 0x0100_0000;
const MAX_PAYLOAD: u32 = 1024 * 1024;

struct Packet {
    cmd: u32,
    arg0: u32,
    data: Vec<u8>,
}

async fn write_packet(
    w: &mut (impl AsyncWrite + Unpin),
    cmd: u32,
    arg0: u32,
    arg1: u32,
    data: &[u8],
) -> io::Result<()> {
    let sum = data.iter().fold(0u32, |s, b| s.wrapping_add(*b as u32));
    let mut buf = Vec::with_capacity(24 + data.len());
    for word in [cmd, arg0, arg1, data.len() as u32, sum, !cmd] {
        buf.extend_from_slice(&word.to_le_bytes());
    }
    buf.extend_from_slice(data);
    w.write_all(&buf).await?;
    w.flush().await
}

async fn read_packet(r: &mut (impl AsyncRead + Unpin)) -> io::Result<Packet> {
    let mut h = [0; 24];
    r.read_exact(&mut h).await?;
    let word = |i: usize| u32::from_le_bytes(h[i * 4..i * 4 + 4].try_into().unwrap());
    let (cmd, len) = (word(0), word(3));
    if word(5) != !cmd || len > MAX_PAYLOAD {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "not an adb packet",
        ));
    }
    let mut data = vec![0; len as usize];
    r.read_exact(&mut data).await?;
    Ok(Packet {
        cmd,
        arg0: word(1),
        data,
    })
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

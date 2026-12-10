//! The key exchange a connection negotiated, read from the connection
//! itself: the table `doctor` and `probe` print under their dials.
//!
//! For each libp2p transport that answered, the relay is dialled once more,
//! through a loopback forwarder that keeps the bytes each side sent:
//!
//! - TCP: the security protocol the relay accepted, from the plaintext
//!   multistream-select messages that precede it. libp2p Noise uses X25519
//!   only. Under TLS, the group named in the ServerHello that follows.
//! - QUIC: the group named in the relay's ServerHello, from its Initial
//!   packets, decrypted with the keys anyone on the path can derive from the
//!   client's connection ID (RFC 9001, section 5.2).
//!
//! An HTTPS origin is read from a rustls handshake with it. The client
//! offers rustls's `aws-lc-rs` default groups, which put `X25519MLKEM768`
//! first, so the row shows what the server picks when offered it. The
//! handshake skips the certificate check and sends no request: it is only
//! read for the group.
//!
//! Every row is observed on a live connection; none is derived from
//! configuration.

use std::collections::BTreeMap;
use std::fmt;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs};
use std::sync::Arc;

use libp2p::multiaddr::Protocol;
use libp2p::{Multiaddr, PeerId};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::quic::{DirectionalKeys, Keys, Version};
use rustls::{DigitallySignedStruct, NamedGroup, Side, SignatureScheme};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

use crate::client::{connect, resolve, STEP_TIMEOUT};

/// What a connection negotiated.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum KeyExchange {
    /// A TLS key-exchange group.
    Group(NamedGroup),
    /// libp2p Noise, whose handshake is X25519 only.
    Noise,
    /// A libp2p security protocol this table does not read further.
    Protocol(String),
}

impl fmt::Display for KeyExchange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            KeyExchange::Group(group) => write!(f, "{group:?}"),
            KeyExchange::Noise => f.write_str("noise (X25519)"),
            KeyExchange::Protocol(protocol) => f.write_str(protocol),
        }
    }
}

/// One row of the table: a path and what it negotiated, or why that could
/// not be read.
struct Row {
    path: &'static str,
    outcome: Result<KeyExchange, String>,
}

/// Dial `peer` at each `(path, addr)` in `dials`, then read `https_origin`,
/// and return the table, or nothing when there is no row.
pub(crate) async fn report(
    peer: PeerId,
    dials: Vec<(&'static str, Multiaddr)>,
    https_origin: Option<&str>,
) -> Vec<String> {
    let mut rows = Vec::new();
    for (path, addr) in dials {
        let outcome = dial(peer, &addr).await;
        rows.push(Row { path, outcome });
    }
    if let Some(origin) = https_origin {
        let outcome = https(origin).await;
        rows.push(Row {
            path: "HTTPS",
            outcome,
        });
    }
    if rows.is_empty() {
        Vec::new()
    } else {
        table(&rows)
    }
}

/// The table, one line per row.
fn table(rows: &[Row]) -> Vec<String> {
    let mut lines = vec![
        "Key exchange negotiated:".to_string(),
        format!("  {:<6} {:<16} evidence", "path", "key exchange"),
    ];
    lines.extend(rows.iter().map(|row| match &row.outcome {
        Ok(kx) => format!("  {:<6} {:<16} observed", row.path, kx.to_string()),
        Err(reason) => format!("  {:<6} {:<16} not observed: {reason}", row.path, "-"),
    }));
    lines
}

/// Dial `peer` at `addr` through a loopback forwarder and read the key
/// exchange from the bytes the relay sent back.
async fn dial(peer: PeerId, addr: &Multiaddr) -> Result<KeyExchange, String> {
    let target = resolve(addr).await?;
    let (upstream, quic) =
        socket_addr(&target).ok_or("not an IP address with a TCP or QUIC port")?;
    let mut tap = if quic {
        Tap::udp(upstream).await
    } else {
        Tap::tcp(upstream).await
    }
    .map_err(|e| format!("loopback forwarder: {e}"))?;
    let mut local = Multiaddr::empty().with(Protocol::Ip4(Ipv4Addr::LOCALHOST));
    if quic {
        local.push(Protocol::Udp(tap.addr.port()));
        local.push(Protocol::QuicV1);
    } else {
        local.push(Protocol::Tcp(tap.addr.port()));
    }
    connect(peer, local).await?;
    let (client, server) = tap.finish();
    if quic {
        quic_group(&client, &server)
            .map(KeyExchange::Group)
            .ok_or_else(|| "no ServerHello in the relay's Initial packets".to_string())
    } else {
        tcp_security(&server.concat())
    }
}

/// The socket `addr` names and whether it is QUIC.
fn socket_addr(addr: &Multiaddr) -> Option<(SocketAddr, bool)> {
    let mut ip = None;
    let mut port = None;
    let mut quic = false;
    for protocol in addr.iter() {
        match protocol {
            Protocol::Ip4(v4) => ip = Some(IpAddr::V4(v4)),
            Protocol::Ip6(v6) => ip = Some(IpAddr::V6(v6)),
            Protocol::Tcp(p) | Protocol::Udp(p) => port = Some(p),
            Protocol::QuicV1 => quic = true,
            _ => {}
        }
    }
    Some((SocketAddr::new(ip?, port?), quic))
}

/// The key exchange on a libp2p TCP connection, from what the listener sent.
fn tcp_security(server: &[u8]) -> Result<KeyExchange, String> {
    let (protocol, rest) =
        multistream_protocol(server).ok_or("no multistream-select answer from the relay")?;
    match protocol {
        "/noise" => Ok(KeyExchange::Noise),
        "/tls/1.0.0" => tls_records_group(rest)
            .map(KeyExchange::Group)
            .ok_or_else(|| "no ServerHello after /tls/1.0.0".to_string()),
        other => Ok(KeyExchange::Protocol(other.to_string())),
    }
}

/// Which side of a forwarded connection sent a chunk.
#[derive(Clone, Copy)]
enum Sender {
    Client,
    Server,
}

/// A loopback forwarder for one connection to `upstream`, keeping every
/// chunk each side sends.
struct Tap {
    addr: SocketAddr,
    task: JoinHandle<()>,
    seen: mpsc::UnboundedReceiver<(Sender, Vec<u8>)>,
}

impl Tap {
    async fn tcp(upstream: SocketAddr) -> io::Result<Self> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let addr = listener.local_addr()?;
        let (tx, seen) = mpsc::unbounded_channel();
        let task = tokio::spawn(async move {
            let Ok((mut down, _)) = listener.accept().await else {
                return;
            };
            let Ok(mut up) = TcpStream::connect(upstream).await else {
                return;
            };
            let (mut down_read, mut down_write) = down.split();
            let (mut up_read, mut up_write) = up.split();
            let _ = tokio::join!(
                pipe(&mut down_read, &mut up_write, Sender::Client, &tx),
                pipe(&mut up_read, &mut down_write, Sender::Server, &tx),
            );
        });
        Ok(Tap { addr, task, seen })
    }

    async fn udp(upstream: SocketAddr) -> io::Result<Self> {
        let local = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let addr = local.local_addr()?;
        let unspecified = match upstream {
            SocketAddr::V4(_) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            SocketAddr::V6(_) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
        };
        let up = UdpSocket::bind((unspecified, 0)).await?;
        up.connect(upstream).await?;
        let (tx, seen) = mpsc::unbounded_channel();
        let task = tokio::spawn(async move {
            let mut client = None;
            let mut from_client = vec![0u8; 65535];
            let mut from_server = vec![0u8; 65535];
            loop {
                tokio::select! {
                    Ok((n, from)) = local.recv_from(&mut from_client) => {
                        client = Some(from);
                        let _ = tx.send((Sender::Client, from_client[..n].to_vec()));
                        let _ = up.send(&from_client[..n]).await;
                    }
                    Ok(n) = up.recv(&mut from_server) => {
                        let _ = tx.send((Sender::Server, from_server[..n].to_vec()));
                        if let Some(client) = client {
                            let _ = local.send_to(&from_server[..n], client).await;
                        }
                    }
                    else => break,
                }
            }
        });
        Ok(Tap { addr, task, seen })
    }

    /// Stop forwarding and return what the client and the server sent.
    fn finish(&mut self) -> (Vec<Vec<u8>>, Vec<Vec<u8>>) {
        self.task.abort();
        let (mut client, mut server) = (Vec::new(), Vec::new());
        while let Ok((sender, chunk)) = self.seen.try_recv() {
            match sender {
                Sender::Client => client.push(chunk),
                Sender::Server => server.push(chunk),
            }
        }
        (client, server)
    }
}

impl Drop for Tap {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Copy `from` to `to`, keeping each chunk.
async fn pipe(
    from: &mut (impl AsyncRead + Unpin),
    to: &mut (impl AsyncWrite + Unpin),
    sender: Sender,
    seen: &mpsc::UnboundedSender<(Sender, Vec<u8>)>,
) -> io::Result<()> {
    let mut buf = vec![0u8; 16 * 1024];
    loop {
        let n = from.read(&mut buf).await?;
        if n == 0 {
            return to.shutdown().await;
        }
        let _ = seen.send((sender, buf[..n].to_vec()));
        to.write_all(&buf[..n]).await?;
    }
}

/// A TLS handshake with the HTTPS origin `origin`, read for its group.
async fn https(origin: &str) -> Result<KeyExchange, String> {
    let (host, port) = parse_https_origin(origin)?;
    let handshake = tokio::task::spawn_blocking(move || tls_handshake(&host, port));
    tokio::time::timeout(STEP_TIMEOUT, handshake)
        .await
        .map_err(|_| format!("no answer within {STEP_TIMEOUT:?}"))?
        .map_err(|e| e.to_string())?
}

/// `https://host[:port][/path]` as host and port. Host may be a bracketed
/// IPv6 address.
fn parse_https_origin(origin: &str) -> Result<(String, u16), String> {
    let rest = origin
        .strip_prefix("https://")
        .ok_or_else(|| format!("{origin}: not an https:// URL"))?;
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    let (host, port) = match authority.rsplit_once(':') {
        Some((host, port)) if !port.contains(']') => (
            host,
            port.parse()
                .map_err(|_| format!("{origin}: invalid port {port:?}"))?,
        ),
        _ => (authority, 443),
    };
    let host = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    if host.is_empty() {
        return Err(format!("{origin}: no host"));
    }
    Ok((host.to_string(), port))
}

fn tls_handshake(host: &str, port: u16) -> Result<KeyExchange, String> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AnyCertificate(provider)))
        .with_no_client_auth();
    let name = ServerName::try_from(host.to_string()).map_err(|e| e.to_string())?;
    let addr = (host, port)
        .to_socket_addrs()
        .map_err(|e| format!("{host} does not resolve: {e}"))?
        .next()
        .ok_or_else(|| format!("{host} has no address"))?;
    let mut socket = std::net::TcpStream::connect_timeout(&addr, STEP_TIMEOUT)
        .map_err(|e| format!("{addr}: {e}"))?;
    socket
        .set_read_timeout(Some(STEP_TIMEOUT))
        .and_then(|()| socket.set_write_timeout(Some(STEP_TIMEOUT)))
        .map_err(|e| e.to_string())?;
    let mut conn =
        rustls::ClientConnection::new(Arc::new(config), name).map_err(|e| e.to_string())?;
    while conn.is_handshaking() {
        conn.complete_io(&mut socket)
            .map_err(|e| format!("TLS handshake: {e}"))?;
    }
    conn.send_close_notify();
    let _ = conn.complete_io(&mut socket);
    conn.negotiated_key_exchange_group()
        .map(|group| KeyExchange::Group(group.name()))
        .ok_or_else(|| "the handshake named no key-exchange group".to_string())
}

/// Accepts any certificate but still checks the handshake signature. The
/// HTTPS row reads the key exchange only and sends nothing over the
/// connection, so there is nothing to trust the server with.
#[derive(Debug)]
struct AnyCertificate(Arc<CryptoProvider>);

impl ServerCertVerifier for AnyCertificate {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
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

// ── Wire formats ─────────────────────────────────────────────────────

/// The `random` of a HelloRetryRequest (RFC 8446, section 4.1.3).
const HRR_RANDOM: [u8; 32] = [
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
    0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
];

/// The group in the first ServerHello of a TLS handshake-message stream
/// that is not a HelloRetryRequest.
fn server_hello_group(handshake: &[u8]) -> Option<NamedGroup> {
    let mut pos = 0;
    while let Some(header) = handshake.get(pos..pos + 4) {
        let len =
            usize::from(header[1]) << 16 | usize::from(header[2]) << 8 | usize::from(header[3]);
        let body = handshake.get(pos + 4..pos + 4 + len)?;
        pos += 4 + len;
        if header[0] != 2 {
            continue;
        }
        // version (2), random (32), session id, cipher suite (2),
        // compression (1), extensions.
        let random = body.get(2..34)?;
        let mut at = 35 + usize::from(*body.get(34)?) + 3;
        let ext_len = usize::from(u16::from_be_bytes(body.get(at..at + 2)?.try_into().ok()?));
        at += 2;
        let extensions = body.get(at..at + ext_len)?;
        let mut group = None;
        let mut e = 0;
        while let Some(ext) = extensions.get(e..e + 4) {
            let len = usize::from(u16::from_be_bytes([ext[2], ext[3]]));
            let data = extensions.get(e + 4..e + 4 + len)?;
            e += 4 + len;
            // key_share: the server's share begins with its group.
            if ext[..2] == [0x00, 0x33] {
                group = Some(NamedGroup::from(u16::from_be_bytes(
                    data.get(..2)?.try_into().ok()?,
                )));
            }
        }
        if random != HRR_RANDOM {
            return group;
        }
    }
    None
}

/// The group in the ServerHello carried by a stream of TLS records.
fn tls_records_group(records: &[u8]) -> Option<NamedGroup> {
    let mut handshake = Vec::new();
    let mut pos = 0;
    while let Some(header) = records.get(pos..pos + 5) {
        let len = usize::from(u16::from_be_bytes([header[3], header[4]]));
        let body = records.get(pos + 5..pos + 5 + len)?;
        pos += 5 + len;
        match header[0] {
            // handshake
            22 => handshake.extend_from_slice(body),
            // change_cipher_spec, sent for middlebox compatibility
            20 => {}
            _ => break,
        }
    }
    server_hello_group(&handshake)
}

/// An unsigned LEB128 varint, as multistream-select frames its messages.
fn uvarint(buf: &[u8], pos: &mut usize) -> Option<usize> {
    let mut value = 0usize;
    for shift in (0..35).step_by(7) {
        let b = *buf.get(*pos)?;
        *pos += 1;
        value |= usize::from(b & 0x7f) << shift;
        if b & 0x80 == 0 {
            return Some(value);
        }
    }
    None
}

/// The protocol a multistream-select listener accepted, from the messages
/// it sent, and the bytes after them.
fn multistream_protocol(server: &[u8]) -> Option<(&str, &[u8])> {
    let mut pos = 0;
    loop {
        let len = uvarint(server, &mut pos)?;
        let message = std::str::from_utf8(server.get(pos..pos + len)?).ok()?;
        pos += len;
        let message = message.trim_end_matches('\n');
        if message != "/multistream/1.0.0" && message != "na" {
            return Some((message, &server[pos..]));
        }
    }
}

/// A QUIC variable-length integer (RFC 9000, section 16).
fn quic_varint(buf: &[u8], pos: &mut usize) -> Option<u64> {
    let first = *buf.get(*pos)?;
    let len = 1usize << (first >> 6);
    let bytes = buf.get(*pos..*pos + len)?;
    *pos += len;
    Some(
        bytes[1..]
            .iter()
            .fold(u64::from(first & 0x3f), |v, b| (v << 8) | u64::from(*b)),
    )
}

/// A QUIC v1 long-header packet (RFC 9000, section 17.2).
struct LongPacket<'a> {
    /// 0 Initial, 1 0-RTT, 2 Handshake.
    kind: u8,
    dcid: &'a [u8],
    bytes: &'a [u8],
    pn_offset: usize,
}

/// The QUIC v1 long-header packets a datagram starts with.
fn long_packets(datagram: &[u8]) -> Vec<LongPacket<'_>> {
    let mut packets = Vec::new();
    let mut rest = datagram;
    while rest.first().is_some_and(|b| b & 0x80 != 0) {
        let Some(packet) = long_packet(rest) else {
            break;
        };
        rest = &rest[packet.bytes.len()..];
        packets.push(packet);
    }
    packets
}

fn long_packet(buf: &[u8]) -> Option<LongPacket<'_>> {
    if buf.get(1..5)? != [0, 0, 0, 1] {
        return None;
    }
    let kind = (buf[0] >> 4) & 0x03;
    let mut pos = 5;
    let dcid_len = usize::from(*buf.get(pos)?);
    let dcid = buf.get(pos + 1..pos + 1 + dcid_len)?;
    pos += 1 + dcid_len;
    pos += 1 + usize::from(*buf.get(pos)?);
    match kind {
        // Initial: a token precedes the length.
        0 => pos += usize::try_from(quic_varint(buf, &mut pos)?).ok()?,
        1 | 2 => {}
        // Retry carries no packet number or payload.
        _ => return None,
    }
    let length = usize::try_from(quic_varint(buf, &mut pos)?).ok()?;
    Some(LongPacket {
        kind,
        dcid,
        bytes: buf.get(..pos + length)?,
        pn_offset: pos,
    })
}

/// The payload of `packet`, with header protection removed and decrypted
/// (RFC 9001, sections 5.3 and 5.4).
fn open(packet: &LongPacket<'_>, keys: &DirectionalKeys) -> Option<Vec<u8>> {
    let mut bytes = packet.bytes.to_vec();
    let pn = packet.pn_offset;
    let sample = bytes
        .get(pn + 4..pn + 4 + keys.header.sample_len())?
        .to_vec();
    let mut number = [0u8; 4];
    number.copy_from_slice(bytes.get(pn..pn + 4)?);
    keys.header
        .decrypt_in_place(&sample, &mut bytes[0], &mut number)
        .ok()?;
    let pn_len = usize::from(bytes[0] & 0x03) + 1;
    bytes[pn..pn + pn_len].copy_from_slice(&number[..pn_len]);
    let number = number[..pn_len]
        .iter()
        .fold(0u64, |n, b| (n << 8) | u64::from(*b));
    let (header, payload) = bytes.split_at_mut(pn + pn_len);
    Some(
        keys.packet
            .decrypt_in_place(number, header, payload)
            .ok()?
            .to_vec(),
    )
}

/// Add the CRYPTO frames in a decrypted Initial payload to `stream`, keyed
/// by offset. Initial packets carry only PADDING, PING, ACK, CRYPTO and
/// CONNECTION_CLOSE.
fn crypto_frames(plain: &[u8], stream: &mut BTreeMap<u64, Vec<u8>>) -> Option<()> {
    let mut pos = 0;
    while pos < plain.len() {
        match quic_varint(plain, &mut pos)? {
            0x00 | 0x01 => {}
            kind @ (0x02 | 0x03) => {
                // largest acknowledged, delay, range count, first range
                for _ in 0..2 {
                    quic_varint(plain, &mut pos)?;
                }
                let ranges = quic_varint(plain, &mut pos)?;
                quic_varint(plain, &mut pos)?;
                for _ in 0..ranges * 2 {
                    quic_varint(plain, &mut pos)?;
                }
                if kind == 0x03 {
                    for _ in 0..3 {
                        quic_varint(plain, &mut pos)?;
                    }
                }
            }
            0x06 => {
                let offset = quic_varint(plain, &mut pos)?;
                let len = usize::try_from(quic_varint(plain, &mut pos)?).ok()?;
                stream.insert(offset, plain.get(pos..pos + len)?.to_vec());
                pos += len;
            }
            _ => return Some(()),
        }
    }
    Some(())
}

/// The bytes of `stream` that run contiguously from offset 0.
fn contiguous(stream: &BTreeMap<u64, Vec<u8>>) -> Vec<u8> {
    let mut out = Vec::new();
    for (&offset, data) in stream {
        let Ok(offset) = usize::try_from(offset) else {
            break;
        };
        if offset > out.len() {
            break;
        }
        if offset + data.len() > out.len() {
            out.extend_from_slice(&data[out.len() - offset..]);
        }
    }
    out
}

/// The group the server chose on a QUIC v1 connection, from the datagrams
/// each side sent.
fn quic_group(client: &[Vec<u8>], server: &[Vec<u8>]) -> Option<NamedGroup> {
    // Initial packets are always protected with AES-128-GCM.
    let suite = rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256.tls13()?;
    let mut dcids: Vec<&[u8]> = Vec::new();
    for packet in client.iter().flat_map(|d| long_packets(d)) {
        if packet.kind == 0 && !dcids.contains(&packet.dcid) {
            dcids.push(packet.dcid);
        }
    }
    dcids.into_iter().find_map(|dcid| {
        let keys = Keys::initial(Version::V1, suite, suite.quic?, dcid, Side::Client);
        let mut stream = BTreeMap::new();
        for packet in server.iter().flat_map(|d| long_packets(d)) {
            if packet.kind == 0 {
                if let Some(plain) = open(&packet, &keys.remote) {
                    crypto_frames(&plain, &mut stream);
                }
            }
        }
        server_hello_group(&contiguous(&stream))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    use rustls::crypto::SupportedKxGroup;
    use rustls::pki_types::PrivateKeyDer;

    /// A complete in-memory TLS handshake between a client offering
    /// `client_groups` and a server accepting `server_groups`. Returns
    /// every byte the server sent and the group the client read.
    fn handshake(
        client_groups: Vec<&'static dyn SupportedKxGroup>,
        server_groups: Vec<&'static dyn SupportedKxGroup>,
    ) -> (Vec<u8>, Option<NamedGroup>) {
        let provider = |groups| {
            Arc::new(CryptoProvider {
                kx_groups: groups,
                ..rustls::crypto::aws_lc_rs::default_provider()
            })
        };
        let cert = rcgen::generate_simple_self_signed(vec!["relay.test".into()]).expect("cert");
        let key = PrivateKeyDer::Pkcs8(cert.key_pair.serialize_der().into());
        let server_config = rustls::ServerConfig::builder_with_provider(provider(server_groups))
            .with_safe_default_protocol_versions()
            .expect("versions")
            .with_no_client_auth()
            .with_single_cert(vec![cert.cert.der().clone()], key)
            .expect("server config");
        let client_provider = provider(client_groups);
        let client_config = rustls::ClientConfig::builder_with_provider(client_provider.clone())
            .with_safe_default_protocol_versions()
            .expect("versions")
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AnyCertificate(client_provider)))
            .with_no_client_auth();
        let mut client = rustls::ClientConnection::new(
            Arc::new(client_config),
            ServerName::try_from("relay.test").expect("name"),
        )
        .expect("client");
        let mut server = rustls::ServerConnection::new(Arc::new(server_config)).expect("server");
        let mut from_server = Vec::new();
        while client.is_handshaking() || server.is_handshaking() {
            let mut flight = Vec::new();
            while client.wants_write() {
                client.write_tls(&mut flight).expect("client write");
            }
            let mut rest = &flight[..];
            while !rest.is_empty() {
                server.read_tls(&mut rest).expect("server read");
            }
            server.process_new_packets().expect("server process");
            let mut flight = Vec::new();
            while server.wants_write() {
                server.write_tls(&mut flight).expect("server write");
            }
            from_server.extend_from_slice(&flight);
            let mut rest = &flight[..];
            while !rest.is_empty() {
                client.read_tls(&mut rest).expect("client read");
            }
            client.process_new_packets().expect("client process");
        }
        let read = client.negotiated_key_exchange_group().map(|g| g.name());
        (from_server, read)
    }

    #[test]
    fn the_server_hello_names_the_group_both_ends_agreed() {
        use rustls::crypto::aws_lc_rs::kx_group::{X25519, X25519MLKEM768};
        let (sent, read) = handshake(vec![X25519MLKEM768, X25519], vec![X25519MLKEM768, X25519]);
        assert_eq!(read, Some(NamedGroup::X25519MLKEM768));
        assert_eq!(tls_records_group(&sent), read);

        let (sent, read) = handshake(vec![X25519], vec![X25519MLKEM768, X25519]);
        assert_eq!(read, Some(NamedGroup::X25519));
        assert_eq!(tls_records_group(&sent), read);
    }

    #[test]
    fn a_hello_retry_request_is_skipped_for_the_server_hello_after_it() {
        use rustls::crypto::aws_lc_rs::kx_group::{SECP256R1, X25519};
        // The client sends an X25519 share only; the server wants P-256 and
        // asks again.
        let (sent, read) = handshake(vec![X25519, SECP256R1], vec![SECP256R1]);
        assert!(
            sent.windows(32).any(|w| w == HRR_RANDOM),
            "no HelloRetryRequest"
        );
        assert_eq!(read, Some(NamedGroup::secp256r1));
        assert_eq!(tls_records_group(&sent), read);
    }

    #[test]
    fn tcp_reads_the_protocol_multistream_select_accepted() {
        let frame = |s: &str| {
            let mut out = vec![u8::try_from(s.len()).expect("short")];
            out.extend_from_slice(s.as_bytes());
            out
        };
        let noise = [
            frame("/multistream/1.0.0\n"),
            frame("/noise\n"),
            vec![0, 32],
        ]
        .concat();
        assert_eq!(tcp_security(&noise), Ok(KeyExchange::Noise));

        let refused_then_yamux = [
            frame("/multistream/1.0.0\n"),
            frame("na\n"),
            frame("/yamux/1.0.0\n"),
        ]
        .concat();
        assert_eq!(
            tcp_security(&refused_then_yamux),
            Ok(KeyExchange::Protocol("/yamux/1.0.0".into()))
        );
        assert!(tcp_security(b"").is_err());
    }

    #[test]
    fn https_origins_split_into_host_and_port() {
        let parsed = |o: &str| parse_https_origin(o).expect("origin parses");
        assert_eq!(parsed("https://example.org"), ("example.org".into(), 443));
        assert_eq!(
            parsed("https://example.org:8443/health?x=1"),
            ("example.org".into(), 8443)
        );
        assert_eq!(parsed("https://[2001:db8::1]"), ("2001:db8::1".into(), 443));
        assert_eq!(
            parsed("https://[2001:db8::1]:8443/"),
            ("2001:db8::1".into(), 8443)
        );
        for bad in [
            "http://example.org",
            "example.org",
            "https://",
            "https://h:port",
        ] {
            assert!(parse_https_origin(bad).is_err(), "{bad} was accepted");
        }
    }

    #[test]
    fn the_table_labels_every_row() {
        let lines = table(&[
            Row {
                path: "TCP",
                outcome: Ok(KeyExchange::Noise),
            },
            Row {
                path: "QUIC",
                outcome: Ok(KeyExchange::Group(NamedGroup::X25519MLKEM768)),
            },
            Row {
                path: "HTTPS",
                outcome: Err("refused".into()),
            },
        ]);
        assert_eq!(
            lines,
            [
                "Key exchange negotiated:",
                "  path   key exchange     evidence",
                "  TCP    noise (X25519)   observed",
                "  QUIC   X25519MLKEM768   observed",
                "  HTTPS  -                not observed: refused",
            ]
        );
    }
}

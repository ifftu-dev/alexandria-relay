//! `alexandria-relay doctor`: start the relay from the operator's own
//! configuration and check, from a second in-process swarm, what a client
//! would see.
//!
//! The summary opens with the transports the relay runs and, when the relay
//! has a network profile that lists it, a warning if that entry's
//! `transports` disagree with its QUIC setting. Each advertised
//! external address is dialled over its own transport (TCP, or QUIC when it
//! is on), a circuit reservation is made to list the address set
//! reservations carry, the data directory is probed for writes and the admin
//! token is tried against the local HTTP listener. The first address that
//! answers on each transport is dialled once more for the key-exchange
//! table (see `src/key_exchange.rs`), with `--https-origin` as a last
//! row. The run passes when at least one advertised address answers; the
//! table never fails it.
//!
//! The dials leave from the same host, so a pass shows that the listeners,
//! the advertised addresses and the PeerId line up. It does not prove that a
//! firewall in front of the host lets outside clients in. With PROXY
//! protocol on, the relay refuses TCP connections that carry no header, so
//! the TCP dials pass only when they go through the proxy; the summary says
//! so and points at `probe`, which checks from another machine.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::Path;
use std::time::Duration;

use futures::StreamExt;
use libp2p::multiaddr::Protocol;
use libp2p::swarm::SwarmEvent;
use libp2p::{relay, tcp, tls, yamux, Multiaddr, PeerId, SwarmBuilder};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::addr::is_quic;
use crate::client::{connect, resolve, STEP_TIMEOUT};
use crate::config::{ProxyProtocol, ADMIN_TOKEN_MIN_LEN};
use crate::key_exchange;
use crate::profile::NetworkProfile;
use crate::{start, RelayConfig};

/// What a doctor run found. `Display` is the summary the binary prints.
pub struct DoctorReport {
    lines: Vec<String>,
    passed: bool,
}

impl DoctorReport {
    /// True when at least one advertised address answered. The binary
    /// exits non-zero otherwise.
    pub fn passed(&self) -> bool {
        self.passed
    }
}

impl fmt::Display for DoctorReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for line in &self.lines {
            writeln!(f, "{line}")?;
        }
        Ok(())
    }
}

/// `doctor` flags, beside the relay's own.
#[derive(clap::Args, Debug, Clone, Default, PartialEq, Eq)]
#[command(next_help_heading = "Doctor")]
pub struct DoctorArgs {
    /// An HTTPS origin (`https://host[:port]`) to add to the key-exchange
    /// table. Read from a TLS handshake that offers X25519MLKEM768 first,
    /// skips the certificate check and sends no request
    #[arg(long)]
    pub https_origin: Option<String>,
}

/// Start a relay from `config`, check it as described in the module docs,
/// shut it down and report. The relay binds the configured ports, so a relay
/// already running on them must be stopped first.
pub async fn run(config: RelayConfig, args: DoctorArgs) -> DoctorReport {
    let mut lines = vec!["alexandria-relay doctor".to_string()];
    let public_host = config.public_host.clone();
    let data_dir = config.data_dir.clone();
    let admin_token = config.admin_token.clone();
    let quic = config.quic;
    let proxy_protocol = config.tcp_proxy_protocol;
    let network_profile = config.network_profile.clone();

    let handle = match start(config).await {
        Ok(handle) => handle,
        Err(e) => {
            lines.push(format!("FAIL  the relay did not start: {e}"));
            return DoctorReport {
                lines,
                passed: false,
            };
        }
    };
    let peer_id = handle.peer_id();
    lines.push(format!("PeerId: {peer_id}"));
    lines.push(format!(
        "Protocol namespace: {}",
        handle.protocol_namespace()
    ));
    lines.push(transport_line(quic, proxy_protocol));
    // `start` has already read and validated the profile.
    if let Some(warning) = network_profile
        .and_then(|path| NetworkProfile::load(&path).ok())
        .and_then(|profile| profile.transport_mismatch(&peer_id, quic))
    {
        lines.push(format!("WARN  {warning}"));
    }
    if proxy_protocol == ProxyProtocol::V2 {
        lines.push(PROXY_NOTE.to_string());
    }

    // ── Advertised addresses ─────────────────────────────────────────
    let mut reachable_tcp = None;
    let mut reachable_quic = None;
    let mut reachable = 0usize;
    let advertised: Vec<Multiaddr> = handle
        .external_addrs()
        .iter()
        .filter(|a| quic || !is_quic(a))
        .cloned()
        .collect();
    if public_host.is_none() {
        lines.push(
            "FAIL  no external host: set --public-host (RELAY_PUBLIC_HOST). Without it the \
             relay advertises no address, reservations carry none and there is nothing to dial"
                .to_string(),
        );
    } else {
        lines.push(format!(
            "Advertised addresses ({}), dialled from a second swarm:",
            advertised.len()
        ));
        for addr in &advertised {
            match dial(peer_id, addr).await {
                Ok(dialled) => {
                    reachable += 1;
                    let is_tcp = dialled.iter().any(|p| matches!(p, Protocol::Tcp(_)));
                    let first = if is_tcp {
                        &mut reachable_tcp
                    } else {
                        &mut reachable_quic
                    };
                    if first.is_none() {
                        *first = Some(dialled.clone());
                    }
                    lines.push(format!("  ok    {addr} (dialled {dialled})"));
                }
                Err(e) => lines.push(format!("  FAIL  {addr}: {e}")),
            }
        }
        lines.push(format!(
            "Reachable on {reachable} of {} advertised addresses",
            advertised.len()
        ));
    }

    // ── Reservation address set ──────────────────────────────────────
    match &reachable_tcp {
        Some(addr) => match reserve(peer_id, addr).await {
            Ok(relayed) => {
                lines.push(format!(
                    "Reservation accepted; it carries {} address(es):",
                    relayed.len()
                ));
                lines.extend(relayed.iter().map(|a| format!("  {a}")));
            }
            Err(e) => lines.push(format!("FAIL  reservation through {addr}: {e}")),
        },
        None => lines.push("Reservation: skipped, no advertised TCP address answered".to_string()),
    }

    // ── Key exchange ─────────────────────────────────────────────────
    let dials = [("TCP", reachable_tcp), ("QUIC", reachable_quic)]
        .into_iter()
        .filter_map(|(path, addr)| Some((path, addr?)))
        .collect();
    lines.extend(key_exchange::report(peer_id, dials, args.https_origin.as_deref()).await);

    // ── Data directory ───────────────────────────────────────────────
    match probe_writable(&data_dir) {
        Ok(()) => lines.push(format!("data directory {}: writable", data_dir.display())),
        Err(e) => lines.push(format!(
            "FAIL  data directory {}: not writable ({e}); receipts are disabled",
            data_dir.display()
        )),
    }

    // ── Admin token ──────────────────────────────────────────────────
    let http = loopback(handle.http_addr());
    let token_line = match admin_token.as_deref().map(str::trim) {
        None | Some("") => {
            "admin token: not configured (/metrics, /peers and /health/alerts answer 404)"
                .to_string()
        }
        Some(token) if token.len() < ADMIN_TOKEN_MIN_LEN => format!(
            "FAIL  admin token: configured, but shorter than {ADMIN_TOKEN_MIN_LEN} characters, \
             so refused"
        ),
        Some(token) => {
            match http_status(http, "/metrics", token).await {
                Ok(200) => format!("admin token: configured, accepted by http://{http}/metrics"),
                Ok(status) => {
                    format!("FAIL  admin token: configured, but http://{http}/metrics answered {status}")
                }
                Err(e) => format!("FAIL  admin token: configured, but http://{http} failed: {e}"),
            }
        }
    };
    lines.push(token_line);

    handle.shutdown().await;

    let passed = public_host.is_some() && reachable > 0;
    lines.push(if passed {
        "Result: reachable".to_string()
    } else {
        "Result: NOT reachable on any advertised address".to_string()
    });
    DoctorReport { lines, passed }
}

/// The transports the relay runs, as one summary line.
fn transport_line(quic: bool, proxy_protocol: ProxyProtocol) -> String {
    let quic = if quic { "on" } else { "off" };
    format!("Transports: TCP (PROXY protocol {proxy_protocol}), QUIC {quic}")
}

/// Printed under the transport line when PROXY protocol is on.
const PROXY_NOTE: &str = "Note: PROXY protocol is on, so the relay refuses TCP connections \
    without a header. The TCP dials below pass only when they go through the proxy; check \
    from another machine with `alexandria-relay probe --host <public host>`";

/// Dial `peer` on `addr` from a fresh swarm. Returns the address dialled.
async fn dial(peer: PeerId, addr: &Multiaddr) -> Result<Multiaddr, String> {
    let target = resolve(addr).await?;
    connect(peer, target.clone()).await?;
    Ok(target)
}

/// Make a circuit reservation with `peer` at `addr` and return the relayed
/// addresses it produced.
async fn reserve(peer: PeerId, addr: &Multiaddr) -> Result<Vec<Multiaddr>, String> {
    let mut swarm = SwarmBuilder::with_new_identity()
        .with_tokio()
        .with_tcp(
            tcp::Config::default(),
            tls::Config::new,
            yamux::Config::default,
        )
        .map_err(|e| e.to_string())?
        .with_relay_client(tls::Config::new, yamux::Config::default)
        .map_err(|e| e.to_string())?
        .with_behaviour(|_, relay_client| relay_client)
        .map_err(|e| e.to_string())?
        .with_swarm_config(|c| c.with_idle_connection_timeout(STEP_TIMEOUT))
        .build();
    let circuit = addr
        .clone()
        .with(Protocol::P2p(peer))
        .with(Protocol::P2pCircuit);
    let listener = swarm.listen_on(circuit).map_err(|e| e.to_string())?;
    let mut relayed = Vec::new();
    let mut accepted = false;
    let outcome = async {
        loop {
            match swarm.select_next_some().await {
                SwarmEvent::NewListenAddr {
                    listener_id,
                    address,
                } if listener_id == listener => {
                    relayed.push(address);
                    if accepted {
                        return Ok(());
                    }
                }
                SwarmEvent::Behaviour(relay::client::Event::ReservationReqAccepted { .. }) => {
                    accepted = true;
                    if !relayed.is_empty() {
                        return Ok(());
                    }
                }
                SwarmEvent::ListenerClosed {
                    listener_id,
                    reason,
                    ..
                } if listener_id == listener => {
                    return Err(format!("refused: {reason:?}"));
                }
                _ => {}
            }
        }
    };
    tokio::time::timeout(STEP_TIMEOUT, outcome)
        .await
        .map_err(|_| format!("no answer within {STEP_TIMEOUT:?}"))??;
    // The reservation's addresses arrive as one listen event each; collect
    // the rest of the set.
    let rest = async {
        loop {
            if let SwarmEvent::NewListenAddr {
                listener_id,
                address,
            } = swarm.select_next_some().await
            {
                if listener_id == listener {
                    relayed.push(address);
                }
            }
        }
    };
    let _ = tokio::time::timeout(Duration::from_millis(500), rest).await;
    Ok(relayed)
}

/// Create and remove a file in `dir`. The store's write-ahead log puts
/// files beside the database, so the directory itself must be writable.
fn probe_writable(dir: &Path) -> std::io::Result<()> {
    let probe = dir.join(format!(".doctor-probe-{}", rand::random::<u64>()));
    std::fs::write(&probe, b"probe")?;
    std::fs::remove_file(&probe)
}

/// A wildcard bind address replaced by the loopback address of its family.
fn loopback(addr: SocketAddr) -> SocketAddr {
    let ip = match addr.ip() {
        IpAddr::V4(ip) if ip.is_unspecified() => IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V6(ip) if ip.is_unspecified() => IpAddr::V6(Ipv6Addr::LOCALHOST),
        ip => ip,
    };
    SocketAddr::new(ip, addr.port())
}

/// The status code of `GET path` with a bearer token.
async fn http_status(addr: SocketAddr, path: &str, token: &str) -> Result<u16, String> {
    let request = async {
        let mut stream = tokio::net::TcpStream::connect(addr).await?;
        let req = format!(
            "GET {path} HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {token}\r\n\
             Connection: close\r\n\r\n"
        );
        stream.write_all(req.as_bytes()).await?;
        let mut raw = Vec::new();
        stream.read_to_end(&mut raw).await?;
        Ok::<_, std::io::Error>(String::from_utf8_lossy(&raw).into_owned())
    };
    let head = tokio::time::timeout(STEP_TIMEOUT, request)
        .await
        .map_err(|_| "no answer in time".to_string())?
        .map_err(|e| e.to_string())?;
    head.split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| format!("not an HTTP response: {head:?}"))
}

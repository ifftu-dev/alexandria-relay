//! `alexandria-relay probe`: check a running relay from another machine, the
//! way a client reaches it.
//!
//! The probe dials the relay over TCP (and QUIC with `--quic`) from a fresh
//! client swarm. When the expected PeerId comes from a network profile whose
//! entry lists `transports`, it dials every transport the entry lists
//! instead, plus QUIC with `--quic`; an entry without the field is probed as
//! before, over TCP unless `--quic` is given. A transport passes when the
//! connection is established with the expected PeerId and the relay's
//! Identify arrives with the Alexandria protocol version, so a pass means an
//! Alexandria relay answered, not just an open port. Each transport is
//! retried until `--timeout-secs`, so a machine still booting after a deploy
//! is not reported as down. Each transport that passed is dialled once more
//! for the key-exchange table (see `src/key_exchange.rs`), with
//! `--https-origin` as a last row; the table never fails the probe.
//!
//! The probe starts no relay, needs no relay secrets and writes nothing to
//! disk.

use std::fmt;
use std::future::Future;
use std::net::IpAddr;
use std::path::PathBuf;
use std::time::Duration;

use futures::StreamExt;
use libp2p::multiaddr::Protocol;
use libp2p::swarm::dial_opts::DialOpts;
use libp2p::swarm::{DialError, SwarmEvent};
use libp2p::{identify, Multiaddr, PeerId};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::Instant;

use crate::client::{client_swarm, resolve, STEP_TIMEOUT};
use crate::config::DEFAULT_PORT;
use crate::key_exchange;
use crate::profile::{validate_protocol_namespace, NetworkProfile, Transport, WireProtocols};

/// Pause between attempts on one transport.
const RETRY_PAUSE: Duration = Duration::from_secs(1);

/// `probe` flags. `--port`, `--network-profile` and `--quic` shadow the
/// relay's global flags of the same name; [`crate::Cli::parse_args`] keeps the relay's
/// variables out of them.
#[derive(clap::Args, Debug, Clone, PartialEq, Eq)]
#[command(next_help_heading = "Probe")]
pub struct ProbeArgs {
    /// The relay's DNS name, or an IPv4 or IPv6 address. A name is dialled
    /// over IPv4 (`/dns4`), an address over its own family
    #[arg(long)]
    pub host: String,

    /// The relay's libp2p port, for TCP and QUIC alike
    #[arg(long, default_value_t = DEFAULT_PORT)]
    pub port: u16,

    /// The PeerId the relay must answer with
    #[arg(long)]
    pub peer_id: Option<PeerId>,

    /// Network profile JSON to take the expected PeerId and protocol
    /// namespace from: the relay entry whose `dns_name` equals --host. Used
    /// when --peer-id is not given; the transports to dial then default to
    /// the entry's `transports`
    #[arg(long)]
    pub network_profile: Option<PathBuf>,

    /// Protocol namespace (`/alexandria/<network_id>`) expected in the
    /// relay's Identify version (`{protocol_namespace}/id/1.0`). Taken from
    /// --network-profile when set; required when --network-profile is unset
    #[arg(long)]
    pub protocol_namespace: Option<String>,

    /// The relay's plain-HTTP `/health` URL (`http://host:9090/health`), to
    /// take the expected PeerId from when neither --peer-id nor
    /// --network-profile is given. The identity is then the relay's own
    /// claim, not pinned. HTTPS is not supported
    #[arg(long)]
    pub health_url: Option<String>,

    /// Also dial QUIC, whatever the network profile entry lists. Leave it
    /// off for relays on Fly, which carry no QUIC
    #[arg(long)]
    pub quic: bool,

    /// How long each transport is retried before it fails, in seconds
    #[arg(long, default_value_t = 120, value_parser = clap::value_parser!(u64).range(1..))]
    pub timeout_secs: u64,

    /// An HTTPS origin (`https://host[:port]`) to add to the key-exchange
    /// table. Read from a TLS handshake that offers X25519MLKEM768 first,
    /// skips the certificate check and sends no request
    #[arg(long)]
    pub https_origin: Option<String>,
}

impl ProbeArgs {
    /// Undo what clap copied in from the relay's global flags of the same
    /// name: a value whose source is an environment variable came from
    /// `RELAY_PORT`, `RELAY_NETWORK_PROFILE` or `RELAY_QUIC`, since these
    /// flags read none.
    pub(crate) fn drop_inherited_env(&mut self, matches: &clap::ArgMatches) {
        use clap::parser::ValueSource::EnvVariable;
        if matches.value_source("port") == Some(EnvVariable) {
            self.port = DEFAULT_PORT;
        }
        if matches.value_source("network_profile") == Some(EnvVariable) {
            self.network_profile = None;
        }
        if matches.value_source("protocol_namespace") == Some(EnvVariable) {
            self.protocol_namespace = None;
        }
        if matches.value_source("quic") == Some(EnvVariable) {
            self.quic = false;
        }
    }
}

/// What a probe run found. `Display` is what the binary prints.
pub struct ProbeReport {
    lines: Vec<String>,
    passed: bool,
}

impl ProbeReport {
    /// True when every requested transport passed. The binary exits
    /// non-zero otherwise.
    pub fn passed(&self) -> bool {
        self.passed
    }
}

impl fmt::Display for ProbeReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for line in &self.lines {
            writeln!(f, "{line}")?;
        }
        Ok(())
    }
}

/// `host` dialled on `port` over `transport`, without `/p2p`.
fn transport_addr(transport: Transport, host: &Host, port: u16) -> Multiaddr {
    let mut addr = Multiaddr::empty().with(host.protocol());
    match transport {
        Transport::Tcp => addr.push(Protocol::Tcp(port)),
        Transport::Quic => {
            addr.push(Protocol::Udp(port));
            addr.push(Protocol::QuicV1);
        }
    }
    addr
}

/// The transports to dial: those the profile entry lists when it lists any
/// (`listed`), else TCP; plus QUIC when `quic` (the `--quic` flag).
fn probe_transports(listed: Option<&[Transport]>, quic: bool) -> Vec<Transport> {
    let mut transports = listed.map_or_else(|| vec![Transport::Tcp], <[_]>::to_vec);
    // The profile reader guarantees `tcp` is listed; dial it first.
    transports.sort_by_key(|t| *t != Transport::Tcp);
    if quic && !transports.contains(&Transport::Quic) {
        transports.push(Transport::Quic);
    }
    transports
}

/// `--host`, parsed.
enum Host {
    Ip(IpAddr),
    Dns(String),
}

impl Host {
    fn parse(host: &str) -> Self {
        let bare = host
            .strip_prefix('[')
            .and_then(|h| h.strip_suffix(']'))
            .unwrap_or(host);
        match bare.parse::<IpAddr>() {
            Ok(ip) => Host::Ip(ip),
            Err(_) => Host::Dns(host.to_string()),
        }
    }

    fn protocol(&self) -> Protocol<'static> {
        match self {
            Host::Ip(IpAddr::V4(ip)) => Protocol::Ip4(*ip),
            Host::Ip(IpAddr::V6(ip)) => Protocol::Ip6(*ip),
            Host::Dns(name) => Protocol::Dns4(name.clone().into()),
        }
    }
}

/// Probe the relay `args` describe and report.
pub async fn run(args: ProbeArgs) -> ProbeReport {
    let mut lines = vec![format!(
        "alexandria-relay probe: {} port {}",
        args.host, args.port
    )];
    let (expected, listed, expected_identify) = match expected_peer(&args).await {
        Ok(Expected {
            peer,
            source,
            transports,
            identify_protocol,
        }) => {
            lines.push(format!("Expected PeerId: {peer} ({source})"));
            (peer, transports, identify_protocol)
        }
        Err(reason) => {
            lines.push(format!("FAIL  expected PeerId: {reason}"));
            return ProbeReport {
                lines,
                passed: false,
            };
        }
    };

    let host = Host::parse(&args.host);
    let timeout = Duration::from_secs(args.timeout_secs);
    let transports = probe_transports(listed.as_deref(), args.quic);
    if let Some(listed) = &listed {
        let listed: Vec<&str> = listed.iter().map(|t| t.as_str()).collect();
        lines.push(format!(
            "Transports listed in the network profile: {}",
            listed.join(", ")
        ));
    }
    let checks = transports.iter().map(|&transport| {
        let addr = transport_addr(transport, &host, args.port);
        let expected_identify = expected_identify.as_str();
        async move {
            let outcome = retry(timeout, || attempt(expected, &addr, expected_identify)).await;
            (transport, addr, outcome.map(|((), attempts)| attempts))
        }
    });
    let mut passed = true;
    let mut answered = Vec::new();
    for (transport, addr, outcome) in futures::future::join_all(checks).await {
        let shown = addr.clone().with(Protocol::P2p(expected));
        let label = transport.as_str();
        match outcome {
            Ok(attempts) => {
                lines.push(format!(
                    "PASS  {label:<4}  {shown} (Identify {expected_identify}, \
                     attempt {attempts})"
                ));
                answered.push((transport, addr));
            }
            Err(reason) => {
                passed = false;
                lines.push(format!("FAIL  {label:<4}  {shown}: {reason}"));
            }
        }
    }

    // Each transport that passed is dialled once more for the table, which
    // never fails the probe.
    let dials = answered
        .into_iter()
        .map(|(transport, addr)| {
            let path = match transport {
                Transport::Tcp => "TCP",
                Transport::Quic => "QUIC",
            };
            (path, addr)
        })
        .collect();
    lines.extend(key_exchange::report(expected, dials, args.https_origin.as_deref()).await);
    ProbeReport { lines, passed }
}

/// The relay the probe expects to answer.
struct Expected {
    /// The PeerId it must answer with.
    peer: PeerId,
    /// Where `peer` came from, as the report shows it.
    source: String,
    /// The transports its network profile entry lists, when the PeerId came
    /// from a profile whose entry has the field.
    transports: Option<Vec<Transport>>,
    /// The Identify protocol version it must report (`{protocol_namespace}/id/1.0`).
    identify_protocol: String,
}

fn resolve_identify_protocol(
    profile: Option<&NetworkProfile>,
    explicit_namespace: Option<&str>,
) -> Result<String, String> {
    let namespace = match (profile, explicit_namespace) {
        (Some(profile), None) => profile.protocol_namespace.clone(),
        (Some(profile), Some(explicit)) => {
            let validated = validate_protocol_namespace(explicit).map_err(|e| e.to_string())?;
            if validated != profile.protocol_namespace {
                return Err(format!(
                    "--protocol-namespace {validated:?} does not match network profile \
                     protocol_namespace {:?}",
                    profile.protocol_namespace
                ));
            }
            validated
        }
        (None, Some(explicit)) => {
            validate_protocol_namespace(explicit).map_err(|e| e.to_string())?
        }
        (None, None) => {
            return Err(
                "give --network-profile or --protocol-namespace so probe knows the expected \
                 Identify protocol version"
                    .to_string(),
            );
        }
    };
    WireProtocols::for_namespace(&namespace)
        .map(|p| p.identify)
        .map_err(|e| e.to_string())
}

/// The PeerId the relay must answer with, and where it came from: in order
/// of precedence `--peer-id`, `--network-profile`, `--health-url`.
async fn expected_peer(args: &ProbeArgs) -> Result<Expected, String> {
    if let Some(peer) = args.peer_id {
        let profile = match &args.network_profile {
            Some(path) => Some(NetworkProfile::load(path).map_err(|e| e.to_string())?),
            None => None,
        };
        let identify_protocol =
            resolve_identify_protocol(profile.as_ref(), args.protocol_namespace.as_deref())?;
        return Ok(Expected {
            peer,
            source: "from --peer-id".to_string(),
            transports: None,
            identify_protocol,
        });
    }
    if let Some(path) = &args.network_profile {
        let profile = NetworkProfile::load(path).map_err(|e| e.to_string())?;
        let identify_protocol =
            resolve_identify_protocol(Some(&profile), args.protocol_namespace.as_deref())?;
        let relay = profile
            .relays
            .iter()
            .find(|r| r.dns_name == args.host)
            .ok_or_else(|| {
                format!(
                    "the network profile {} has no relay with dns_name {}",
                    path.display(),
                    args.host
                )
            })?;
        return Ok(Expected {
            peer: relay.peer_id,
            source: format!("from the network profile {}", path.display()),
            transports: relay.listed_transports.clone(),
            identify_protocol,
        });
    }
    if let Some(url) = &args.health_url {
        let identify_protocol =
            resolve_identify_protocol(None, args.protocol_namespace.as_deref())?;
        let peer = peer_from_health(url, Duration::from_secs(args.timeout_secs)).await?;
        return Ok(Expected {
            peer,
            source: format!("from {url}; not pinned: the relay's own claim is trusted"),
            transports: None,
            identify_protocol,
        });
    }
    Err("give --peer-id, --network-profile or --health-url".to_string())
}

/// The `peer_id` the relay's `/health` at `url` reports, retried like a dial
/// until `timeout`.
async fn peer_from_health(url: &str, timeout: Duration) -> Result<PeerId, String> {
    let (host, port, path) = parse_http_url(url)?;
    retry(timeout, || fetch_peer_id(&host, port, &path))
        .await
        .map(|(peer, _)| peer)
        .map_err(|e| format!("{url}: {e}"))
}

/// `http://host[:port][/path]` split into its parts. Host may be a bracketed
/// IPv6 address.
fn parse_http_url(url: &str) -> Result<(String, u16, String), String> {
    let rest = url.strip_prefix("http://").ok_or_else(|| {
        format!("{url}: only http:// URLs are supported; give --peer-id or --network-profile")
    })?;
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    let (host, port) = match authority.rsplit_once(':') {
        Some((host, port)) if !port.contains(']') => (
            host,
            port.parse()
                .map_err(|_| format!("{url}: invalid port {port:?}"))?,
        ),
        _ => (authority, 80),
    };
    let host = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    if host.is_empty() {
        return Err(format!("{url}: no host"));
    }
    Ok((host.to_string(), port, path.to_string()))
}

/// One `GET path` on `host:port`, read for the JSON body's `peer_id`.
async fn fetch_peer_id(host: &str, port: u16, path: &str) -> Result<PeerId, AttemptError> {
    let retry = |e: std::io::Error| AttemptError::Retry(e.to_string());
    let mut stream = tokio::net::TcpStream::connect((host, port))
        .await
        .map_err(retry)?;
    let host_header = if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };
    let request =
        format!("GET {path} HTTP/1.1\r\nHost: {host_header}\r\nConnection: close\r\n\r\n");
    stream.write_all(request.as_bytes()).await.map_err(retry)?;
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.map_err(retry)?;
    let raw = String::from_utf8_lossy(&raw);
    let (head, body) = raw.split_once("\r\n\r\n").unwrap_or((&raw, ""));
    let status = head.split_whitespace().nth(1).unwrap_or_default();
    if status != "200" {
        return Err(AttemptError::Retry(format!("answered {status:?}")));
    }
    let json: serde_json::Value = serde_json::from_str(body)
        .map_err(|e| AttemptError::Final(format!("not a /health JSON body: {e}")))?;
    json.get("peer_id")
        .and_then(|v| v.as_str())
        .ok_or_else(|| AttemptError::Final("no peer_id in the /health body".to_string()))?
        .parse()
        .map_err(|e| AttemptError::Final(format!("invalid peer_id in the /health body: {e}")))
}

/// Why one attempt failed.
#[derive(Debug, thiserror::Error)]
enum AttemptError {
    /// Worth retrying: nothing answered yet, or the connection dropped.
    #[error("{0}")]
    Retry(String),
    /// Something answered, and it is not the expected relay.
    #[error("{0}")]
    Final(String),
}

/// Run `attempt` until it succeeds, fails for good or `timeout` runs out.
/// Each try gets at most [`STEP_TIMEOUT`]. Returns the value and the number
/// of the try that produced it.
async fn retry<T, F, Fut>(timeout: Duration, mut attempt: F) -> Result<(T, u32), String>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<T, AttemptError>>,
{
    let deadline = Instant::now() + timeout;
    let mut attempts = 0u32;
    loop {
        attempts += 1;
        let left = deadline.saturating_duration_since(Instant::now());
        let error = match tokio::time::timeout(left.min(STEP_TIMEOUT), attempt()).await {
            Ok(Ok(value)) => return Ok((value, attempts)),
            Ok(Err(AttemptError::Final(reason))) => return Err(reason),
            Ok(Err(AttemptError::Retry(reason))) => reason,
            Err(_) => "no answer".to_string(),
        };
        if Instant::now() + RETRY_PAUSE >= deadline {
            return Err(format!(
                "{error} (gave up after {attempts} attempt(s) in {}s)",
                timeout.as_secs()
            ));
        }
        tokio::time::sleep(RETRY_PAUSE).await;
    }
}

/// One dial of `addr` from a fresh swarm, through to the relay's Identify.
async fn attempt(
    expected: PeerId,
    addr: &Multiaddr,
    expected_identify: &str,
) -> Result<(), AttemptError> {
    let target = resolve(addr).await.map_err(AttemptError::Retry)?;
    let mut swarm = client_swarm(|key| {
        identify::Behaviour::new(identify::Config::new(
            expected_identify.to_string(),
            key.public(),
        ))
    })
    .map_err(AttemptError::Final)?;
    swarm
        .dial(DialOpts::peer_id(expected).addresses(vec![target]).build())
        .map_err(|e| AttemptError::Retry(e.to_string()))?;
    loop {
        match swarm.select_next_some().await {
            SwarmEvent::Behaviour(identify::Event::Received { peer_id, info, .. })
                if peer_id == expected =>
            {
                return if info.protocol_version == expected_identify {
                    Ok(())
                } else {
                    Err(AttemptError::Final(format!(
                        "not an Alexandria relay: Identify protocol version {:?}, \
                         expected {expected_identify:?}",
                        info.protocol_version
                    )))
                };
            }
            SwarmEvent::Behaviour(identify::Event::Error { error, .. }) => {
                return Err(AttemptError::Retry(format!("Identify failed: {error}")));
            }
            SwarmEvent::OutgoingConnectionError {
                error: DialError::WrongPeerId { obtained, .. },
                ..
            } => {
                return Err(AttemptError::Final(format!(
                    "PeerId mismatch: expected {expected}, got {obtained}"
                )));
            }
            SwarmEvent::OutgoingConnectionError { error, .. } => {
                return Err(AttemptError::Retry(error.to_string()));
            }
            SwarmEvent::ConnectionClosed { cause, .. } => {
                let cause = cause.map(|c| format!(": {c}")).unwrap_or_default();
                return Err(AttemptError::Retry(format!(
                    "connection closed before Identify arrived{cause}"
                )));
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parsed(url: &str) -> (String, u16, String) {
        parse_http_url(url).expect("URL parses")
    }

    #[test]
    fn health_urls_split_into_host_port_and_path() {
        assert_eq!(
            parsed("http://relay.example.org:9090/health"),
            ("relay.example.org".into(), 9090, "/health".into())
        );
        assert_eq!(
            parsed("http://relay.example.org"),
            ("relay.example.org".into(), 80, "/".into())
        );
        assert_eq!(
            parsed("http://[2001:db8::1]:9090/health"),
            ("2001:db8::1".into(), 9090, "/health".into())
        );
        assert_eq!(
            parsed("http://[2001:db8::1]/health"),
            ("2001:db8::1".into(), 80, "/health".into())
        );
    }

    #[test]
    fn health_urls_other_than_plain_http_are_refused() {
        for url in [
            "https://relay.example.org/health",
            "relay.example.org/health",
            "http://:9090/health",
            "http://relay.example.org:port/health",
        ] {
            assert!(parse_http_url(url).is_err(), "{url} was accepted");
        }
    }

    #[test]
    fn hosts_dial_as_dns4_or_their_own_ip_family() {
        let addr =
            |host: &str| transport_addr(Transport::Tcp, &Host::parse(host), 4001).to_string();
        assert_eq!(
            addr("relay.example.org"),
            "/dns4/relay.example.org/tcp/4001"
        );
        assert_eq!(addr("192.0.2.1"), "/ip4/192.0.2.1/tcp/4001");
        assert_eq!(addr("2001:db8::1"), "/ip6/2001:db8::1/tcp/4001");
        assert_eq!(addr("[2001:db8::1]"), "/ip6/2001:db8::1/tcp/4001");
        assert_eq!(
            transport_addr(Transport::Quic, &Host::parse("relay.example.org"), 4001).to_string(),
            "/dns4/relay.example.org/udp/4001/quic-v1"
        );
    }

    #[test]
    fn transports_come_from_the_profile_entry_and_quic_adds_quic() {
        use Transport::{Quic, Tcp};
        // No entry list (no profile, or an entry without the field): TCP,
        // plus QUIC on request, as before the field.
        assert_eq!(probe_transports(None, false), [Tcp]);
        assert_eq!(probe_transports(None, true), [Tcp, Quic]);
        // An entry list is dialled whole.
        assert_eq!(probe_transports(Some(&[Tcp]), false), [Tcp]);
        assert_eq!(probe_transports(Some(&[Tcp, Quic]), false), [Tcp, Quic]);
        assert_eq!(probe_transports(Some(&[Quic, Tcp]), false), [Tcp, Quic]);
        // `--quic` still adds QUIC, once.
        assert_eq!(probe_transports(Some(&[Tcp]), true), [Tcp, Quic]);
        assert_eq!(probe_transports(Some(&[Tcp, Quic]), true), [Tcp, Quic]);
    }
}

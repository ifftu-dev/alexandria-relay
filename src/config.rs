//! Relay configuration: the [`RelayConfig`] that [`crate::start`] takes, the
//! [`Limits`] inside it, and the command-line parser ([`Cli`]) that builds
//! both from flags and `RELAY_*` environment variables.
//!
//! Every default below is the value the relay ran with when these were
//! compile-time constants. Adding a tunable means a field on [`Limits`] (or
//! [`RelayConfig`]), a `DEFAULT_*` constant, a flag on [`Cli`], and a line in
//! [`Cli::into_config`].

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::num::NonZeroUsize;
use std::path::PathBuf;
use std::str::FromStr;
use std::time::Duration;

use axum::http::HeaderName;
use clap::Parser;
use libp2p::identity::Keypair;
use zeroize::Zeroizing;

// ── Defaults ─────────────────────────────────────────────────────────

/// The libp2p TCP listen port, and the QUIC (UDP) one.
pub const DEFAULT_PORT: u16 = 4001;

/// The HTTP health, metrics and lookup port.
pub const DEFAULT_METRICS_PORT: u16 = 9090;

/// Where the receipt store and DHT record mirror live.
pub const DEFAULT_DATA_DIR: &str = "./relay-data";

/// Maximum total concurrent connections the relay will accept.
pub const DEFAULT_MAX_CONNECTIONS: u32 = 1024;

/// Maximum concurrent connections from a single peer.
/// Allows TCP+QUIC × inbound/outbound × small reconnect overlap.
pub const DEFAULT_MAX_CONNECTIONS_PER_PEER: u32 = 8;

/// Maximum concurrent connections from a single IP address.
/// Households / shared NATs commonly carry 5-10 simultaneous peers.
pub const DEFAULT_MAX_CONNECTIONS_PER_IP: usize = 32;

/// Maximum incoming connections still in the transport handshake.
///
/// The established-connection limits apply only after TLS and the muxer
/// have been negotiated, so without this a flood of half-open connections
/// holds handshake state with no ceiling at all.
pub const DEFAULT_MAX_PENDING_INCOMING: u32 = 256;

/// Maximum incoming QUIC connections still in the handshake, a budget of
/// their own below [`DEFAULT_MAX_PENDING_INCOMING`].
///
/// QUIC runs over UDP, whose source addresses are spoofable, so a QUIC
/// handshake flood is cheap. Its own budget keeps it from using up the
/// pending slots TCP needs.
pub const DEFAULT_QUIC_MAX_PENDING_INCOMING: u32 = 64;

/// QUIC receive window per stream, in bytes (quinn's default is 10 MB).
///
/// A relayed circuit is one stream, so this caps a circuit's QUIC throughput
/// near 256 KiB per round trip, which is plenty for relayed traffic.
pub const DEFAULT_QUIC_MAX_STREAM_DATA: u32 = 256 * 1024;

/// QUIC receive window per connection, in bytes (quinn's default is 15 MB).
/// At [`DEFAULT_MAX_CONNECTIONS`] that bounds receive buffers at 512 MiB.
pub const DEFAULT_QUIC_MAX_CONNECTION_DATA: u32 = 512 * 1024;

/// How long a QUIC handshake may take, in seconds (libp2p's default).
/// Shorter values hurt lossy mobile links.
pub const DEFAULT_QUIC_HANDSHAKE_TIMEOUT_SECS: u64 = 5;

/// Maximum new connections from a single IP per rate window.
pub const DEFAULT_MAX_NEW_CONNECTIONS_PER_IP: usize = 32;

/// Rate window for IP-level connection rate limiting, in seconds.
pub const DEFAULT_IP_RATE_WINDOW_SECS: u64 = 60;

/// Maximum username-receipt requests one peer may make per receipt window.
///
/// Generating a fresh DID and a valid claim signature is free and
/// offline, so without this a single connection can receipt the entire viable
/// `[a-z0-9_]{3,32}` namespace — and because only the owner can release a
/// name, squatted names never free up. A real client claims a username once
/// and refreshes it rarely, so this is far above legitimate use.
pub const DEFAULT_RECEIPT_LIMIT: usize = 5;

/// Rate window for username-receipt requests, in seconds.
pub const DEFAULT_RECEIPT_WINDOW_SECS: u64 = 60;

/// Maximum `/username/:name` lookups one client IP may make per lookup window.
///
/// The lookup is public by design — clients resolve names against it — but
/// without a limit the whole registry (username → DID → first-seen time, for
/// every user) is enumerable for the cost of a loop, and every hit is a
/// SQLite read on the same listener the relay's real work shares. A person
/// checking a handful of names never comes near this.
pub const DEFAULT_LOOKUP_LIMIT: usize = 30;

/// Rate window for `/username/:name` lookups, in seconds.
pub const DEFAULT_LOOKUP_WINDOW_SECS: u64 = 60;

/// Cap on tracked client IPs for the lookup limiter, so the map cannot
/// itself become the memory leak.
pub const DEFAULT_LOOKUP_MAX_TRACKED: usize = 10_000;

/// How long the HTTP listener waits for a request's headers, in seconds.
///
/// Counted from when the server starts reading a request, including on an
/// idle keep-alive connection, so a client that opens a socket and sends
/// nothing (or trickles bytes) holds a connection slot for at most this long.
pub const DEFAULT_HTTP_HEADER_READ_TIMEOUT_SECS: u64 = 10;

/// How long an HTTP request may take from headers received to response, in
/// seconds. Every route is a map read or a single-row SQLite query, so this
/// only fires when something is badly wrong; the client gets a 503.
pub const DEFAULT_HTTP_REQUEST_TIMEOUT_SECS: u64 = 15;

/// Maximum concurrent HTTP connections. Further connections wait in the
/// listen backlog until one closes, so a flood of slow clients cannot grow
/// memory or file descriptors without bound.
pub const DEFAULT_HTTP_MAX_CONNECTIONS: usize = 256;

/// How long an inbound TCP connection has to send its PROXY protocol header,
/// in seconds, when `--tcp-proxy-protocol v2` is on. Fly's proxy writes the
/// header as soon as it connects, so this only fires for sockets that did
/// not come through the proxy.
pub const DEFAULT_PROXY_HEADER_TIMEOUT_SECS: u64 = 5;

/// The header the Fly proxy writes the client address into. The value
/// `--trusted-proxy-header` takes when given without one.
pub const FLY_CLIENT_IP_HEADER: &str = "fly-client-ip";

/// Shortest `RELAY_ADMIN_TOKEN` the relay accepts. A shorter one is refused
/// and the operational routes stay off, since a guessable token reads as
/// protection without giving any.
pub const ADMIN_TOKEN_MIN_LEN: usize = 16;

/// How long an idle connection stays open before being reaped, in seconds.
pub const DEFAULT_IDLE_TIMEOUT_SECS: u64 = 600;

/// Kademlia query timeout, in seconds.
pub const DEFAULT_KAD_QUERY_TIMEOUT_SECS: u64 = 60;

/// Kademlia replication factor (k-buckets).
pub const DEFAULT_KAD_REPLICATION_FACTOR: usize = 20;

/// Maximum number of records in the Kademlia memory store and its disk mirror.
/// 16k × 64 KB ≈ 1 GB worst case — fits a 1 GB machine with headroom.
pub const DEFAULT_KAD_MAX_RECORDS: usize = 16_384;

/// Maximum size of a single Kademlia record value, in bytes.
pub const DEFAULT_KAD_MAX_RECORD_BYTES: usize = 65_536;

/// Relay: max number of active circuit reservations.
pub const DEFAULT_MAX_RESERVATIONS: usize = 1024;

/// Relay: max number of reservation requests per peer.
pub const DEFAULT_MAX_RESERVATIONS_PER_PEER: usize = 16;

/// Relay: how long a reservation is valid, in seconds.
pub const DEFAULT_RESERVATION_DURATION_SECS: u64 = 3600;

/// Relay: max number of active circuits (relayed connections).
pub const DEFAULT_MAX_CIRCUITS: usize = 2048;

/// Relay: max number of circuits per peer.
/// Was 16 — observer + crawlers fan-out enough simultaneous circuit dials
/// to saturate that limit, causing cascade `circuits_denied` (saw 7910:47
/// denied:accepted ratio in production). 128 leaves headroom for active
/// observers without exposing the relay to a single peer monopolising it.
pub const DEFAULT_MAX_CIRCUITS_PER_PEER: usize = 128;

/// Relay: per-circuit byte limit.
/// 2 MB was too tight for VC bundles + content sync. 128 MB still caps
/// abuse but won't truncate normal payloads.
pub const DEFAULT_MAX_CIRCUIT_BYTES: u64 = 128 * 1024 * 1024;

/// Relay: per-circuit duration limit, in seconds.
/// 120 s caused gossipsub mesh churn — every 2 min all circuits closed
/// and re-dialed. 15 min lets meshes stabilise; DCUtR (client-side) should
/// upgrade most circuits to direct connections well within this window.
pub const DEFAULT_MAX_CIRCUIT_DURATION_SECS: u64 = 900;

/// Maximum number of Identify-reported addresses added per peer.
pub const DEFAULT_MAX_IDENTIFY_ADDRS: usize = 16;

/// How often to log health status, in seconds.
pub const DEFAULT_HEALTH_LOG_INTERVAL_SECS: u64 = 300;

/// Largest username-receipt request the codec will read.
///
/// A `did:peer:4` claim carries a four-key document (~6.5 KiB base58btc),
/// a 57-character short DID, a 128-character signature, a username of at
/// most 32 characters, and the app's receipts list (about 220 bytes per
/// relay that has already countersigned). 32 KiB leaves headroom for the
/// four-key document plus dozens of relay receipts while staying well below
/// the codec's 1 MiB default, which the swarm would otherwise buffer and
/// deserialize for every request. A wire-format bound, not a tunable.
pub(crate) const USERNAME_REQUEST_MAX_BYTES: u64 = 32 * 1024;

/// What `--announce` does and does not grant, logged at startup when
/// announcing. The flag's `--help` text says the same.
pub(crate) const ANNOUNCE_SCOPE: &str = "Announcing advertises connectivity only: it grants \
    no username-receipt issuer trust, which comes from the network profile's issuer list \
    and the on-chain relay registry.";

// ── Configuration ────────────────────────────────────────────────────

/// Every limit the relay enforces. [`Limits::default`] is the set the relay
/// runs with when no flag or variable overrides it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Limits {
    pub max_connections: u32,
    pub max_connections_per_peer: u32,
    pub max_pending_incoming: u32,
    pub max_connections_per_ip: usize,
    pub max_new_connections_per_ip: usize,
    pub ip_rate_window: Duration,
    pub idle_timeout: Duration,
    /// QUIC's own handshake budget, timeout and flow-control windows.
    pub quic: QuicLimits,
    pub kad_query_timeout: Duration,
    pub kad_replication_factor: NonZeroUsize,
    pub kad_max_records: usize,
    pub kad_max_record_bytes: usize,
    pub max_reservations: usize,
    pub max_reservations_per_peer: usize,
    pub reservation_duration: Duration,
    pub max_circuits: usize,
    pub max_circuits_per_peer: usize,
    pub max_circuit_bytes: u64,
    pub max_circuit_duration: Duration,
    pub max_identify_addrs: usize,
    pub receipt_limit: usize,
    pub receipt_window: Duration,
    pub lookup_limit: usize,
    pub lookup_window: Duration,
    pub lookup_max_tracked: usize,
    pub http_header_read_timeout: Duration,
    pub http_request_timeout: Duration,
    pub http_max_connections: usize,
    pub health_log_interval: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            max_connections: DEFAULT_MAX_CONNECTIONS,
            max_connections_per_peer: DEFAULT_MAX_CONNECTIONS_PER_PEER,
            max_pending_incoming: DEFAULT_MAX_PENDING_INCOMING,
            max_connections_per_ip: DEFAULT_MAX_CONNECTIONS_PER_IP,
            max_new_connections_per_ip: DEFAULT_MAX_NEW_CONNECTIONS_PER_IP,
            ip_rate_window: Duration::from_secs(DEFAULT_IP_RATE_WINDOW_SECS),
            idle_timeout: Duration::from_secs(DEFAULT_IDLE_TIMEOUT_SECS),
            quic: QuicLimits::default(),
            kad_query_timeout: Duration::from_secs(DEFAULT_KAD_QUERY_TIMEOUT_SECS),
            kad_replication_factor: NonZeroUsize::new(DEFAULT_KAD_REPLICATION_FACTOR)
                .expect("non-zero default"),
            kad_max_records: DEFAULT_KAD_MAX_RECORDS,
            kad_max_record_bytes: DEFAULT_KAD_MAX_RECORD_BYTES,
            max_reservations: DEFAULT_MAX_RESERVATIONS,
            max_reservations_per_peer: DEFAULT_MAX_RESERVATIONS_PER_PEER,
            reservation_duration: Duration::from_secs(DEFAULT_RESERVATION_DURATION_SECS),
            max_circuits: DEFAULT_MAX_CIRCUITS,
            max_circuits_per_peer: DEFAULT_MAX_CIRCUITS_PER_PEER,
            max_circuit_bytes: DEFAULT_MAX_CIRCUIT_BYTES,
            max_circuit_duration: Duration::from_secs(DEFAULT_MAX_CIRCUIT_DURATION_SECS),
            max_identify_addrs: DEFAULT_MAX_IDENTIFY_ADDRS,
            receipt_limit: DEFAULT_RECEIPT_LIMIT,
            receipt_window: Duration::from_secs(DEFAULT_RECEIPT_WINDOW_SECS),
            lookup_limit: DEFAULT_LOOKUP_LIMIT,
            lookup_window: Duration::from_secs(DEFAULT_LOOKUP_WINDOW_SECS),
            lookup_max_tracked: DEFAULT_LOOKUP_MAX_TRACKED,
            http_header_read_timeout: Duration::from_secs(DEFAULT_HTTP_HEADER_READ_TIMEOUT_SECS),
            http_request_timeout: Duration::from_secs(DEFAULT_HTTP_REQUEST_TIMEOUT_SECS),
            http_max_connections: DEFAULT_HTTP_MAX_CONNECTIONS,
            health_log_interval: Duration::from_secs(DEFAULT_HEALTH_LOG_INTERVAL_SECS),
        }
    }
}

/// The limits that apply to QUIC alone. They have no effect with QUIC off.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuicLimits {
    /// Incoming QUIC connections that may be in the handshake at once;
    /// further ones are refused until a slot frees. Counted apart from, and
    /// also within, [`Limits::max_pending_incoming`].
    pub max_pending_incoming: u32,
    /// Receive window per stream, in bytes.
    pub max_stream_data: u32,
    /// Receive window per connection, in bytes.
    pub max_connection_data: u32,
    /// How long a QUIC handshake may take.
    pub handshake_timeout: Duration,
}

impl Default for QuicLimits {
    fn default() -> Self {
        QuicLimits {
            max_pending_incoming: DEFAULT_QUIC_MAX_PENDING_INCOMING,
            max_stream_data: DEFAULT_QUIC_MAX_STREAM_DATA,
            max_connection_data: DEFAULT_QUIC_MAX_CONNECTION_DATA,
            handshake_timeout: Duration::from_secs(DEFAULT_QUIC_HANDSHAKE_TIMEOUT_SECS),
        }
    }
}

/// Whether inbound TCP connections open with a PROXY protocol header.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, clap::ValueEnum)]
pub enum ProxyProtocol {
    /// No header is read; a connection that sends one fails multistream.
    #[default]
    Off,
    /// Every inbound TCP connection must open with a valid PROXY protocol
    /// v2 header, whose source address the connection is attributed to;
    /// any other connection is closed. Version 1 (text) is refused.
    V2,
}

/// The flag's value: `off` or `v2`.
impl std::fmt::Display for ProxyProtocol {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            ProxyProtocol::Off => "off",
            ProxyProtocol::V2 => "v2",
        })
    }
}

/// The single input to [`crate::start`].
///
/// Not `Debug`: it carries the identity keypair and the admin token.
#[derive(Clone)]
pub struct RelayConfig {
    /// Relay identity. `None` generates an ephemeral keypair, so the PeerId
    /// changes on every start.
    pub keypair: Option<Keypair>,
    /// IPv4 address the libp2p TCP and QUIC listeners bind.
    pub listen_ip4: Ipv4Addr,
    /// IPv6 address the libp2p listeners also bind, best-effort. `None` skips
    /// IPv6.
    pub listen_ip6: Option<Ipv6Addr>,
    /// TCP listen port. `0` binds an ephemeral port.
    pub tcp_port: u16,
    /// QUIC (UDP) listen port. `0` binds an ephemeral port.
    pub quic_port: u16,
    /// Run QUIC alongside TCP. Off: no QUIC transport, no UDP listener and
    /// no QUIC external addresses, so Identify and reservations carry none.
    pub quic: bool,
    /// Read a PROXY protocol header off every inbound TCP connection (see
    /// [`ProxyProtocol`]). Turn it on only when every connection reaches the
    /// relay through a proxy that sends one: the relay trusts the header.
    pub tcp_proxy_protocol: ProxyProtocol,
    /// How long an inbound TCP connection has to send its PROXY header.
    /// Connections waiting for one are capped at
    /// `limits.max_pending_incoming`.
    pub proxy_header_timeout: Duration,
    /// Address the HTTP health, metrics and lookup listener binds.
    pub metrics_bind: IpAddr,
    /// HTTP listen port. `0` binds an ephemeral port.
    pub metrics_port: u16,
    /// Publicly resolvable hostname, advertised (with its resolved IPs) as the
    /// relay's external address.
    pub public_host: Option<String>,
    /// Directory for the receipt store and DHT record mirror.
    pub data_dir: PathBuf,
    /// Bearer token for the operational HTTP routes. `None`, empty or shorter
    /// than 16 characters leaves those routes answering 404.
    pub admin_token: Option<String>,
    /// Header the HTTP handlers read the client address from. `None` uses
    /// the socket peer address and ignores any such header. Set it only
    /// when every request reaches the listener through a proxy that
    /// overwrites the header; otherwise clients choose their own address.
    pub trusted_proxy_header: Option<HeaderName>,
    /// Path to the network profile JSON. With one, the relay dials the
    /// profile's other relays and runs Kademlia bootstrap; without one it
    /// joins no mesh.
    pub network_profile: Option<PathBuf>,
    /// Protocol namespace (e.g. `/alexandria/<network_id>`) used to scope
    /// Identify, Kademlia and username-receipt wire protocol IDs. Derived
    /// automatically from `network_profile` when set; required when
    /// `network_profile` is unset. If both are given they must match.
    pub protocol_namespace: Option<String>,
    /// Publish this relay as a provider under the network's relay-discovery
    /// key. Needs `network_profile`. Advertises connectivity only.
    pub announce: bool,
    pub limits: Limits,
}

impl Default for RelayConfig {
    fn default() -> Self {
        RelayConfig {
            keypair: None,
            listen_ip4: Ipv4Addr::UNSPECIFIED,
            listen_ip6: Some(Ipv6Addr::UNSPECIFIED),
            tcp_port: DEFAULT_PORT,
            quic_port: DEFAULT_PORT,
            quic: true,
            tcp_proxy_protocol: ProxyProtocol::Off,
            proxy_header_timeout: Duration::from_secs(DEFAULT_PROXY_HEADER_TIMEOUT_SECS),
            metrics_bind: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            metrics_port: DEFAULT_METRICS_PORT,
            public_host: None,
            data_dir: PathBuf::from(DEFAULT_DATA_DIR),
            admin_token: None,
            trusted_proxy_header: None,
            network_profile: None,
            protocol_namespace: None,
            announce: false,
            limits: Limits::default(),
        }
    }
}

// ── CLI ──────────────────────────────────────────────────────────────

/// An IPv6 listen address, or `off` to skip IPv6.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ipv6Listen(pub Option<Ipv6Addr>);

impl FromStr for Ipv6Listen {
    type Err = std::net::AddrParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if s.eq_ignore_ascii_case("off") {
            return Ok(Ipv6Listen(None));
        }
        s.parse().map(|ip| Ipv6Listen(Some(ip)))
    }
}

const ENV_ONLY_HELP: &str = "\
Environment-only settings (kept off the command line because they are secrets):
  RELAY_SEED         64-char hex seed for a stable PeerId; random when unset.
                     Read, then cleared from the environment at startup.
  RELAY_ADMIN_TOKEN  Bearer token for /peers, /metrics and /health/alerts;
                     at least 16 characters, otherwise those routes stay off.
  RUST_LOG           Log filter (default: info).";

/// Command-line interface. Every setting except the secrets is a flag with a
/// matching `RELAY_*` environment variable.
#[derive(Parser, Debug)]
#[command(
    name = "alexandria-relay",
    about = "Alexandria P2P relay + bootstrap node",
    version,
    after_help = ENV_ONLY_HELP
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Option<Command>,

    /// Generate a new keypair seed and exit
    #[arg(long)]
    pub generate_key: bool,

    /// TCP listen port (0 = ephemeral)
    #[arg(long, global = true, env = "RELAY_PORT", default_value_t = DEFAULT_PORT)]
    pub port: u16,

    /// QUIC (UDP) listen port (0 = ephemeral)
    #[arg(long, global = true, env = "RELAY_QUIC_PORT", default_value_t = DEFAULT_PORT)]
    pub quic_port: u16,

    /// Run QUIC (UDP) alongside TCP: `true` or `false`. Off, the relay binds
    /// no UDP port and advertises no QUIC address. Turn it off where UDP
    /// does not reach the relay reliably (Fly.io)
    #[arg(long, global = true, env = "RELAY_QUIC", default_value_t = true, action = clap::ArgAction::Set, value_parser = clap::builder::BoolishValueParser::new(), value_name = "BOOL")]
    pub quic: bool,

    /// Read a PROXY protocol header off every inbound TCP connection: `off`
    /// or `v2`. With `v2`, each connection must open with a v2 header, whose
    /// source address every per-IP limit, Identify and /peers then use, and
    /// any other connection is closed. Turn it on only when every
    /// connection comes through a proxy that sends the header (Fly.io with
    /// `proxy_proto` v2): the relay trusts it
    #[arg(
        long,
        global = true,
        env = "RELAY_TCP_PROXY_PROTOCOL",
        value_enum,
        default_value = "off",
        value_name = "MODE"
    )]
    pub tcp_proxy_protocol: ProxyProtocol,

    /// Time an inbound TCP connection has to send its PROXY header, in
    /// seconds
    #[arg(long, global = true, env = "RELAY_PROXY_HEADER_TIMEOUT_SECS", default_value_t = DEFAULT_PROXY_HEADER_TIMEOUT_SECS, value_parser = clap::value_parser!(u64).range(1..))]
    pub proxy_header_timeout_secs: u64,

    /// IPv4 address the libp2p TCP and QUIC listeners bind
    #[arg(long, global = true, env = "RELAY_LISTEN_IP4", default_value_t = Ipv4Addr::UNSPECIFIED)]
    pub listen_ip4: Ipv4Addr,

    /// IPv6 address the libp2p listeners also bind (best-effort), or `off`
    #[arg(long, global = true, env = "RELAY_LISTEN_IP6", default_value = "::")]
    pub listen_ip6: Ipv6Listen,

    /// HTTP health, metrics and lookup port (0 = ephemeral)
    #[arg(
        long,
        global = true,
        env = "RELAY_METRICS_PORT",
        default_value_t = DEFAULT_METRICS_PORT
    )]
    pub metrics_port: u16,

    /// Address the HTTP listener binds. Use 127.0.0.1 to keep it behind a
    /// local reverse proxy
    #[arg(long, global = true, env = "RELAY_METRICS_BIND", default_value_t = IpAddr::V4(Ipv4Addr::UNSPECIFIED))]
    pub metrics_bind: IpAddr,

    /// Publicly resolvable hostname this relay is reachable at. Registered,
    /// with the IPs it resolves to at startup, as the relay's external
    /// address so reservation responses include a dialable multiaddr.
    /// Without it, clients reject reservations with
    /// `NoAddressesInReservation`
    #[arg(long, global = true, env = "RELAY_PUBLIC_HOST")]
    pub public_host: Option<String>,

    /// Directory for persistent state (username receipts and mirrored DHT
    /// records). On a container host, point this at a mounted volume
    #[arg(
        long,
        global = true,
        env = "RELAY_DATA_DIR",
        default_value = DEFAULT_DATA_DIR
    )]
    pub data_dir: PathBuf,

    /// Read the HTTP client address from this request header instead of the
    /// socket address. Given without a value it is `Fly-Client-IP`. Only
    /// for a listener that every request reaches through a proxy that
    /// overwrites the header: on a directly reachable listener any client
    /// can write a fresh address into it and dodge the per-client lookup
    /// limit. Unset, the header is ignored
    #[arg(long, global = true, env = "RELAY_TRUSTED_PROXY_HEADER", num_args = 0..=1, default_missing_value = FLY_CLIENT_IP_HEADER, value_name = "HEADER")]
    pub trusted_proxy_header: Option<HeaderName>,

    /// Network profile JSON (the app's `resources/networks/<network>.json`).
    /// With it, the relay dials the profile's other relays at startup,
    /// reconnects when they drop and runs Kademlia bootstrap periodically.
    /// Without it, the relay joins no mesh
    #[arg(
        long,
        global = true,
        env = "RELAY_NETWORK_PROFILE",
        help_heading = "Mesh"
    )]
    pub network_profile: Option<PathBuf>,

    /// Protocol namespace (`/alexandria/<network_id>`) scoping Identify,
    /// Kademlia and username-receipt wire protocol IDs. Taken from
    /// --network-profile when set; required when --network-profile is unset.
    /// If both are given they must match
    #[arg(
        long,
        global = true,
        env = "RELAY_PROTOCOL_NAMESPACE",
        help_heading = "Mesh"
    )]
    pub protocol_namespace: Option<String>,

    /// Publish this relay as a provider under the network's relay-discovery
    /// key so app nodes find it without configuration. Needs
    /// --network-profile. Announcing advertises connectivity only and grants
    /// no receipt-issuer trust: that comes from the profile's issuer list
    #[arg(
        long,
        global = true,
        env = "RELAY_ANNOUNCE",
        requires = "network_profile",
        help_heading = "Mesh"
    )]
    pub announce: bool,

    /// Maximum concurrent connections in total
    #[arg(long, global = true, env = "RELAY_MAX_CONNECTIONS", default_value_t = DEFAULT_MAX_CONNECTIONS, help_heading = "Connection limits")]
    pub max_connections: u32,

    /// Maximum concurrent connections per PeerId
    #[arg(long, global = true, env = "RELAY_MAX_CONNECTIONS_PER_PEER", default_value_t = DEFAULT_MAX_CONNECTIONS_PER_PEER, help_heading = "Connection limits")]
    pub max_connections_per_peer: u32,

    /// Maximum incoming connections still in the transport handshake
    #[arg(long, global = true, env = "RELAY_MAX_PENDING_INCOMING", default_value_t = DEFAULT_MAX_PENDING_INCOMING, help_heading = "Connection limits")]
    pub max_pending_incoming: u32,

    /// Maximum concurrent connections per client IP
    #[arg(long, global = true, env = "RELAY_MAX_CONNECTIONS_PER_IP", default_value_t = DEFAULT_MAX_CONNECTIONS_PER_IP, help_heading = "Connection limits")]
    pub max_connections_per_ip: usize,

    /// Maximum new connections per client IP per rate window
    #[arg(long, global = true, env = "RELAY_MAX_NEW_CONNECTIONS_PER_IP", default_value_t = DEFAULT_MAX_NEW_CONNECTIONS_PER_IP, help_heading = "Connection limits")]
    pub max_new_connections_per_ip: usize,

    /// Per-IP connection rate window, in seconds
    #[arg(long, global = true, env = "RELAY_IP_RATE_WINDOW_SECS", default_value_t = DEFAULT_IP_RATE_WINDOW_SECS, value_parser = clap::value_parser!(u64).range(1..), help_heading = "Connection limits")]
    pub ip_rate_window_secs: u64,

    /// Idle connection timeout, in seconds
    #[arg(long, global = true, env = "RELAY_IDLE_TIMEOUT_SECS", default_value_t = DEFAULT_IDLE_TIMEOUT_SECS, value_parser = clap::value_parser!(u64).range(1..), help_heading = "Connection limits")]
    pub idle_timeout_secs: u64,

    /// Maximum Identify-reported addresses added to the routing table per peer
    #[arg(long, global = true, env = "RELAY_MAX_IDENTIFY_ADDRS", default_value_t = DEFAULT_MAX_IDENTIFY_ADDRS, help_heading = "Connection limits")]
    pub max_identify_addrs: usize,

    /// Maximum incoming QUIC connections still in the handshake, a budget
    /// of their own within --max-pending-incoming
    #[arg(long, global = true, env = "RELAY_QUIC_MAX_PENDING_INCOMING", default_value_t = DEFAULT_QUIC_MAX_PENDING_INCOMING, value_parser = clap::value_parser!(u32).range(1..), help_heading = "QUIC limits")]
    pub quic_max_pending_incoming: u32,

    /// QUIC receive window per stream, in bytes
    #[arg(long, global = true, env = "RELAY_QUIC_MAX_STREAM_DATA", default_value_t = DEFAULT_QUIC_MAX_STREAM_DATA, value_parser = clap::value_parser!(u32).range(1..), help_heading = "QUIC limits")]
    pub quic_max_stream_data: u32,

    /// QUIC receive window per connection, in bytes
    #[arg(long, global = true, env = "RELAY_QUIC_MAX_CONNECTION_DATA", default_value_t = DEFAULT_QUIC_MAX_CONNECTION_DATA, value_parser = clap::value_parser!(u32).range(1..), help_heading = "QUIC limits")]
    pub quic_max_connection_data: u32,

    /// How long a QUIC handshake may take, in seconds
    #[arg(long, global = true, env = "RELAY_QUIC_HANDSHAKE_TIMEOUT_SECS", default_value_t = DEFAULT_QUIC_HANDSHAKE_TIMEOUT_SECS, value_parser = clap::value_parser!(u64).range(1..), help_heading = "QUIC limits")]
    pub quic_handshake_timeout_secs: u64,

    /// Kademlia query timeout, in seconds
    #[arg(long, global = true, env = "RELAY_KAD_QUERY_TIMEOUT_SECS", default_value_t = DEFAULT_KAD_QUERY_TIMEOUT_SECS, value_parser = clap::value_parser!(u64).range(1..), help_heading = "DHT limits")]
    pub kad_query_timeout_secs: u64,

    /// Kademlia replication factor
    #[arg(long, global = true, env = "RELAY_KAD_REPLICATION_FACTOR", default_value_t = NonZeroUsize::new(DEFAULT_KAD_REPLICATION_FACTOR).expect("non-zero default"), help_heading = "DHT limits")]
    pub kad_replication_factor: NonZeroUsize,

    /// Maximum DHT records held in memory and mirrored to disk
    #[arg(long, global = true, env = "RELAY_KAD_MAX_RECORDS", default_value_t = DEFAULT_KAD_MAX_RECORDS, help_heading = "DHT limits")]
    pub kad_max_records: usize,

    /// Maximum size of one DHT record value, in bytes
    #[arg(long, global = true, env = "RELAY_KAD_MAX_RECORD_BYTES", default_value_t = DEFAULT_KAD_MAX_RECORD_BYTES, help_heading = "DHT limits")]
    pub kad_max_record_bytes: usize,

    /// Maximum active circuit reservations in total
    #[arg(long, global = true, env = "RELAY_MAX_RESERVATIONS", default_value_t = DEFAULT_MAX_RESERVATIONS, help_heading = "Circuit relay limits")]
    pub max_reservations: usize,

    /// Maximum circuit reservations per peer
    #[arg(long, global = true, env = "RELAY_MAX_RESERVATIONS_PER_PEER", default_value_t = DEFAULT_MAX_RESERVATIONS_PER_PEER, help_heading = "Circuit relay limits")]
    pub max_reservations_per_peer: usize,

    /// How long a reservation lasts, in seconds
    #[arg(long, global = true, env = "RELAY_RESERVATION_DURATION_SECS", default_value_t = DEFAULT_RESERVATION_DURATION_SECS, value_parser = clap::value_parser!(u64).range(1..), help_heading = "Circuit relay limits")]
    pub reservation_duration_secs: u64,

    /// Maximum active circuits in total
    #[arg(long, global = true, env = "RELAY_MAX_CIRCUITS", default_value_t = DEFAULT_MAX_CIRCUITS, help_heading = "Circuit relay limits")]
    pub max_circuits: usize,

    /// Maximum active circuits per peer
    #[arg(long, global = true, env = "RELAY_MAX_CIRCUITS_PER_PEER", default_value_t = DEFAULT_MAX_CIRCUITS_PER_PEER, help_heading = "Circuit relay limits")]
    pub max_circuits_per_peer: usize,

    /// Maximum bytes relayed per circuit
    #[arg(long, global = true, env = "RELAY_MAX_CIRCUIT_BYTES", default_value_t = DEFAULT_MAX_CIRCUIT_BYTES, help_heading = "Circuit relay limits")]
    pub max_circuit_bytes: u64,

    /// Maximum circuit lifetime, in seconds
    #[arg(long, global = true, env = "RELAY_MAX_CIRCUIT_DURATION_SECS", default_value_t = DEFAULT_MAX_CIRCUIT_DURATION_SECS, value_parser = clap::value_parser!(u64).range(1..), help_heading = "Circuit relay limits")]
    pub max_circuit_duration_secs: u64,

    /// Username-receipt requests allowed per PeerId per receipt window
    #[arg(long, global = true, env = "RELAY_RECEIPT_LIMIT", default_value_t = DEFAULT_RECEIPT_LIMIT, help_heading = "Username registry limits")]
    pub receipt_limit: usize,

    /// Username-receipt rate window, in seconds
    #[arg(long, global = true, env = "RELAY_RECEIPT_WINDOW_SECS", default_value_t = DEFAULT_RECEIPT_WINDOW_SECS, value_parser = clap::value_parser!(u64).range(1..), help_heading = "Username registry limits")]
    pub receipt_window_secs: u64,

    /// `/username/:name` lookups allowed per client IP per lookup window
    #[arg(long, global = true, env = "RELAY_LOOKUP_LIMIT", default_value_t = DEFAULT_LOOKUP_LIMIT, help_heading = "Username registry limits")]
    pub lookup_limit: usize,

    /// Username lookup rate window, in seconds
    #[arg(long, global = true, env = "RELAY_LOOKUP_WINDOW_SECS", default_value_t = DEFAULT_LOOKUP_WINDOW_SECS, value_parser = clap::value_parser!(u64).range(1..), help_heading = "Username registry limits")]
    pub lookup_window_secs: u64,

    /// Client IPs the lookup limiter tracks before it prunes
    #[arg(long, global = true, env = "RELAY_LOOKUP_MAX_TRACKED", default_value_t = DEFAULT_LOOKUP_MAX_TRACKED, help_heading = "Username registry limits")]
    pub lookup_max_tracked: usize,

    /// Time allowed for an HTTP request's headers to arrive, in seconds
    #[arg(long, global = true, env = "RELAY_HTTP_HEADER_READ_TIMEOUT_SECS", default_value_t = DEFAULT_HTTP_HEADER_READ_TIMEOUT_SECS, value_parser = clap::value_parser!(u64).range(1..), help_heading = "HTTP limits")]
    pub http_header_read_timeout_secs: u64,

    /// Time allowed from an HTTP request's headers to its response, in seconds
    #[arg(long, global = true, env = "RELAY_HTTP_REQUEST_TIMEOUT_SECS", default_value_t = DEFAULT_HTTP_REQUEST_TIMEOUT_SECS, value_parser = clap::value_parser!(u64).range(1..), help_heading = "HTTP limits")]
    pub http_request_timeout_secs: u64,

    /// Maximum concurrent HTTP connections; more wait in the listen backlog
    #[arg(long, global = true, env = "RELAY_HTTP_MAX_CONNECTIONS", default_value_t = DEFAULT_HTTP_MAX_CONNECTIONS, value_parser = clap::builder::TypedValueParser::map(clap::value_parser!(u32).range(1..), |n| n as usize), help_heading = "HTTP limits")]
    pub http_max_connections: usize,

    /// Interval between health log lines, in seconds
    #[arg(long, global = true, env = "RELAY_HEALTH_LOG_INTERVAL_SECS", default_value_t = DEFAULT_HEALTH_LOG_INTERVAL_SECS, value_parser = clap::value_parser!(u64).range(1..))]
    pub health_log_interval_secs: u64,
}

/// Subcommands. Without one, the binary runs the relay.
#[derive(clap::Subcommand, Debug, Clone, PartialEq, Eq)]
pub enum Command {
    /// Start the relay with this configuration, dial each advertised
    /// address over its transport (TCP, or QUIC when on) from a second swarm, make a reservation,
    /// check the data directory and admin token, then exit: 0 when at least
    /// one advertised address answers. Prints the key exchange each
    /// transport negotiated. Binds the configured ports, so stop a running
    /// relay first
    Doctor(crate::doctor::DoctorArgs),
    /// Dial a running relay from this machine over TCP (and QUIC with
    /// --quic), check that it answers with the expected PeerId and the
    /// Alexandria Identify, print the key exchange each transport
    /// negotiated, then exit: 0 when every transport passed. Starts
    /// no relay and needs no relay secrets; the relay flags under Options
    /// are ignored
    Probe(crate::probe::ProbeArgs),
}

impl Cli {
    /// Parse the process arguments as [`Parser::parse`] does, except that
    /// `probe`'s `--port`, `--network-profile` and `--quic` take nothing from
    /// `RELAY_PORT`, `RELAY_NETWORK_PROFILE` or `RELAY_QUIC`. Clap hands a global flag's
    /// environment value to a subcommand flag of the same name, and those
    /// variables describe the local relay, not the one being probed.
    pub fn parse_args() -> Self {
        use clap::{CommandFactory, FromArgMatches};
        let matches = Self::command().get_matches();
        let mut cli = Self::from_arg_matches(&matches)
            .unwrap_or_else(|e| e.format(&mut Self::command()).exit());
        if let (Some(Command::Probe(args)), Some(("probe", sub))) =
            (&mut cli.command, matches.subcommand())
        {
            args.drop_inherited_env(sub);
        }
        cli
    }

    /// The relay configuration these flags describe. The secrets
    /// (`keypair`, `admin_token`) are environment-only and left `None`; the
    /// binary fills them in.
    pub fn into_config(self) -> RelayConfig {
        RelayConfig {
            keypair: None,
            listen_ip4: self.listen_ip4,
            listen_ip6: self.listen_ip6.0,
            tcp_port: self.port,
            quic_port: self.quic_port,
            quic: self.quic,
            tcp_proxy_protocol: self.tcp_proxy_protocol,
            proxy_header_timeout: Duration::from_secs(self.proxy_header_timeout_secs),
            metrics_bind: self.metrics_bind,
            metrics_port: self.metrics_port,
            public_host: self.public_host,
            data_dir: self.data_dir,
            admin_token: None,
            trusted_proxy_header: self.trusted_proxy_header,
            network_profile: self.network_profile,
            protocol_namespace: self.protocol_namespace,
            announce: self.announce,
            limits: Limits {
                max_connections: self.max_connections,
                max_connections_per_peer: self.max_connections_per_peer,
                max_pending_incoming: self.max_pending_incoming,
                max_connections_per_ip: self.max_connections_per_ip,
                max_new_connections_per_ip: self.max_new_connections_per_ip,
                ip_rate_window: Duration::from_secs(self.ip_rate_window_secs),
                idle_timeout: Duration::from_secs(self.idle_timeout_secs),
                quic: QuicLimits {
                    max_pending_incoming: self.quic_max_pending_incoming,
                    max_stream_data: self.quic_max_stream_data,
                    max_connection_data: self.quic_max_connection_data,
                    handshake_timeout: Duration::from_secs(self.quic_handshake_timeout_secs),
                },
                kad_query_timeout: Duration::from_secs(self.kad_query_timeout_secs),
                kad_replication_factor: self.kad_replication_factor,
                kad_max_records: self.kad_max_records,
                kad_max_record_bytes: self.kad_max_record_bytes,
                max_reservations: self.max_reservations,
                max_reservations_per_peer: self.max_reservations_per_peer,
                reservation_duration: Duration::from_secs(self.reservation_duration_secs),
                max_circuits: self.max_circuits,
                max_circuits_per_peer: self.max_circuits_per_peer,
                max_circuit_bytes: self.max_circuit_bytes,
                max_circuit_duration: Duration::from_secs(self.max_circuit_duration_secs),
                max_identify_addrs: self.max_identify_addrs,
                receipt_limit: self.receipt_limit,
                receipt_window: Duration::from_secs(self.receipt_window_secs),
                lookup_limit: self.lookup_limit,
                lookup_window: Duration::from_secs(self.lookup_window_secs),
                lookup_max_tracked: self.lookup_max_tracked,
                http_header_read_timeout: Duration::from_secs(self.http_header_read_timeout_secs),
                http_request_timeout: Duration::from_secs(self.http_request_timeout_secs),
                http_max_connections: self.http_max_connections,
                health_log_interval: Duration::from_secs(self.health_log_interval_secs),
            },
        }
    }
}

// ── Keypair Utilities ────────────────────────────────────────────────

/// Build the relay keypair from a hex seed.
///
/// Every buffer that holds seed material is zeroized when it drops: the
/// decoded bytes and the 32-byte key copy here, and the hex string at the
/// caller. `ed25519_from_bytes` also zeroizes the slice it is given.
pub fn keypair_from_seed(seed_hex: &str) -> Keypair {
    let seed_bytes = Zeroizing::new(hex::decode(seed_hex).expect("RELAY_SEED must be valid hex"));
    assert!(
        seed_bytes.len() >= 32,
        "RELAY_SEED must be at least 32 bytes (64 hex chars)"
    );
    let mut key = Zeroizing::new([0u8; 32]);
    key.copy_from_slice(&seed_bytes[..32]);
    Keypair::ed25519_from_bytes(&mut *key).expect("valid ed25519 seed")
}

/// A fresh random seed, hex-encoded.
pub fn generate_seed() -> String {
    let random_bytes: [u8; 32] = rand::random();
    hex::encode(random_bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// With no flags the relay must run exactly as it did when these were
    /// constants. The expected values are the pre-configuration constants,
    /// written out rather than read back from the defaults.
    #[test]
    fn no_flags_gives_the_historical_limits() {
        let config = Cli::try_parse_from(["alexandria-relay"])
            .expect("no flags parse")
            .into_config();
        assert_eq!(config.tcp_port, 4001);
        assert_eq!(config.quic_port, 4001);
        assert_eq!(config.listen_ip4, Ipv4Addr::UNSPECIFIED);
        assert_eq!(config.listen_ip6, Some(Ipv6Addr::UNSPECIFIED));
        assert_eq!(config.metrics_port, 9090);
        assert_eq!(config.metrics_bind, IpAddr::V4(Ipv4Addr::UNSPECIFIED));
        assert_eq!(config.data_dir, PathBuf::from("./relay-data"));
        assert_eq!(config.network_profile, None, "no profile: no mesh");
        assert_eq!(config.protocol_namespace, None);
        assert!(!config.announce);
        let secs = Duration::from_secs;
        assert_eq!(
            config.limits,
            Limits {
                max_connections: 1024,
                max_connections_per_peer: 8,
                max_pending_incoming: 256,
                max_connections_per_ip: 32,
                max_new_connections_per_ip: 32,
                ip_rate_window: secs(60),
                idle_timeout: secs(600),
                quic: QuicLimits {
                    max_pending_incoming: 64,
                    max_stream_data: 262_144,
                    max_connection_data: 524_288,
                    handshake_timeout: secs(5),
                },
                kad_query_timeout: secs(60),
                kad_replication_factor: NonZeroUsize::new(20).unwrap(),
                kad_max_records: 16_384,
                kad_max_record_bytes: 65_536,
                max_reservations: 1024,
                max_reservations_per_peer: 16,
                reservation_duration: secs(3600),
                max_circuits: 2048,
                max_circuits_per_peer: 128,
                max_circuit_bytes: 128 * 1024 * 1024,
                max_circuit_duration: secs(900),
                max_identify_addrs: 16,
                receipt_limit: 5,
                receipt_window: secs(60),
                lookup_limit: 30,
                lookup_window: secs(60),
                lookup_max_tracked: 10_000,
                http_header_read_timeout: secs(10),
                http_request_timeout: secs(15),
                http_max_connections: 256,
                health_log_interval: secs(300),
            }
        );
        assert_eq!(config.limits, Limits::default());
        assert_eq!(config.trusted_proxy_header, None);
        // The library default and the parser agree.
        let library = RelayConfig::default();
        assert_eq!(
            (config.tcp_port, config.quic_port, config.metrics_port),
            (library.tcp_port, library.quic_port, library.metrics_port)
        );
        assert_eq!(config.data_dir, library.data_dir);
    }

    #[test]
    fn the_trusted_proxy_header_is_opt_in_and_defaults_to_fly() {
        let parse = |args: &[&str]| {
            Cli::try_parse_from(std::iter::once("alexandria-relay").chain(args.iter().copied()))
                .expect("flags parse")
                .into_config()
                .trusted_proxy_header
        };
        assert_eq!(parse(&[]), None, "unset means the socket address");
        assert_eq!(
            parse(&["--trusted-proxy-header"]),
            Some(HeaderName::from_static("fly-client-ip"))
        );
        assert_eq!(
            parse(&["--trusted-proxy-header", "X-Real-IP"]),
            Some(HeaderName::from_static("x-real-ip"))
        );
        assert!(Cli::try_parse_from([
            "alexandria-relay",
            "--trusted-proxy-header",
            "not a header"
        ])
        .is_err());
    }

    #[test]
    fn flags_override_the_defaults() {
        let config = Cli::try_parse_from([
            "alexandria-relay",
            "--port",
            "0",
            "--listen-ip6",
            "off",
            "--metrics-bind",
            "127.0.0.1",
            "--max-circuits-per-peer",
            "256",
            "--receipt-window-secs",
            "30",
        ])
        .expect("flags parse")
        .into_config();
        assert_eq!(config.tcp_port, 0);
        assert_eq!(config.listen_ip6, None);
        assert_eq!(config.metrics_bind, IpAddr::V4(Ipv4Addr::LOCALHOST));
        assert_eq!(config.limits.max_circuits_per_peer, 256);
        assert_eq!(config.limits.receipt_window, Duration::from_secs(30));
    }

    #[test]
    fn proxy_protocol_displays_as_its_flag_value() {
        use clap::ValueEnum;
        for mode in [ProxyProtocol::Off, ProxyProtocol::V2] {
            let flag = mode.to_possible_value().unwrap();
            assert_eq!(mode.to_string(), flag.get_name());
        }
    }

    #[test]
    fn quic_is_on_unless_switched_off() {
        let quic = |args: &[&str]| {
            Cli::try_parse_from(std::iter::once("alexandria-relay").chain(args.iter().copied()))
                .map(|cli| cli.into_config().quic)
        };
        assert_eq!(quic(&[]).ok(), Some(true), "QUIC is on by default");
        assert!(RelayConfig::default().quic, "the library default agrees");
        assert_eq!(quic(&["--quic", "false"]).ok(), Some(false));
        assert_eq!(quic(&["--quic", "off"]).ok(), Some(false));
        assert_eq!(quic(&["--quic", "true"]).ok(), Some(true));
        assert_eq!(quic(&["doctor", "--quic", "false"]).ok(), Some(false));
        assert!(quic(&["--quic", "maybe"]).is_err());
    }

    #[test]
    fn proxy_protocol_is_off_unless_set_to_v2() {
        let parse = |args: &[&str]| {
            Cli::try_parse_from(std::iter::once("alexandria-relay").chain(args.iter().copied()))
                .map(|cli| cli.into_config())
        };
        let config = parse(&[]).expect("no flags parse");
        assert_eq!(config.tcp_proxy_protocol, ProxyProtocol::Off);
        assert_eq!(config.proxy_header_timeout, Duration::from_secs(5));
        let library = RelayConfig::default();
        assert_eq!(library.tcp_proxy_protocol, ProxyProtocol::Off);
        assert_eq!(library.proxy_header_timeout, Duration::from_secs(5));

        let config = parse(&[
            "--tcp-proxy-protocol",
            "v2",
            "--proxy-header-timeout-secs",
            "2",
        ])
        .expect("flags parse");
        assert_eq!(config.tcp_proxy_protocol, ProxyProtocol::V2);
        assert_eq!(config.proxy_header_timeout, Duration::from_secs(2));
        assert_eq!(
            parse(&["doctor", "--tcp-proxy-protocol", "v2"])
                .expect("doctor takes it")
                .tcp_proxy_protocol,
            ProxyProtocol::V2
        );
        assert!(
            parse(&["--tcp-proxy-protocol", "v1"]).is_err(),
            "v1 is refused"
        );
        assert!(parse(&["--proxy-header-timeout-secs", "0"]).is_err());
    }

    #[test]
    fn probes_own_quic_flag_is_independent_of_the_relays() {
        let probe_quic = |args: &[&str]| match Cli::try_parse_from(
            ["alexandria-relay", "probe", "--host", "relay.example.org"]
                .into_iter()
                .chain(args.iter().copied()),
        )
        .expect("flags parse")
        .command
        {
            Some(Command::Probe(p)) => p.quic,
            other => panic!("not a probe: {other:?}"),
        };
        assert!(!probe_quic(&[]), "probe skips QUIC unless asked");
        assert!(probe_quic(&["--quic"]));
    }

    #[test]
    fn quic_protections_have_their_own_defaults_and_flags() {
        let parse = |args: &[&str]| {
            Cli::try_parse_from(std::iter::once("alexandria-relay").chain(args.iter().copied()))
                .map(|cli| cli.into_config().limits.quic)
        };
        let expected = QuicLimits {
            max_pending_incoming: 64,
            max_stream_data: 256 * 1024,
            max_connection_data: 512 * 1024,
            handshake_timeout: Duration::from_secs(5),
        };
        assert_eq!(parse(&[]).expect("no flags parse"), expected);
        assert_eq!(Limits::default().quic, expected, "the library agrees");
        assert_eq!(
            parse(&[
                "--quic-max-pending-incoming",
                "8",
                "--quic-max-stream-data",
                "65536",
                "--quic-max-connection-data",
                "131072",
                "--quic-handshake-timeout-secs",
                "10",
            ])
            .expect("flags parse"),
            QuicLimits {
                max_pending_incoming: 8,
                max_stream_data: 65_536,
                max_connection_data: 131_072,
                handshake_timeout: Duration::from_secs(10),
            }
        );
        // Zero would refuse every QUIC handshake or stall every stream.
        for flag in [
            "--quic-max-pending-incoming",
            "--quic-max-stream-data",
            "--quic-max-connection-data",
            "--quic-handshake-timeout-secs",
        ] {
            assert!(parse(&[flag, "0"]).is_err(), "{flag} 0 is refused");
        }
    }

    #[test]
    fn a_zero_duration_is_refused() {
        // A zero interval panics the health timer; refuse it at parse time.
        assert!(
            Cli::try_parse_from(["alexandria-relay", "--health-log-interval-secs", "0"]).is_err()
        );
    }

    #[test]
    fn help_lists_every_limit_with_its_variable() {
        use clap::CommandFactory;
        let help = Cli::command().render_long_help().to_string();
        for var in [
            "RELAY_MAX_CONNECTIONS",
            "RELAY_MAX_PENDING_INCOMING",
            "RELAY_MAX_CONNECTIONS_PER_IP",
            "RELAY_KAD_MAX_RECORDS",
            "RELAY_MAX_CIRCUIT_BYTES",
            "RELAY_RECEIPT_LIMIT",
            "RELAY_LOOKUP_MAX_TRACKED",
            "RELAY_HEALTH_LOG_INTERVAL_SECS",
            "RELAY_METRICS_BIND",
            "RELAY_QUIC",
            "RELAY_TCP_PROXY_PROTOCOL",
            "RELAY_PROXY_HEADER_TIMEOUT_SECS",
            "RELAY_TRUSTED_PROXY_HEADER",
            "RELAY_HTTP_HEADER_READ_TIMEOUT_SECS",
            "RELAY_HTTP_REQUEST_TIMEOUT_SECS",
            "RELAY_HTTP_MAX_CONNECTIONS",
            "RELAY_NETWORK_PROFILE",
            "RELAY_PROTOCOL_NAMESPACE",
            "RELAY_ANNOUNCE",
            "RELAY_SEED",
            "RELAY_ADMIN_TOKEN",
        ] {
            assert!(help.contains(var), "--help does not mention {var}");
        }
    }

    #[test]
    fn announce_needs_a_network_profile() {
        assert!(Cli::try_parse_from(["alexandria-relay", "--announce"]).is_err());
        let config = Cli::try_parse_from([
            "alexandria-relay",
            "--network-profile",
            "network.json",
            "--announce",
        ])
        .expect("flags parse")
        .into_config();
        assert_eq!(config.network_profile, Some(PathBuf::from("network.json")));
        assert!(config.announce);
    }

    #[test]
    fn help_says_announcing_grants_no_issuer_trust() {
        use clap::CommandFactory;
        let help = Cli::command().render_long_help().to_string();
        for text in [
            "RELAY_NETWORK_PROFILE",
            "RELAY_PROTOCOL_NAMESPACE",
            "RELAY_ANNOUNCE",
            "advertises connectivity only",
            "no receipt-issuer trust",
        ] {
            assert!(help.contains(text), "--help does not mention {text:?}");
        }
    }

    #[test]
    fn the_seed_keypair_is_deterministic() {
        // Zeroizing the seed buffers must not change the derived identity.
        let seed = "11".repeat(32);
        assert_eq!(
            keypair_from_seed(&seed).public().to_peer_id(),
            keypair_from_seed(&seed).public().to_peer_id()
        );
    }
}

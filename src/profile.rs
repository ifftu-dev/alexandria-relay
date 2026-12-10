//! The part of the app's network profile the relay reads: `network_id`,
//! `protocol_namespace` and the relay list, with each relay's `transports`.
//!
//! The profile belongs to the app repository
//! (`src-tauri/resources/networks/`, parsed by
//! `src-tauri/src/network_profile.rs`). The relay reads it from a path the
//! operator gives and keeps no copy of any value in it. Each field read here
//! gets the same fail-closed checks the app's `NetworkProfile::validate`
//! applies to it, so a profile the app would refuse for these fields is
//! refused here too. Fields the relay does not read are ignored rather than
//! rejected: the app remains the authority on the whole document, and a new
//! app-side field must not stop relays from starting.
//!
//! One difference from the app: a relay entry without `transports` is read
//! as `tcp` and `quic`. The app requires the field, but relays run against
//! profiles an operator supplies, sometimes older than the binary, and both
//! transports is what every reader assumed before the field existed.

use std::collections::HashSet;
use std::fmt;
use std::io::Read;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;

use libp2p::{PeerId, StreamProtocol};
use serde::Deserialize;

/// The profile schema the app parses (`NETWORK_PROFILE_SCHEMA_VERSION` in
/// `src-tauri/src/network_profile.rs`). A different version may change what
/// the fields read here mean, so it is refused.
const SCHEMA_VERSION: u32 = 1;

/// The app's size cap (`MAX_NETWORK_PROFILE_BYTES`).
const MAX_BYTES: usize = 64 * 1024;

/// A network profile, reduced to what the relay needs to join the mesh.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkProfile {
    pub network_id: String,
    pub protocol_namespace: String,
    pub relays: Vec<ProfileRelay>,
}

/// Wire protocol identifiers derived from a validated `protocol_namespace`
/// (e.g. `/alexandria/<network_id>`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WireProtocols {
    pub namespace: String,
    pub identify: String,
    pub kademlia: StreamProtocol,
    pub username_reg: StreamProtocol,
}

impl WireProtocols {
    /// Derive all relay wire protocol identifiers from `namespace`.
    /// Fails closed if `namespace` is not a valid `/alexandria/<network_id>`
    /// namespace.
    pub fn for_namespace(namespace: &str) -> Result<Self, ProfileError> {
        let ns = validate_protocol_namespace(namespace)?;
        let kademlia = StreamProtocol::try_from_owned(format!("{ns}/kad/1.0"))
            .map_err(|e| ProfileError(format!("invalid kademlia protocol: {e}")))?;
        let username_reg = StreamProtocol::try_from_owned(format!(
            "{ns}/{}",
            crate::username_reg::PROTOCOL_SUFFIX
        ))
        .map_err(|e| ProfileError(format!("invalid username-reg protocol: {e}")))?;
        Ok(Self {
            identify: format!("{ns}/id/1.0"),
            kademlia,
            username_reg,
            namespace: ns,
        })
    }
}

/// Validate a standalone `protocol_namespace` value using the exact same
/// syntax and placeholder rules as a network profile.
pub fn validate_protocol_namespace(value: &str) -> Result<String, ProfileError> {
    let Some(network_id) = value.strip_prefix("/alexandria/") else {
        return invalid(format!(
            "protocol_namespace {value:?} must start with \"/alexandria/\""
        ));
    };
    validate_identifier("protocol_namespace network id", network_id)?;
    reject_placeholder(value)?;
    Ok(value.to_string())
}

/// One relay listed in the profile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProfileRelay {
    pub peer_id: PeerId,
    pub dns_name: String,
    pub port: u16,
    pub fallback_ips: Vec<IpAddr>,
    /// The entry's `transports`, or `None` when the entry has no such field.
    /// Read it through [`ProfileRelay::transports`].
    pub listed_transports: Option<Vec<Transport>>,
}

/// A transport a profile relay serves, as the profile spells it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Transport {
    Tcp,
    Quic,
}

impl Transport {
    pub fn as_str(self) -> &'static str {
        match self {
            Transport::Tcp => "tcp",
            Transport::Quic => "quic",
        }
    }
}

impl fmt::Display for Transport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// What an entry without `transports` means: both, as before the field.
const IMPLIED_TRANSPORTS: &[Transport] = &[Transport::Tcp, Transport::Quic];

impl ProfileRelay {
    /// The transports this relay serves: its entry's list, or `tcp` and
    /// `quic` when the entry has none.
    pub fn transports(&self) -> &[Transport] {
        self.listed_transports
            .as_deref()
            .unwrap_or(IMPLIED_TRANSPORTS)
    }

    /// Whether this relay serves `transport`.
    pub fn serves(&self, transport: Transport) -> bool {
        self.transports().contains(&transport)
    }
}

// Unknown fields are ignored (see the module docs); a duplicate of a field
// read here is still an error, from serde's derived visitor.
#[derive(Deserialize)]
struct RawProfile {
    schema_version: u32,
    network_id: String,
    relays: Vec<RawRelay>,
    protocol_namespace: String,
}

#[derive(Deserialize)]
struct RawRelay {
    peer_id: String,
    dns_name: String,
    port: u16,
    fallback_ips: Vec<IpAddr>,
    /// Absent in profiles from before the field; see the module docs. A
    /// field that is present must be a list: `null` is refused, as the app
    /// refuses it.
    #[serde(default, deserialize_with = "present")]
    transports: Option<Vec<Transport>>,
}

/// A field that, when present, holds a value (never `null`).
fn present<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    T::deserialize(deserializer).map(Some)
}

/// Why a profile was refused.
#[derive(Debug, thiserror::Error)]
#[error("invalid network profile: {0}")]
pub struct ProfileError(String);

fn invalid<T>(message: impl Into<String>) -> Result<T, ProfileError> {
    Err(ProfileError(message.into()))
}

impl NetworkProfile {
    /// Read and validate the profile at `path`.
    pub fn load(path: &Path) -> Result<Self, ProfileError> {
        let file = std::fs::File::open(path)
            .map_err(|e| ProfileError(format!("cannot open {}: {e}", path.display())))?;
        let mut bytes = Vec::new();
        file.take(MAX_BYTES as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(|e| ProfileError(format!("cannot read {}: {e}", path.display())))?;
        Self::parse(&bytes)
    }

    /// Parse and validate a profile document.
    pub fn parse(bytes: &[u8]) -> Result<Self, ProfileError> {
        if bytes.len() > MAX_BYTES {
            return invalid(format!("exceeds {MAX_BYTES} bytes"));
        }
        let raw: RawProfile =
            serde_json::from_slice(bytes).map_err(|e| ProfileError(format!("JSON: {e}")))?;
        raw.validate()
    }

    /// Wire protocol identifiers derived from this profile's
    /// `protocol_namespace`.
    pub fn wire_protocols(&self) -> WireProtocols {
        WireProtocols::for_namespace(&self.protocol_namespace)
            .expect("validated network profile has a valid protocol_namespace")
    }

    /// The entry for the relay `peer`, if the profile lists it.
    pub fn relay(&self, peer: &PeerId) -> Option<&ProfileRelay> {
        self.relays.iter().find(|r| r.peer_id == *peer)
    }

    /// A warning when the entry for the relay `local` disagrees with whether
    /// it runs QUIC: the entry lists `quic` while QUIC is off (clients will
    /// dial a QUIC address that never answers), or QUIC is on while the
    /// entry does not list it (no client will dial it). `None` when they
    /// agree or the profile does not list `local`.
    pub fn transport_mismatch(&self, local: &PeerId, quic: bool) -> Option<String> {
        let entry = self.relay(local)?;
        let implied = if entry.listed_transports.is_none() {
            " (the entry has no transports field, which means tcp and quic)"
        } else {
            ""
        };
        match (entry.serves(Transport::Quic), quic) {
            (true, false) => Some(format!(
                "the network profile lists quic for this relay ({}){implied}, but QUIC is off: \
                 clients will dial a QUIC address that never answers. Turn QUIC on or remove \
                 quic from the entry's transports",
                entry.dns_name
            )),
            (false, true) => Some(format!(
                "QUIC is on, but the network profile does not list quic for this relay ({}): \
                 no client will dial it. Add quic to the entry's transports or turn QUIC off",
                entry.dns_name
            )),
            _ => None,
        }
    }
}

impl RawProfile {
    /// The checks of `NetworkProfile::validate` in the app's
    /// `src-tauri/src/network_profile.rs` for the fields read here, in the
    /// same order, plus its placeholder scan over the same strings.
    fn validate(self) -> Result<NetworkProfile, ProfileError> {
        if self.schema_version != SCHEMA_VERSION {
            return invalid(format!(
                "unsupported schema version {}",
                self.schema_version
            ));
        }
        validate_identifier("network_id", &self.network_id)?;
        if self.relays.is_empty() {
            return invalid("at least one relay is required");
        }
        let expected_namespace = format!("/alexandria/{}", self.network_id);
        if self.protocol_namespace != expected_namespace {
            return invalid(format!("protocol_namespace must be {expected_namespace:?}"));
        }
        reject_placeholder(&self.network_id)?;
        reject_placeholder(&self.protocol_namespace)?;

        let mut relay_ids = HashSet::new();
        let mut relay_hosts = HashSet::new();
        let mut relays = Vec::with_capacity(self.relays.len());
        for relay in self.relays {
            reject_placeholder(&relay.peer_id)?;
            let peer_id = relay
                .peer_id
                .parse::<PeerId>()
                .map_err(|e| ProfileError(format!("invalid relay peer_id: {e}")))?;
            if !relay_ids.insert(peer_id) {
                return invalid(format!("duplicate relay peer_id: {}", relay.peer_id));
            }
            validate_dns_name(&relay.dns_name)?;
            reject_placeholder(&relay.dns_name)?;
            if !relay_hosts.insert(relay.dns_name.clone()) {
                return invalid(format!("duplicate relay dns_name: {}", relay.dns_name));
            }
            if relay.port == 0 {
                return invalid(format!("relay {} has port zero", relay.dns_name));
            }
            if relay.fallback_ips.is_empty() {
                return invalid(format!(
                    "relay {} requires at least one public fallback IP",
                    relay.dns_name
                ));
            }
            for ip in &relay.fallback_ips {
                if !is_public_ip(ip) {
                    return invalid(format!(
                        "relay {} has non-public fallback IP {ip}",
                        relay.dns_name
                    ));
                }
            }
            if let Some(transports) = &relay.transports {
                validate_transports(&relay.dns_name, transports)?;
            }
            relays.push(ProfileRelay {
                peer_id,
                dns_name: relay.dns_name,
                port: relay.port,
                fallback_ips: relay.fallback_ips,
                listed_transports: relay.transports,
            });
        }

        Ok(NetworkProfile {
            network_id: self.network_id,
            protocol_namespace: self.protocol_namespace,
            relays,
        })
    }
}

// The helpers below are the app's, from `src-tauri/src/network_profile.rs`,
// unchanged in behaviour.

fn validate_identifier(field: &str, value: &str) -> Result<(), ProfileError> {
    if value.trim().is_empty() {
        return invalid(format!("{field} must not be blank"));
    }
    if value.len() > 64
        || !value
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
    {
        return invalid(format!(
            "{field} must contain only lowercase ASCII letters, digits, '-' or '_'"
        ));
    }
    Ok(())
}

fn validate_dns_name(value: &str) -> Result<(), ProfileError> {
    if value.trim().is_empty() {
        return invalid("relay dns_name must not be blank");
    }
    if value.len() > 253
        || value.starts_with('.')
        || value.ends_with('.')
        || value.split('.').any(|label| {
            label.is_empty()
                || label.len() > 63
                || label.starts_with('-')
                || label.ends_with('-')
                || !label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
    {
        return invalid(format!("invalid relay dns_name: {value}"));
    }
    Ok(())
}

/// The app's rules for a relay's `transports`: at least one, none repeated,
/// and `tcp` among them (circuits and the PROXY protocol path are TCP only).
/// Unknown values are refused by the [`Transport`] decoder.
fn validate_transports(dns_name: &str, transports: &[Transport]) -> Result<(), ProfileError> {
    if transports.is_empty() {
        return invalid(format!("relay {dns_name} must list at least one transport"));
    }
    let mut seen = HashSet::new();
    for transport in transports {
        if !seen.insert(transport) {
            return invalid(format!(
                "relay {dns_name} lists transport {transport} more than once"
            ));
        }
    }
    if !transports.contains(&Transport::Tcp) {
        return invalid(format!(
            "relay {dns_name} must list tcp among its transports"
        ));
    }
    Ok(())
}

/// The app's `reject_placeholders`, applied to the strings read here.
fn reject_placeholder(value: &str) -> Result<(), ProfileError> {
    let upper = value.to_ascii_uppercase();
    if ["PLACEHOLDER", "CHANGEME", "REPLACE_ME", "TODO"]
        .iter()
        .any(|marker| upper.contains(marker))
    {
        return invalid(format!("unresolved placeholder value: {value}"));
    }
    Ok(())
}

/// The app's fallback-IP rule. Not the routing-table filter
/// (`addr::is_globally_routable`): this one follows the app exactly and is
/// stricter, also refusing documentation, benchmarking and reserved ranges.
fn is_public_ip(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => is_public_ipv4(*ip),
        IpAddr::V6(ip) => is_public_ipv6(*ip),
    }
}

fn is_public_ipv4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    !(ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_multicast()
        || ip.is_broadcast()
        || ip.is_unspecified()
        || a == 0
        || (a == 100 && (64..=127).contains(&b))
        || (a == 192 && b == 0 && c == 0)
        || (a == 192 && b == 0 && c == 2)
        || (a == 198 && (b == 18 || b == 19))
        || (a == 198 && b == 51 && c == 100)
        || (a == 203 && b == 0 && c == 113)
        || a >= 240)
}

fn is_public_ipv6(ip: Ipv6Addr) -> bool {
    let segments = ip.segments();
    if let Some(mapped) = ip.to_ipv4_mapped() {
        return is_public_ipv4(mapped);
    }
    !(ip.is_loopback()
        || ip.is_multicast()
        || ip.is_unspecified()
        || (segments[0] & 0xffc0) == 0xfe80
        || (segments[0] & 0xfe00) == 0xfc00
        || (segments[0] == 0x2001 && segments[1] == 0x0db8)
        || (segments[0] == 0x0100 && segments[1..].iter().all(|segment| *segment == 0)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};

    const PEER_A: &str = "12D3KooWDpJ7As7BWAwRMfu1VU2WCqNjvq387JEYKDBj4kx6nXTN";

    /// A synthetic profile: two relays, plus app-only fields the relay must
    /// ignore.
    fn valid() -> Value {
        let peer_b = PeerId::random().to_string();
        json!({
            "schema_version": 1,
            "network_id": "testnet",
            "profile_revision": 1,
            "relays": [
                {
                    "peer_id": PEER_A,
                    "dns_name": "relay-a.example.org",
                    "port": 4001,
                    "fallback_ips": ["198.51.99.1"],
                    "registry_https_origin": "https://relay-a.example.org"
                },
                {
                    "peer_id": peer_b,
                    "dns_name": "relay-b.example.org",
                    "port": 4002,
                    "fallback_ips": ["198.51.99.2", "2a01:4f8::1"],
                    "registry_https_origin": "https://relay-b.example.org"
                }
            ],
            "receipt_issuer_keys": [PEER_A],
            "cloud_https_origin": null,
            "protocol_namespace": "/alexandria/testnet"
        })
    }

    fn parse(value: &Value) -> Result<NetworkProfile, ProfileError> {
        NetworkProfile::parse(&serde_json::to_vec(value).unwrap())
    }

    fn refused(value: &Value, expected: &str) {
        let error = parse(value).expect_err("profile accepted").to_string();
        assert!(error.contains(expected), "{error:?} lacks {expected:?}");
    }

    #[test]
    fn a_valid_profile_yields_the_relay_coordinates() {
        let profile = parse(&valid()).unwrap();
        assert_eq!(profile.network_id, "testnet");
        assert_eq!(profile.protocol_namespace, "/alexandria/testnet");
        assert_eq!(profile.relays.len(), 2);
        let a = &profile.relays[0];
        assert_eq!(a.peer_id.to_string(), PEER_A);
        assert_eq!(a.dns_name, "relay-a.example.org");
        assert_eq!(a.port, 4001);
        assert_eq!(
            a.fallback_ips,
            vec!["198.51.99.1".parse::<IpAddr>().unwrap()]
        );
    }

    #[test]
    fn the_namespace_must_be_bound_to_the_network_id() {
        let mut p = valid();
        p["protocol_namespace"] = json!("/alexandria/othernet");
        refused(&p, "protocol_namespace");
        p["network_id"] = json!("othernet");
        assert!(parse(&p).is_ok());
    }

    #[test]
    fn identity_fields_are_checked_like_the_app_checks_them() {
        let mut p = valid();
        p["schema_version"] = json!(2);
        refused(&p, "schema version");

        let mut p = valid();
        p["network_id"] = json!("TestNet");
        p["protocol_namespace"] = json!("/alexandria/TestNet");
        refused(&p, "network_id");

        let mut p = valid();
        p["network_id"] = json!(" ");
        refused(&p, "network_id must not be blank");

        let mut p = valid();
        p["relays"] = json!([]);
        refused(&p, "at least one relay");

        let mut p = valid();
        p["network_id"] = json!("todo-net");
        p["protocol_namespace"] = json!("/alexandria/todo-net");
        refused(&p, "placeholder");
    }

    #[test]
    fn relay_entries_are_checked_like_the_app_checks_them() {
        let cases: &[(&str, Value, &str)] = &[
            ("peer_id", json!("not-a-peer-id"), "invalid relay peer_id"),
            (
                "dns_name",
                json!("Relay.example.org"),
                "invalid relay dns_name",
            ),
            (
                "dns_name",
                json!("relay..example.org"),
                "invalid relay dns_name",
            ),
            (
                "dns_name",
                json!("-relay.example.org"),
                "invalid relay dns_name",
            ),
            ("dns_name", json!("changeme.example.org"), "placeholder"),
            ("port", json!(0), "port zero"),
            ("fallback_ips", json!([]), "at least one public fallback IP"),
            (
                "fallback_ips",
                json!(["127.0.0.1"]),
                "non-public fallback IP",
            ),
            (
                "fallback_ips",
                json!(["10.1.2.3"]),
                "non-public fallback IP",
            ),
            (
                "fallback_ips",
                json!(["100.64.0.1"]),
                "non-public fallback IP",
            ),
            (
                "fallback_ips",
                json!(["203.0.113.9"]),
                "non-public fallback IP",
            ),
            ("fallback_ips", json!(["fd00::1"]), "non-public fallback IP"),
            (
                "fallback_ips",
                json!(["2001:db8::1"]),
                "non-public fallback IP",
            ),
            (
                "fallback_ips",
                json!(["::ffff:192.168.0.1"]),
                "non-public fallback IP",
            ),
        ];
        for (field, value, expected) in cases {
            let mut p = valid();
            p["relays"][1][field] = value.clone();
            refused(&p, expected);
        }

        let mut p = valid();
        p["relays"][1]["peer_id"] = json!(PEER_A);
        refused(&p, "duplicate relay peer_id");

        let mut p = valid();
        p["relays"][1]["dns_name"] = json!("relay-a.example.org");
        refused(&p, "duplicate relay dns_name");
    }

    #[test]
    fn an_entry_without_transports_means_tcp_and_quic() {
        let profile = parse(&valid()).unwrap();
        for relay in &profile.relays {
            assert_eq!(relay.listed_transports, None);
            assert_eq!(relay.transports(), [Transport::Tcp, Transport::Quic]);
            assert!(relay.serves(Transport::Quic));
        }
    }

    #[test]
    fn listed_transports_are_read() {
        let mut p = valid();
        p["relays"][0]["transports"] = json!(["tcp"]);
        p["relays"][1]["transports"] = json!(["quic", "tcp"]);
        let profile = parse(&p).unwrap();
        assert_eq!(profile.relays[0].transports(), [Transport::Tcp]);
        assert!(!profile.relays[0].serves(Transport::Quic));
        assert_eq!(
            profile.relays[1].transports(),
            [Transport::Quic, Transport::Tcp]
        );
        assert!(profile.relays[1].serves(Transport::Quic));
    }

    #[test]
    fn transports_are_checked_like_the_app_checks_them() {
        for (value, expected) in [
            (json!([]), "at least one transport"),
            (json!(["tcp", "tcp"]), "more than once"),
            (json!(["tcp", "quic", "quic"]), "more than once"),
            (json!(["quic"]), "must list tcp"),
            (json!(["tcp", "udp"]), "unknown variant"),
            (json!(["TCP"]), "unknown variant"),
            (json!("tcp"), "JSON"),
            (json!(null), "JSON"),
        ] {
            let mut p = valid();
            p["relays"][1]["transports"] = value;
            refused(&p, expected);
        }
    }

    #[test]
    fn a_mismatch_between_the_own_entry_and_the_quic_setting_is_reported() {
        let peer_a: PeerId = PEER_A.parse().unwrap();
        let mut p = valid();
        p["relays"][0]["transports"] = json!(["tcp", "quic"]);
        let lists_quic = parse(&p).unwrap();
        let warning = lists_quic.transport_mismatch(&peer_a, false).unwrap();
        assert!(warning.contains("lists quic"), "{warning}");
        assert!(warning.contains("QUIC is off"), "{warning}");
        assert!(warning.contains("relay-a.example.org"), "{warning}");
        assert_eq!(lists_quic.transport_mismatch(&peer_a, true), None);

        p["relays"][0]["transports"] = json!(["tcp"]);
        let tcp_only = parse(&p).unwrap();
        let warning = tcp_only.transport_mismatch(&peer_a, true).unwrap();
        assert!(warning.contains("QUIC is on"), "{warning}");
        assert!(warning.contains("does not list quic"), "{warning}");
        assert_eq!(tcp_only.transport_mismatch(&peer_a, false), None);

        // Without the field the entry means both, and the warning says so.
        let implied = parse(&valid()).unwrap();
        let warning = implied.transport_mismatch(&peer_a, false).unwrap();
        assert!(warning.contains("no transports field"), "{warning}");
        assert_eq!(implied.transport_mismatch(&peer_a, true), None);

        // A relay the profile does not list has no entry to disagree with.
        assert_eq!(tcp_only.transport_mismatch(&PeerId::random(), true), None);
    }

    #[test]
    fn malformed_duplicated_and_oversized_documents_fail_closed() {
        assert!(NetworkProfile::parse(b"{").is_err());
        assert!(NetworkProfile::parse(&vec![b' '; MAX_BYTES + 1])
            .unwrap_err()
            .to_string()
            .contains("exceeds"));

        // A second `network_id` must not override the first.
        let text = serde_json::to_string(&valid()).unwrap();
        let duplicated = format!("{},\"network_id\":\"othernet\"}}", &text[..text.len() - 1]);
        assert!(NetworkProfile::parse(duplicated.as_bytes())
            .unwrap_err()
            .to_string()
            .contains("duplicate field"));

        let mut p = valid();
        p.as_object_mut().unwrap().remove("protocol_namespace");
        refused(&p, "protocol_namespace");
    }
}

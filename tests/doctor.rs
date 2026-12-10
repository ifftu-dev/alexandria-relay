//! `alexandria-relay doctor`, run as an operator would: the real binary,
//! judged by its exit code and summary.

mod common;

use std::process::{Command, Output};

use common::{TempDir, ADMIN_TOKEN, TEST_NAMESPACE};

/// Run `doctor` on loopback with ephemeral ports, plus `extra` flags.
fn doctor(data_dir: &TempDir, extra: &[&str], admin_token: Option<&str>) -> Output {
    doctor_with_seed(data_dir, extra, admin_token, None)
}

/// [`doctor`], with `RELAY_SEED` set to `seed` when given.
fn doctor_with_seed(
    data_dir: &TempDir,
    extra: &[&str],
    admin_token: Option<&str>,
    seed: Option<&str>,
) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_alexandria-relay"));
    cmd.arg("doctor")
        .args([
            "--port",
            "0",
            "--quic-port",
            "0",
            "--listen-ip4",
            "127.0.0.1",
            "--listen-ip6",
            "off",
            "--metrics-bind",
            "127.0.0.1",
            "--metrics-port",
            "0",
        ])
        .arg("--data-dir")
        .arg(data_dir.path());
    if !extra
        .iter()
        .any(|flag| *flag == "--network-profile" || *flag == "--protocol-namespace")
    {
        cmd.args(["--protocol-namespace", TEST_NAMESPACE]);
    }
    cmd.args(extra)
        .env_remove("RELAY_SEED")
        .env_remove("RELAY_PUBLIC_HOST")
        .env_remove("RELAY_QUIC")
        .env_remove("RELAY_TCP_PROXY_PROTOCOL")
        .env_remove("RELAY_PROXY_HEADER_TIMEOUT_SECS")
        .env_remove("RELAY_NETWORK_PROFILE")
        .env_remove("RELAY_PROTOCOL_NAMESPACE")
        .env("RUST_LOG", "warn");
    match admin_token {
        Some(token) => cmd.env("RELAY_ADMIN_TOKEN", token),
        None => cmd.env_remove("RELAY_ADMIN_TOKEN"),
    };
    if let Some(seed) = seed {
        cmd.env("RELAY_SEED", seed);
    }
    cmd.output().expect("run alexandria-relay doctor")
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

#[test]
fn doctor_passes_when_every_advertised_address_answers() {
    let dir = TempDir::new();
    let output = doctor(&dir, &["--public-host", "localhost"], Some(ADMIN_TOKEN));
    let summary = stdout(&output);
    assert!(
        output.status.success(),
        "{summary}\n{}",
        String::from_utf8_lossy(&output.stderr)
    );

    // The advertised name was dialled over both transports and answered.
    // (`localhost` may also resolve to ::1, which this IPv4-only relay
    // does not listen on; the doctor reports that address as failed.)
    assert!(summary.contains("ok    /dns4/localhost/tcp/"), "{summary}");
    assert!(summary.contains("ok    /dns4/localhost/udp/"), "{summary}");
    assert!(summary.contains("Result: reachable"), "{summary}");
    assert!(
        summary.contains("Transports: TCP (PROXY protocol off), QUIC on"),
        "{summary}"
    );
    // A reservation was made and its address set listed.
    assert!(summary.contains("/p2p-circuit"), "{summary}");
    assert!(summary.contains("writable"), "{summary}");
    assert!(
        summary.contains("admin token: configured, accepted"),
        "{summary}"
    );
}

/// A loopback TLS server with rustls's `aws-lc-rs` defaults that completes
/// one handshake. Returns its origin.
fn https_server() -> String {
    use std::sync::Arc;

    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).expect("cert");
    let key = rustls::pki_types::PrivateKeyDer::Pkcs8(cert.key_pair.serialize_der().into());
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .expect("versions")
    .with_no_client_auth()
    .with_single_cert(vec![cert.cert.der().clone()], key)
    .expect("server config");
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().expect("local addr").port();
    std::thread::spawn(move || {
        let (mut socket, _) = listener.accept().expect("accept");
        let mut conn = rustls::ServerConnection::new(Arc::new(config)).expect("server");
        while conn.is_handshaking() {
            if conn.complete_io(&mut socket).is_err() {
                break;
            }
        }
    });
    format!("https://127.0.0.1:{port}")
}

#[test]
fn doctor_reads_the_key_exchange_of_each_transport_and_an_https_origin() {
    let dir = TempDir::new();
    let origin = https_server();
    let output = doctor(
        &dir,
        &["--public-host", "localhost", "--https-origin", &origin],
        None,
    );
    let summary = stdout(&output);
    assert!(output.status.success(), "{summary}");
    let table: Vec<&str> = summary
        .lines()
        .skip_while(|line| *line != "Key exchange negotiated:")
        .take(5)
        .collect();
    assert_eq!(
        table,
        [
            "Key exchange negotiated:",
            "  path   key exchange     evidence",
            "  TCP    X25519MLKEM768   observed",
            "  QUIC   X25519MLKEM768   observed",
            "  HTTPS  X25519MLKEM768   observed",
        ],
        "{summary}"
    );
}

#[test]
fn doctor_fails_without_an_external_host() {
    let dir = TempDir::new();
    let output = doctor(&dir, &[], None);
    let summary = stdout(&output);
    assert!(!output.status.success(), "{summary}");
    assert!(summary.contains("--public-host"), "{summary}");
    assert!(summary.contains("admin token: not configured"), "{summary}");
}

#[test]
fn doctor_fails_when_the_advertised_address_resolves_but_nothing_answers() {
    // `::1` resolves without a lookup, and nothing listens there: the relay
    // binds IPv4 loopback only. Its IPv6 forms are dialled and refused,
    // which proves the doctor dials rather than stopping at resolution.
    let dir = TempDir::new();
    let output = doctor(&dir, &["--public-host", "::1"], None);
    let summary = stdout(&output);
    assert!(!output.status.success(), "{summary}");
    assert!(summary.contains("FAIL  /ip6/::1/tcp/"), "{summary}");
    assert!(summary.contains("Reachable on 0 of"), "{summary}");
    assert!(summary.contains("Result: NOT reachable"), "{summary}");
}

#[test]
fn doctor_fails_when_no_advertised_address_answers() {
    // `invalid.` never resolves (RFC 6761), so nothing advertised is
    // reachable.
    let dir = TempDir::new();
    let output = doctor(&dir, &["--public-host", "relay.invalid"], None);
    let summary = stdout(&output);
    assert!(!output.status.success(), "{summary}");
    assert!(summary.contains("FAIL"), "{summary}");
}

#[test]
fn doctor_with_quic_off_says_so_and_dials_tcp_only() {
    let dir = TempDir::new();
    let output = doctor(
        &dir,
        &["--public-host", "localhost", "--quic", "false"],
        None,
    );
    let summary = stdout(&output);
    assert!(output.status.success(), "{summary}");
    assert!(
        summary.contains("Transports: TCP (PROXY protocol off), QUIC off"),
        "{summary}"
    );
    assert!(summary.contains("ok    /dns4/localhost/tcp/"), "{summary}");
    assert!(!summary.contains("/udp/"), "no QUIC dial: {summary}");
}

#[test]
fn doctor_with_proxy_protocol_on_says_its_dials_need_the_proxy() {
    let dir = TempDir::new();
    let output = doctor(
        &dir,
        &[
            "--public-host",
            "localhost",
            "--quic",
            "false",
            "--tcp-proxy-protocol",
            "v2",
            "--proxy-header-timeout-secs",
            "1",
        ],
        None,
    );
    let summary = stdout(&output);
    assert!(
        summary.contains("Transports: TCP (PROXY protocol v2), QUIC off"),
        "{summary}"
    );
    // Its own dials send no header, so they are refused; the note says why
    // and points at `probe`.
    assert!(
        summary.contains("pass only when they go through the proxy"),
        "{summary}"
    );
    assert!(summary.contains("alexandria-relay probe"), "{summary}");
    assert!(summary.contains("FAIL  /dns4/localhost/tcp/"), "{summary}");
    assert!(!output.status.success(), "{summary}");
}

#[test]
fn doctor_with_both_transports_and_proxy_protocol_on_lists_both() {
    let dir = TempDir::new();
    let output = doctor(
        &dir,
        &[
            "--public-host",
            "localhost",
            "--tcp-proxy-protocol",
            "v2",
            "--proxy-header-timeout-secs",
            "1",
        ],
        None,
    );
    let summary = stdout(&output);
    assert!(
        summary.contains("Transports: TCP (PROXY protocol v2), QUIC on"),
        "{summary}"
    );
    // QUIC carries no header, so its dial still answers.
    assert!(summary.contains("ok    /dns4/localhost/udp/"), "{summary}");
    assert!(summary.contains("FAIL  /dns4/localhost/tcp/"), "{summary}");
    assert!(
        summary.contains("pass only when they go through the proxy"),
        "{summary}"
    );
}

/// A seed for a known PeerId, so a profile can list the relay doctor starts.
const SEED: &str = "1111111111111111111111111111111111111111111111111111111111111111";

/// Write a network profile whose only relay is the one `SEED` gives, with
/// `transports` in its entry (none when `None`), and return its path.
fn own_entry_profile(dir: &TempDir, transports: Option<serde_json::Value>) -> String {
    let peer_id = alexandria_relay::config::keypair_from_seed(SEED)
        .public()
        .to_peer_id();
    let mut entry = serde_json::json!({
        "peer_id": peer_id.to_string(),
        "dns_name": "localhost",
        "port": 4001,
        "fallback_ips": ["198.51.99.1"]
    });
    if let Some(transports) = transports {
        entry["transports"] = transports;
    }
    let profile = serde_json::json!({
        "schema_version": 1,
        "network_id": "doctor-test",
        "protocol_namespace": "/alexandria/doctor-test",
        "relays": [entry]
    });
    let path = dir.path().join("network.json");
    std::fs::write(&path, profile.to_string()).expect("write profile");
    path.to_string_lossy().into_owned()
}

#[test]
fn doctor_warns_when_the_profile_lists_quic_but_quic_is_off() {
    let dir = TempDir::new();
    let profile = own_entry_profile(&dir, Some(serde_json::json!(["tcp", "quic"])));
    let output = doctor_with_seed(
        &dir,
        &[
            "--public-host",
            "localhost",
            "--quic",
            "false",
            "--network-profile",
            &profile,
        ],
        None,
        Some(SEED),
    );
    let summary = stdout(&output);
    assert!(output.status.success(), "{summary}");
    let warning = summary
        .lines()
        .find(|line| line.starts_with("WARN  "))
        .unwrap_or_else(|| panic!("no warning: {summary}"));
    assert!(warning.contains("lists quic"), "{summary}");
    assert!(warning.contains("QUIC is off"), "{summary}");
    // Beside the transport line.
    let transport = summary
        .lines()
        .position(|line| line.starts_with("Transports:"))
        .expect("transport line");
    assert_eq!(
        summary.lines().nth(transport + 1),
        Some(warning),
        "{summary}"
    );
}

#[test]
fn doctor_warns_when_quic_is_on_but_the_profile_does_not_list_it() {
    let dir = TempDir::new();
    let profile = own_entry_profile(&dir, Some(serde_json::json!(["tcp"])));
    let output = doctor_with_seed(
        &dir,
        &["--public-host", "localhost", "--network-profile", &profile],
        None,
        Some(SEED),
    );
    let summary = stdout(&output);
    assert!(output.status.success(), "{summary}");
    assert!(
        summary
            .lines()
            .any(|line| line.starts_with("WARN  ") && line.contains("does not list quic")),
        "{summary}"
    );
}

#[test]
fn doctor_says_nothing_when_the_profile_agrees_with_the_quic_setting() {
    let dir = TempDir::new();
    let profile = own_entry_profile(&dir, Some(serde_json::json!(["tcp"])));
    let output = doctor_with_seed(
        &dir,
        &[
            "--public-host",
            "localhost",
            "--quic",
            "false",
            "--network-profile",
            &profile,
        ],
        None,
        Some(SEED),
    );
    let summary = stdout(&output);
    assert!(output.status.success(), "{summary}");
    assert!(!summary.contains("WARN"), "{summary}");
}

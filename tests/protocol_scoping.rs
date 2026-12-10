//! Integration tests for network-scoped wire protocol IDs (`{protocol_namespace}/...`).

mod common;

use std::time::{Duration, Instant};

use alexandria_relay::profile::WireProtocols;
use alexandria_relay::{start, RelayConfig};
use common::{identify_relay_with_namespace, TempDir, TestClient, TestRelay, STEP_TIMEOUT};
use futures::StreamExt;
use libp2p::kad::{self, store::MemoryStore, QueryResult, Quorum, Record, RecordKey};
use libp2p::multiaddr::Protocol;
use libp2p::swarm::SwarmEvent;
use libp2p::{tcp, tls, yamux, Multiaddr, PeerId, SwarmBuilder};

#[tokio::test]
async fn relay_refuses_to_start_without_namespace_or_profile() {
    let dir = TempDir::new();
    let mut config = common::test_config(dir.path());
    config.protocol_namespace = None;
    config.network_profile = None;
    let err = match start(config).await {
        Ok(_) => panic!("expected relay start to fail without namespace"),
        Err(err) => err.to_string(),
    };
    assert!(
        err.contains("--protocol-namespace") && err.contains("--network-profile"),
        "{err}"
    );
}

#[tokio::test]
async fn relay_refuses_mismatched_profile_and_explicit_namespace() {
    let dir = TempDir::new();
    let profile_path = dir.path().join("profile.json");
    let peer_id = libp2p::identity::Keypair::generate_ed25519()
        .public()
        .to_peer_id()
        .to_string();
    std::fs::write(
        &profile_path,
        serde_json::json!({
            "schema_version": 1,
            "network_id": "net-a",
            "protocol_namespace": "/alexandria/net-a",
            "relays": [{
                "peer_id": peer_id,
                "dns_name": "relay.example.org",
                "port": 4001,
                "fallback_ips": ["198.51.99.1"]
            }]
        })
        .to_string(),
    )
    .expect("write profile");

    let mut config: RelayConfig = common::test_config(dir.path());
    config.network_profile = Some(profile_path);
    config.protocol_namespace = Some("/alexandria/net-b".to_string());
    let err = match start(config).await {
        Ok(_) => panic!("expected conflicting namespaces to fail"),
        Err(err) => err.to_string(),
    };
    assert!(err.contains("does not match"), "{err}");
}

#[tokio::test]
async fn relay_refuses_invalid_protocol_namespace() {
    for bad in [
        "/alexandria/Upper",
        "/other/preprod",
        "/alexandria/",
        "/alexandria/todo-net",
        "alexandria/preprod",
    ] {
        let dir = TempDir::new();
        let mut config = common::test_config(dir.path());
        config.protocol_namespace = Some(bad.to_string());
        assert!(start(config).await.is_err(), "accepted invalid {bad:?}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn same_namespace_connects_and_cross_namespace_cannot_crosstalk() {
    let ns_a = "/alexandria/net-a";
    let ns_b = "/alexandria/net-b";
    let relay = TestRelay::start_with(|c| {
        c.protocol_namespace = Some(ns_a.to_string());
    })
    .await;

    // 1. Identify reports the exact scoped protocol version.
    let info = identify_relay_with_namespace(&relay.tcp_addr(), ns_a).await;
    assert_eq!(info.protocol_version, "/alexandria/net-a/id/1.0");
    assert!(
        info.protocols
            .iter()
            .any(|p| p.as_ref() == "/alexandria/net-a/kad/1.0"),
        "expected scoped kad protocol in {:?}",
        info.protocols
    );
    assert!(
        info.protocols
            .iter()
            .any(|p| p.as_ref() == "/alexandria/net-a/username-reg/1.0"),
        "expected scoped username-reg protocol in {:?}",
        info.protocols
    );
    assert!(
        !info
            .protocols
            .iter()
            .any(|p| p.as_ref() == "/alexandria/kad/1.0"
                || p.as_ref() == "/alexandria/username-reg/1.0"),
        "unscoped protocols must not be advertised: {:?}",
        info.protocols
    );

    // 2. Same-namespace username-reg succeeds.
    let mut same_client = TestClient::new_for_namespace(ns_a);
    let claim_a = common::signed_claim(1, "alice_ns_a", 1_700_000_000);
    let resp = same_client
        .request_receipt(&relay.tcp_addr(), &claim_a)
        .await;
    assert!(
        matches!(
            resp,
            alexandria_relay::username_reg::ReceiptResponse::Granted(_)
        ),
        "expected Granted on same namespace, got {resp:?}"
    );

    // 3. Cross-namespace username-reg fails protocol negotiation.
    let mut foreign_client = TestClient::new_for_namespace(ns_b);
    let claim_b = common::signed_claim(2, "bob_ns_b", 1_700_000_000);
    let err = foreign_client
        .request_receipt_result(&relay.tcp_addr(), &claim_b)
        .await
        .expect_err("expected foreign-namespace receipt request to fail");
    assert!(
        err.to_lowercase()
            .contains("supports none of the requested protocols")
            || err.to_lowercase().contains("unsupported"),
        "expected unsupported-protocols failure for foreign namespace, got: {err}"
    );

    // 4. Cross-namespace Kademlia put fails protocol negotiation, while same-namespace succeeds.
    assert!(
        kad_put(&relay.tcp_addr(), ns_a, b"key-a", b"val-a").await,
        "same-namespace Kademlia put should succeed"
    );
    assert!(
        !kad_put(&relay.tcp_addr(), ns_b, b"key-b", b"val-b").await,
        "foreign-namespace Kademlia put must fail"
    );

    // 5. Probe with matching namespace passes; probe with foreign namespace fails Identify check.
    let port = common::port_of(relay.handle().listen_addrs(), false)
        .expect("TCP port")
        .to_string();
    let peer_id = relay.handle().peer_id().to_string();

    let ok_probe = tokio::process::Command::new(env!("CARGO_BIN_EXE_alexandria-relay"))
        .args([
            "probe",
            "--host",
            "127.0.0.1",
            "--port",
            &port,
            "--peer-id",
            &peer_id,
            "--protocol-namespace",
            ns_a,
            "--timeout-secs",
            "5",
        ])
        .output()
        .await
        .expect("run probe");
    assert!(
        ok_probe.status.success(),
        "matching namespace probe failed: {}",
        String::from_utf8_lossy(&ok_probe.stdout)
    );

    let bad_probe = tokio::process::Command::new(env!("CARGO_BIN_EXE_alexandria-relay"))
        .args([
            "probe",
            "--host",
            "127.0.0.1",
            "--port",
            &port,
            "--peer-id",
            &peer_id,
            "--protocol-namespace",
            ns_b,
            "--timeout-secs",
            "5",
        ])
        .output()
        .await
        .expect("run probe");
    let out = String::from_utf8_lossy(&bad_probe.stdout);
    assert!(!bad_probe.status.success(), "foreign probe passed: {out}");
    assert!(out.contains("/alexandria/net-a/id/1.0"), "{out}");
    assert!(out.contains("/alexandria/net-b/id/1.0"), "{out}");

    relay.stop().await;
}

async fn kad_put(relay_addr: &Multiaddr, namespace: &str, key: &[u8], value: &[u8]) -> bool {
    let protocols = WireProtocols::for_namespace(namespace).expect("valid namespace");
    let mut swarm = SwarmBuilder::with_new_identity()
        .with_tokio()
        .with_tcp(
            tcp::Config::default(),
            tls::Config::new,
            yamux::Config::default,
        )
        .expect("TCP transport")
        .with_behaviour(|keypair| {
            let peer = keypair.public().to_peer_id();
            let config = kad::Config::new(protocols.kademlia.clone());
            let mut kad = kad::Behaviour::with_config(peer, MemoryStore::new(peer), config);
            kad.set_mode(Some(kad::Mode::Client));
            kad
        })
        .expect("behaviour")
        .with_swarm_config(|c| c.with_idle_connection_timeout(Duration::from_secs(15)))
        .build();
    let relay_peer: PeerId = relay_addr
        .iter()
        .find_map(|p| match p {
            Protocol::P2p(peer) => Some(peer),
            _ => None,
        })
        .expect("relay /p2p");
    swarm
        .behaviour_mut()
        .add_address(&relay_peer, relay_addr.clone());
    let record = Record {
        key: RecordKey::new(&key),
        value: value.to_vec(),
        publisher: Some(*swarm.local_peer_id()),
        expires: Some(Instant::now() + Duration::from_secs(60)),
    };
    let query_id =
        swarm
            .behaviour_mut()
            .put_record_to(record, std::iter::once(relay_peer), Quorum::One);
    let outcome = async {
        loop {
            if let SwarmEvent::Behaviour(kad::Event::OutboundQueryProgressed {
                id,
                result: QueryResult::PutRecord(result),
                ..
            }) = swarm.select_next_some().await
            {
                if id == query_id {
                    return result.is_ok();
                }
            }
        }
    };
    tokio::time::timeout(STEP_TIMEOUT, outcome)
        .await
        .unwrap_or(false)
}

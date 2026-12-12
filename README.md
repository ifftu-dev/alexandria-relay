# Alexandria Relay

[![CI](https://github.com/ifftu-dev/alexandria-relay/actions/workflows/ci.yml/badge.svg)](https://github.com/ifftu-dev/alexandria-relay/actions/workflows/ci.yml)

Relay and bootstrap node for the Alexandria P2P network: one Rust binary
(libp2p 0.57) that helps nodes find each other and get through NAT.

## What it does

| Function | How |
|---|---|
| NAT traversal | Circuit Relay v2, so mobile and firewalled nodes can accept inbound connections |
| Peer discovery | Private Kademlia DHT (`{ns}/kad/1.0`, scoped under `protocol_namespace`); inbound records are mirrored to disk so they survive restarts |
| Handshake | Identify announces `{ns}/id/1.0`, supported protocols and agent version |
| Username receipts | Countersigns first-seen username claims over `{ns}/username-reg/1.0` and serves `GET /username/:name` |

Wire protocol IDs are derived from the network's `protocol_namespace` (`/alexandria/<network_id>`), taken from `--network-profile` or `--protocol-namespace`.

## Why it's safe to run

- Traffic is end-to-end encrypted. The relay can't read, change or censor it.
- It does not run GossipSub, AutoNAT or DCUtR, and holds no special authority
  except one: it is a trusted first-seen timestamp for username receipts.
  That trust is bounded. Claims collect receipts from every relay, and
  Cardano-anchored claims beat any receipt
  (see [username-registry.md](https://github.com/ifftu-dev/alexandria/blob/main/docs/username-registry.md)).
- Connection, per-IP, circuit and DHT-store limits are capped, and private
  addresses are kept out of the DHT routing table
  ([limits](docs/operations.md#limits-and-hardening)).
- Operational endpoints need a bearer token and answer `404` without it.
- Any node can run a relay. The network does not depend on one instance.
  With `--network-profile` a relay joins the other relays' DHT; with
  `--announce` app nodes discover it. Neither makes it a receipt issuer:
  that is the profile's issuer list.

## Quick start

```bash
cargo run -- --generate-key                                    # print a new hex seed and its PeerId, then exit
cargo run -- --protocol-namespace /alexandria/dev --port 4001  # libp2p on TCP + QUIC 4001, HTTP on 9090
curl localhost:9090/health                                     # from another shell
```

To run a relay of your own (systemd or Docker Compose, TLS, joining the
mesh, Prometheus, the `doctor` reachability check), follow
[docs/self-hosting.md](docs/self-hosting.md). Release binaries and the
`ghcr.io/ifftu-dev/alexandria-relay` image are published on every tag.

## Configuration

Every flag also reads the matching `RELAY_*` variable; `--help` lists them
all with their defaults. Limits (connections, circuits, DHT records, receipt
and lookup budgets) are in
[docs/operations.md](docs/operations.md#limits-and-hardening).

| Flag / variable | Default | Description |
|---|---|---|
| `--port` / `RELAY_PORT` | `4001` | TCP listen port (`0` = ephemeral) |
| `--quic-port` / `RELAY_QUIC_PORT` | `4001` | QUIC (UDP) listen port |
| `--quic` / `RELAY_QUIC` | `true` | Run QUIC alongside TCP. `false` binds no UDP port and advertises no QUIC address; set it where UDP does not reach the relay (Fly.io) |
| `--tcp-proxy-protocol` / `RELAY_TCP_PROXY_PROTOCOL` | `off` | `v2`: every inbound TCP connection must open with a PROXY protocol v2 header, whose source address the per-IP limits, Identify and `/peers` use. Only behind a proxy that sends it to every connection; see [client addresses](docs/operations.md#client-addresses-behind-a-proxy) |
| `--listen-ip4` / `RELAY_LISTEN_IP4` | `0.0.0.0` | IPv4 address the libp2p listeners bind |
| `--listen-ip6` / `RELAY_LISTEN_IP6` | `::` | IPv6 address the libp2p listeners also bind (best-effort), or `off` |
| `--metrics-port` / `RELAY_METRICS_PORT` | `9090` | HTTP health, metrics and lookup port |
| `--metrics-bind` / `RELAY_METRICS_BIND` | `0.0.0.0` | HTTP listen address; `127.0.0.1` keeps it behind a local reverse proxy |
| `--trusted-proxy-header` / `RELAY_TRUSTED_PROXY_HEADER` | unset | Read the HTTP client address from this header (`Fly-Client-IP` when given without a value). Only behind a proxy that overwrites it; see [client addresses](docs/operations.md#client-addresses-behind-a-proxy) |
| `--public-host` / `RELAY_PUBLIC_HOST` | unset | Public hostname. Advertised (with its resolved IPs) in reservation responses; without it clients reject reservations |
| `--data-dir` / `RELAY_DATA_DIR` | `./relay-data` | Receipts database and DHT record mirror |
| `--network-profile` / `RELAY_NETWORK_PROFILE` | unset | The app's network profile JSON. Provides `protocol_namespace`, dials the profile's other relays with backoff and runs Kademlia bootstrap every 5 minutes; without it, the relay joins no mesh |
| `--protocol-namespace` / `RELAY_PROTOCOL_NAMESPACE` | unset | Protocol namespace (`/alexandria/<network_id>`) scoping `{ns}/kad/1.0`, `{ns}/id/1.0` and `{ns}/username-reg/1.0`. Taken from `--network-profile` when set; required when `--network-profile` is unset. Startup fails closed if neither is provided or if both are provided and disagree |
| `--announce` / `RELAY_ANNOUNCE` | off | Publish this relay under the network's relay-discovery key so app nodes find it. Needs `--network-profile`. Advertises connectivity only; grants no receipt-issuer trust |
| `--generate-key` | — | Print a keypair seed and exit |
| `doctor` (subcommand) | — | Start with this configuration, dial every advertised address, report, exit non-zero if none answers |
| `probe` (subcommand) | — | Dial a running relay from another machine, check its PeerId and exact `{ns}/id/1.0` Identify over the transports selected by its profile entry or probe flags (requires `--network-profile` or `--protocol-namespace`), exit non-zero on failure ([usage](docs/self-hosting.md#checking-from-outside-probe)) |
| `RELAY_SEED` (env only) | random | 32-byte hex seed for a stable PeerId. Read, then cleared from the environment at startup |
| `RELAY_ADMIN_TOKEN` (env only) | unset | Bearer token for `/peers`, `/metrics` and `/health/alerts`; at least 16 characters, otherwise those endpoints stay off |
| `RUST_LOG` (env only) | `info` | Log level |

Set `RELAY_SEED`, `RELAY_PUBLIC_HOST` and either `RELAY_NETWORK_PROFILE` or
`RELAY_PROTOCOL_NAMESPACE` in production. Generate an admin token with
`openssl rand -base64 32`; the monitoring observer needs the same value.

## Architecture

TCP (TLS + Yamux, optionally reading a PROXY v2 header) and, unless
switched off, QUIC carry Circuit Relay v2, Kademlia and Identify, plus the
username-receipt request/response protocol. An Axum
router, served over HTTP/1.1 by hyper with header and request timeouts,
serves health, metrics and username lookups. The library's `start`
runs a whole relay from one configuration value; `src/main.rs` parses flags
and waits for a signal. Modules: `config` (flags and limits), `swarm`
(behaviour and event loop), `http` (routes), `store` (SQLite receipts and DHT
mirror), `username_reg` (receipt wire types and claim verification),
`profile` and `mesh` (network profile and mesh join), `transport`
(transport assembly), `proxy` (PROXY v2 parser and TCP wrapper),
`quic_budget` (QUIC pending-handshake budget), `doctor` and `probe` (the
reachability checks) and `addr` (address helpers). `tests/` drives a relay
over loopback.

## Deployed relays

Relay PeerIds, hostnames and fallback IPs are owned by the app's network
profile:
[`src-tauri/resources/networks/preprod.json`](https://github.com/ifftu-dev/alexandria/blob/main/src-tauri/resources/networks/preprod.json).
Two Fly.io apps run today: `fly.toml` (Singapore, `sin`) and `fly-eu.toml`
(Frankfurt, `fra`).

## Documentation

| Doc | Contents |
|---|---|
| [docs/self-hosting.md](docs/self-hosting.md) | Running your own relay: systemd, Compose, TLS, mesh, `doctor`, `probe`, Prometheus, proxied hosts |
| [docs/operations.md](docs/operations.md) | Endpoints, metrics, alerting, limits, client addresses, deployment, rollback, staging rehearsal, adding a region |
| [CONTRIBUTING.md](CONTRIBUTING.md) | Local checks, CI and releases, commit messages |
| [docs/audits/security-2026-08.md](docs/audits/security-2026-08.md) | Security audit (2026-08, remediated) |

## License

MIT (Expat), except anything under an `ee/` directory, which has its own
license. See [LICENSE.md](LICENSE.md).

---
title: Metrics
description: The Prometheus metrics the server exposes on /metrics.
---

To expose Prometheus metrics from the server, give `[metrics]` a listen address
in `server.toml`:

```toml
[metrics]
listen = "127.0.0.1:9433"
```

The endpoint is off by default. When set, the server answers `GET /metrics` and
`HEAD /metrics` in Prometheus text exposition format (`0.0.4`) and refuses to
start if the address cannot be bound. There is no authentication or TLS on this
listener: bind it to loopback or a private interface, or front it with a reverse
proxy. `hawse server --metrics ADDR` overrides `metrics.listen` for that run,
and changing the address in `server.toml` takes a restart.

## Server

| Metric | Type | Labels | Description |
|---|---|---|---|
| `hawse_build_info` | gauge | `version` | Always `1`. |
| `hawse_start_time_seconds` | gauge | — | Unix timestamp in seconds when the server started. |
| `hawse_quic_receive_buffer_bytes` | gauge | — | Kernel-reported receive buffer size of the QUIC socket, in bytes. Omitted when the platform does not report it. |
| `hawse_auth_failures_total` | counter | `reason` | Failed client handshakes and authentication attempts. `reason` is `rate_limited`, `handshake_failed`, `bad_hello` or `unknown_key`. |

## Clients

| Metric | Type | Labels | Description |
|---|---|---|---|
| `hawse_client_connected` | gauge | `client` | `1` while the configured client holds a live session, `0` otherwise. |
| `hawse_client_info` | gauge | `client`, `transport`, `agent` | `1` for each connected client. `transport` is `quic` or `tcp`; `agent` is the version string the client sent, such as `hawse/0.18.0`. |
| `hawse_client_rtt_seconds` | gauge | `client` | Latest measured tunnel round-trip time to a connected client, in seconds. On QUIC this comes from QUIC's own RTT estimate; on the TCP fallback it comes from the control stream's ping/pong and appears after the first pong. |
| `hawse_client_sessions_total` | counter | `client`, `transport` | Authenticated sessions accepted per client and transport (`quic` or `tcp`). |
| `hawse_client_disconnects_total` | counter | `client`, `reason` | Client sessions ended. `reason` is `shutdown`, `superseded`, `unresponsive`, `peer_left`, `control_closed` or `duplicate_hello`. |

## Services

| Metric | Type | Labels | Description |
|---|---|---|---|
| `hawse_service_bytes_total` | counter | `client`, `service`, `protocol`, `direction` | Bytes relayed. `protocol` is `tcp` or `udp`; `direction` is `in` (visitor to client) or `out` (client to visitor). |
| `hawse_service_connections_open` | gauge | `client`, `service`, `protocol` | Open TCP visitor connections or active UDP visitor sessions. |
| `hawse_service_connections_total` | counter | `client`, `service`, `protocol` | Total TCP visitor connections or UDP visitor sessions opened. |
| `hawse_service_connection_duration_seconds` | histogram | `client`, `service` | Duration of completed TCP visitor connections, in seconds. |
| `hawse_service_datagrams_total` | counter | `client`, `service`, `direction` | UDP datagrams relayed (`direction` is `in` or `out`). |
| `hawse_service_udp_drops_total` | counter | `client`, `service`, `reason` | UDP datagrams dropped on the server. `reason` is `queue_full`, `bulk_full`, `socket` or `unknown`. |
| `hawse_service_udp_evictions_total` | counter | `client`, `service` | UDP visitor sessions evicted at `limits.udp_sessions_per_service`. |
| `hawse_service_rejected_total` | counter | `client`, `service`, `protocol`, `reason` | Visitors or datagrams turned away. `reason` is `allowlist`, `stream_limit`, `stream_open_failed` or `local_refused`. |

`hawse_service_connection_duration_seconds` has 17 buckets, from 5 ms to 1 h:
`0.005`, `0.01`, `0.025`, `0.05`, `0.1`, `0.25`, `0.5`, `1`, `2.5`, `5`, `10`,
`30`, `60`, `300`, `600`, `1800` and `3600` seconds, plus `+Inf`.

## Series and limits

- **Gauges follow live state.** `hawse_client_info` and
  `hawse_client_rtt_seconds` appear only while a client is connected;
  `hawse_service_connections_open` appears while a service is bound or still
  draining open connections. Removing a client from `server.toml` on reload
  drops its `hawse_client_connected` series.
- **Counters stay until restart.** Session, disconnect, byte, connection,
  datagram, drop, eviction and rejection counters persist across reconnects and
  reloads so Prometheus `rate()` and `increase()` do not see spurious resets.
- **Sparse series wait for their first event.** Counters with a `transport` or
  `reason` label, `hawse_service_udp_evictions_total` and
  `hawse_service_connection_duration_seconds` appear only once a label set has a
  non-zero count.
- **Per-client service cap.** Each client keeps at most 256 distinct
  `(service, protocol)` entries. Any further service names from that client
  aggregate under `service="_other"`, which cannot collide with a real service
  name because valid service names use only `[a-z0-9-]`.

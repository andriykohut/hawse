mod common;

use std::collections::HashMap;
use std::time::Duration;

use hawse_core::config::{Prefer, ServerConfig};
use hawse_core::identity::Identity;
use hawse_core::server::metrics::{ServiceSnapshot, Snapshot};
use hawse_core::server::policy::Policy;
use hawse_core::transport::TransportKind;
use hawse_proto::port::Kind;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::{Instant, sleep};

async fn wait_for(timeout: Duration, mut pred: impl FnMut() -> bool) {
    let deadline = Instant::now() + timeout;
    loop {
        if pred() {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "condition not met within {timeout:?}"
        );
        sleep(Duration::from_millis(10)).await;
    }
}

async fn expect_bounds(
    events: &mut tokio::sync::mpsc::Receiver<hawse_core::client::Event>,
    names: &[&str],
) -> HashMap<String, u16> {
    let mut ports = HashMap::new();
    while ports.len() < names.len() {
        match common::next_event(events).await {
            hawse_core::client::Event::Bound { service, port }
                if names.contains(&service.as_str()) =>
            {
                ports.insert(service, port.number);
            }
            hawse_core::client::Event::BindFailed { service, reason } => {
                panic!("{service} failed to bind: {reason}");
            }
            _ => {}
        }
    }
    ports
}

fn find_service<'a>(
    snap: &'a Snapshot,
    client: &str,
    service: &str,
    kind: Kind,
) -> &'a ServiceSnapshot {
    snap.services
        .iter()
        .find(|s| s.client == client && s.service == service && s.protocol == kind)
        .unwrap_or_else(|| panic!("service ({client}, {service}, {kind:?}) not found in {snap:?}"))
}

#[tokio::test]
async fn tcp_service_records_bytes_connections_duration_and_rejections() {
    let server_id = Identity::generate().unwrap();
    let client_id = Identity::generate().unwrap();
    let echo_addr = common::echo_server().await;

    // A local port with nothing listening on it, to provoke LOCAL_REFUSED.
    let dead_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dead_addr = dead_listener.local_addr().unwrap();
    drop(dead_listener);

    let cfg = common::server_config(&[("nas", client_id.public_key(), &[])]);
    let server = common::start_server(&cfg, &server_id);

    let mut client_cfg = common::client_config(
        server.addr,
        server.key,
        &[
            ("echo", &echo_addr.to_string(), "any"),
            ("blocked", &echo_addr.to_string(), "any"),
            ("dead", &dead_addr.to_string(), "any"),
        ],
    );
    client_cfg.expose.get_mut("blocked").unwrap().allow = vec!["192.0.2.0/24".parse().unwrap()];
    let mut client = common::start_client(client_cfg, client_id);

    let ports = expect_bounds(&mut client.events, &["echo", "blocked", "dead"]).await;
    let echo_port = ports["echo"];
    let blocked_port = ports["blocked"];
    let dead_port = ports["dead"];

    // Normal TCP echo of 100 bytes each way.
    let mut stream = TcpStream::connect(("127.0.0.1", echo_port)).await.unwrap();
    let payload = vec![b'x'; 100];
    stream.write_all(&payload).await.unwrap();
    stream.shutdown().await.unwrap();
    let mut got = Vec::new();
    stream.read_to_end(&mut got).await.unwrap();
    assert_eq!(got, payload);
    drop(stream);

    // Allowlist rejection.
    let mut denied = TcpStream::connect(("127.0.0.1", blocked_port))
        .await
        .unwrap();
    let mut buf = [0u8; 8];
    let _ = denied.read(&mut buf).await;

    // Local refusal.
    let mut refused = TcpStream::connect(("127.0.0.1", dead_port)).await.unwrap();
    let _ = refused.read(&mut buf).await;

    wait_for(Duration::from_secs(5), || {
        let snap = server.metrics.snapshot();
        snap.services
            .iter()
            .any(|s| s.service == "echo" && s.connections_open == 0 && s.duration.is_some())
            && snap
                .services
                .iter()
                .any(|s| s.service == "blocked" && s.rejected.get("allowlist") == Some(&1))
            && snap
                .services
                .iter()
                .any(|s| s.service == "dead" && s.rejected.get("local_refused") == Some(&1))
    })
    .await;

    let snap = server.metrics.snapshot();
    let echo = find_service(&snap, "nas", "echo", Kind::Tcp);
    assert_eq!(echo.bytes_in, 100);
    assert_eq!(echo.bytes_out, 100);
    assert_eq!(echo.connections_total, 1);
    assert_eq!(echo.connections_open, 0);
    assert!(echo.show_open);
    let dur = echo.duration.as_ref().unwrap();
    assert_eq!(dur.count, 1);
    assert!(dur.sum_seconds >= 0.0);

    let blocked = find_service(&snap, "nas", "blocked", Kind::Tcp);
    assert_eq!(blocked.rejected.get("allowlist"), Some(&1));
    assert_eq!(blocked.connections_total, 0);

    let dead = find_service(&snap, "nas", "dead", Kind::Tcp);
    assert_eq!(dead.rejected.get("local_refused"), Some(&1));

    assert_eq!(snap.clients.len(), 1);
    assert_eq!(snap.clients[0].client, "nas");
    assert!(snap.clients[0].connected);
    assert_eq!(snap.clients[0].transport, Some(TransportKind::Quic));
    assert!(snap.clients[0].rtt_seconds.is_some());
    assert_eq!(
        snap.client_sessions
            .get(&("nas".to_owned(), TransportKind::Quic)),
        Some(&1)
    );

    client.cancel.cancel();
    server.cancel.cancel();
}

#[tokio::test]
async fn udp_service_records_bytes_datagrams_allowlist_and_balanced_sessions() {
    let server_id = Identity::generate().unwrap();
    let client_id = Identity::generate().unwrap();
    let udp_echo = common::udp_echo_server().await;

    let cfg = common::server_config(&[("nas", client_id.public_key(), &[])]);
    let server = common::start_server(&cfg, &server_id);

    let mut client_cfg = common::client_config(
        server.addr,
        server.key,
        &[
            ("echo", &udp_echo.to_string(), "any/udp"),
            ("blocked", &udp_echo.to_string(), "any/udp"),
        ],
    );
    client_cfg.expose.get_mut("blocked").unwrap().allow = vec!["192.0.2.0/24".parse().unwrap()];
    let mut client = common::start_client(client_cfg, client_id);

    let ports = expect_bounds(&mut client.events, &["echo", "blocked"]).await;
    let echo_port = ports["echo"];
    let blocked_port = ports["blocked"];

    let visitor = common::udp_visitor().await;
    let payload = vec![0x42u8; 50];
    let reply = common::udp_ask(&visitor, echo_port, &payload).await;
    assert_eq!(reply, payload);

    visitor
        .send_to(b"nope", ("127.0.0.1", blocked_port))
        .await
        .unwrap();

    wait_for(Duration::from_secs(5), || {
        let snap = server.metrics.snapshot();
        snap.services
            .iter()
            .any(|s| s.service == "blocked" && s.rejected.get("allowlist") == Some(&1))
    })
    .await;

    let snap = server.metrics.snapshot();
    let echo = find_service(&snap, "nas", "echo", Kind::Udp);
    assert!(echo.bytes_in >= 50);
    assert!(echo.bytes_out >= 50);
    assert!(echo.datagrams_in >= 1);
    assert!(echo.datagrams_out >= 1);
    assert_eq!(echo.connections_total, 1);
    assert_eq!(echo.connections_open, 1);
    assert!(echo.show_open);

    let blocked = find_service(&snap, "nas", "blocked", Kind::Udp);
    assert_eq!(blocked.rejected.get("allowlist"), Some(&1));
    assert_eq!(blocked.udp_drops.queue_full, 0);
    assert_eq!(blocked.udp_drops.bulk_full, 0);
    assert_eq!(blocked.udp_drops.socket, 0);
    assert_eq!(blocked.udp_drops.unknown, 0);

    // Disconnect client and wait for session + UDP service teardown.
    let bytes_before = echo.bytes_in;
    let dgrams_before = echo.datagrams_in;
    client.cancel.cancel();
    let _ = client.task.await;

    wait_for(Duration::from_secs(5), || {
        let snap = server.metrics.snapshot();
        !snap.clients[0].connected
            && find_service(&snap, "nas", "echo", Kind::Udp).connections_open == 0
            && !find_service(&snap, "nas", "echo", Kind::Udp).show_open
    })
    .await;

    let snap = server.metrics.snapshot();
    let echo = find_service(&snap, "nas", "echo", Kind::Udp);
    assert_eq!(echo.connections_open, 0);
    assert!(!echo.show_open);
    assert_eq!(echo.bytes_in, bytes_before);
    assert_eq!(echo.datagrams_in, dgrams_before);
    assert!(!snap.clients[0].connected);
    assert_eq!(
        snap.client_disconnects
            .get(&("nas".to_owned(), "peer_left")),
        Some(&1)
    );

    server.cancel.cancel();
}

#[tokio::test]
async fn tcp_fallback_session_reports_ping_pong_rtt() {
    let server_id = Identity::generate().unwrap();
    let client_id = Identity::generate().unwrap();
    let cfg = common::server_config(&[("nas", client_id.public_key(), &[])]);
    let server = common::start_server(&cfg, &server_id);

    let client_cfg = common::client_config_over(server.addr, server.key, &[], Prefer::Tcp);
    let client = common::start_client(client_cfg, client_id);

    wait_for(Duration::from_secs(5), || {
        let snap = server.metrics.snapshot();
        snap.clients.first().is_some_and(|c| {
            c.connected && c.transport == Some(TransportKind::Tcp) && c.rtt_seconds.is_some()
        })
    })
    .await;

    let snap = server.metrics.snapshot();
    assert_eq!(snap.clients[0].transport, Some(TransportKind::Tcp));
    assert!(snap.clients[0].rtt_seconds.is_some());

    client.cancel.cancel();
    server.cancel.cancel();
}

#[tokio::test]
async fn auth_failures_record_unknown_key_bad_hello_handshake_and_rate_limit() {
    let server_id = Identity::generate().unwrap();
    let stranger_id = Identity::generate().unwrap();
    let mut cfg = common::server_config(&[]);
    cfg.limits.auth_failures_per_minute = 2;
    let server = common::start_server(&cfg, &server_id);

    // 1. Unknown key (consumes 1st token).
    let mut raw = common::raw_hello(&server, &stranger_id).await;
    let _ = raw.reply().await;

    // 2. TCP handshake failure via plain garbage bytes (consumes 2nd token, hitting limit).
    let mut bad_tls = TcpStream::connect(server.addr).await.unwrap();
    bad_tls.write_all(b"not tls at all\r\n").await.unwrap();
    drop(bad_tls);

    wait_for(Duration::from_secs(5), || {
        let snap = server.metrics.snapshot();
        snap.auth_failures.get("unknown_key") == Some(&1)
            && snap
                .auth_failures
                .get("handshake_failed")
                .copied()
                .unwrap_or(0)
                >= 1
    })
    .await;

    // 3. Next TCP connection is immediately rate-limited.
    let mut limited = TcpStream::connect(server.addr).await.unwrap();
    let mut buf = [0u8; 8];
    let _ = limited.read(&mut buf).await;

    wait_for(Duration::from_secs(5), || {
        server
            .metrics
            .snapshot()
            .auth_failures
            .get("rate_limited")
            .copied()
            .unwrap_or(0)
            >= 1
    })
    .await;

    // 4. Separate server with generous limit for bad_hello (connect and close without Hello).
    let mut cfg2 = common::server_config(&[]);
    cfg2.limits.auth_failures_per_minute = 30;
    let server2 = common::start_server(&cfg2, &server_id);
    let (cert, key) = stranger_id.certificate().unwrap();
    let endpoint = hawse_core::transport::quic::dialer(
        hawse_core::tls::client_config(cert, key, server2.key, hawse_core::tls::provider())
            .unwrap(),
        hawse_core::transport::quic::Tuning::CLIENT,
        server2.addr,
    )
    .unwrap();
    let conn = hawse_core::transport::quic::connect(&endpoint, server2.addr)
        .await
        .unwrap();
    conn.close(0u32.into(), b"bye");

    wait_for(Duration::from_secs(5), || {
        server2
            .metrics
            .snapshot()
            .auth_failures
            .get("bad_hello")
            .copied()
            .unwrap_or(0)
            >= 1
    })
    .await;

    server.cancel.cancel();
    server2.cancel.cancel();
}

#[tokio::test]
async fn counters_stay_monotonic_across_reconnect_and_reload_drops_removed_client() {
    let dir = tempfile::tempdir().unwrap();
    let key_path = dir.path().join("client.key");
    let server_id = Identity::generate().unwrap();
    let (client_id1, _) = Identity::load_or_create(&key_path).unwrap();
    let (client_id2, _) = Identity::load_or_create(&key_path).unwrap();
    let echo_addr = common::echo_server().await;

    let cfg = common::server_config(&[("nas", client_id1.public_key(), &[])]);
    let server = common::start_server(&cfg, &server_id);

    // First session: send 20 bytes.
    let client_cfg = common::client_config(
        server.addr,
        server.key,
        &[("echo", &echo_addr.to_string(), "any")],
    );
    let mut c1 = common::start_client(client_cfg.clone(), client_id1);
    let port1 = common::expect_bound(&mut c1.events, "echo").await.number;
    let mut s1 = TcpStream::connect(("127.0.0.1", port1)).await.unwrap();
    s1.write_all(&[b'a'; 20]).await.unwrap();
    s1.shutdown().await.unwrap();
    let mut out = Vec::new();
    s1.read_to_end(&mut out).await.unwrap();
    assert_eq!(out.len(), 20);
    c1.cancel.cancel();
    let _ = c1.task.await;

    // Second session: send 30 bytes.
    let mut c2 = common::start_client(client_cfg, client_id2);
    let port2 = common::expect_bound(&mut c2.events, "echo").await.number;
    let mut s2 = TcpStream::connect(("127.0.0.1", port2)).await.unwrap();
    s2.write_all(&[b'b'; 30]).await.unwrap();
    s2.shutdown().await.unwrap();
    out.clear();
    s2.read_to_end(&mut out).await.unwrap();
    assert_eq!(out.len(), 30);

    wait_for(Duration::from_secs(5), || {
        let snap = server.metrics.snapshot();
        find_service(&snap, "nas", "echo", Kind::Tcp).bytes_in == 50
            && find_service(&snap, "nas", "echo", Kind::Tcp).connections_open == 0
    })
    .await;

    let snap = server.metrics.snapshot();
    let echo = find_service(&snap, "nas", "echo", Kind::Tcp);
    assert_eq!(echo.bytes_in, 50);
    assert_eq!(echo.bytes_out, 50);
    assert_eq!(echo.connections_total, 2);
    assert_eq!(
        snap.client_sessions
            .get(&("nas".to_owned(), TransportKind::Quic)),
        Some(&2)
    );

    // Reload policy removing "nas".
    server
        .policy
        .send_replace(Policy::from_config(&ServerConfig::default()));

    wait_for(Duration::from_secs(5), || {
        let snap = server.metrics.snapshot();
        snap.clients.is_empty() && !find_service(&snap, "nas", "echo", Kind::Tcp).show_open
    })
    .await;

    let snap = server.metrics.snapshot();
    assert_eq!(snap.clients, []);
    assert!(!find_service(&snap, "nas", "echo", Kind::Tcp).show_open);
    assert_eq!(find_service(&snap, "nas", "echo", Kind::Tcp).bytes_in, 50);

    c2.cancel.cancel();
    server.cancel.cancel();
}

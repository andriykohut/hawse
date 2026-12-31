//! Prometheus text exposition (`0.0.4`) renderer and minimal async HTTP/1.1 `/metrics` server.

use std::collections::HashMap;
use std::fmt::Write as _;
use std::io;
use std::net::{IpAddr, SocketAddr, TcpListener as StdListener};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use hawse_core::server::Metrics;
use hawse_core::server::metrics::Snapshot;
use hawse_proto::port::Kind;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tokio::time::{Instant, timeout_at};

const MAX_CONCURRENT: usize = 64;
const MAX_PER_IP: usize = 8;
const HEADER_LIMIT: usize = 8192;
const REQUEST_WAIT: Duration = Duration::from_secs(5);
const PROMETHEUS_CONTENT_TYPE: &str = "text/plain; version=0.0.4; charset=utf-8";

fn escape_label(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            other => out.push(other),
        }
    }
    out
}

fn protocol_str(kind: Kind) -> &'static str {
    match kind {
        Kind::Tcp => "tcp",
        Kind::Udp => "udp",
    }
}

fn write_header(out: &mut String, name: &str, help: &str, kind: &str) {
    let _ = writeln!(out, "# HELP {name} {help}");
    let _ = writeln!(out, "# TYPE {name} {kind}");
}

/// Renders `snapshot` in Prometheus text exposition format (`0.0.4`).
pub fn render(snapshot: &Snapshot) -> String {
    let mut out = String::with_capacity(2048);
    render_server(&mut out, snapshot);
    render_clients(&mut out, snapshot);
    render_services(&mut out, &snapshot.services);
    out
}

fn render_server(out: &mut String, snapshot: &Snapshot) {
    write_header(
        out,
        "hawse_build_info",
        "Build information about this hawse server.",
        "gauge",
    );
    let _ = writeln!(
        out,
        "hawse_build_info{{version=\"{}\"}} 1",
        escape_label(snapshot.version)
    );

    write_header(
        out,
        "hawse_start_time_seconds",
        "Unix timestamp in seconds when the hawse server started.",
        "gauge",
    );
    let _ = writeln!(
        out,
        "hawse_start_time_seconds {}",
        snapshot.start_time_seconds
    );

    if let Some(bytes) = snapshot.receive_buffer_bytes {
        write_header(
            out,
            "hawse_quic_receive_buffer_bytes",
            "Kernel-reported receive buffer size of the QUIC listening socket in bytes.",
            "gauge",
        );
        let _ = writeln!(out, "hawse_quic_receive_buffer_bytes {bytes}");
    }

    if !snapshot.auth_failures.is_empty() {
        write_header(
            out,
            "hawse_auth_failures_total",
            "Total failed client handshakes and authentication attempts.",
            "counter",
        );
        for (reason, count) in &snapshot.auth_failures {
            let _ = writeln!(
                out,
                "hawse_auth_failures_total{{reason=\"{}\"}} {count}",
                escape_label(reason)
            );
        }
    }
}

fn render_clients(out: &mut String, snapshot: &Snapshot) {
    if !snapshot.clients.is_empty() {
        write_header(
            out,
            "hawse_client_connected",
            "Whether each configured client currently holds a live session (1 or 0).",
            "gauge",
        );
        for c in &snapshot.clients {
            let val = u8::from(c.connected);
            let _ = writeln!(
                out,
                "hawse_client_connected{{client=\"{}\"}} {val}",
                escape_label(&c.client)
            );
        }
    }

    let connected_clients: Vec<_> = snapshot
        .clients
        .iter()
        .filter(|c| c.connected && c.transport.is_some() && c.agent.is_some())
        .collect();
    if !connected_clients.is_empty() {
        write_header(
            out,
            "hawse_client_info",
            "Metadata about currently connected clients.",
            "gauge",
        );
        for c in &connected_clients {
            let transport = c.transport.expect("filtered above");
            let agent = c.agent.as_deref().expect("filtered above");
            let _ = writeln!(
                out,
                "hawse_client_info{{client=\"{}\",transport=\"{transport}\",agent=\"{}\"}} 1",
                escape_label(&c.client),
                escape_label(agent)
            );
        }
    }

    let rtt_clients: Vec<_> = snapshot
        .clients
        .iter()
        .filter_map(|c| c.rtt_seconds.map(|rtt| (&c.client, rtt)))
        .collect();
    if !rtt_clients.is_empty() {
        write_header(
            out,
            "hawse_client_rtt_seconds",
            "Latest measured tunnel round-trip time to each connected client in seconds.",
            "gauge",
        );
        for (client, rtt) in rtt_clients {
            let _ = writeln!(
                out,
                "hawse_client_rtt_seconds{{client=\"{}\"}} {rtt}",
                escape_label(client)
            );
        }
    }

    if !snapshot.client_sessions.is_empty() {
        write_header(
            out,
            "hawse_client_sessions_total",
            "Total authenticated sessions accepted per client and transport.",
            "counter",
        );
        for ((client, transport), count) in &snapshot.client_sessions {
            let _ = writeln!(
                out,
                "hawse_client_sessions_total{{client=\"{}\",transport=\"{transport}\"}} {count}",
                escape_label(client)
            );
        }
    }

    if !snapshot.client_disconnects.is_empty() {
        write_header(
            out,
            "hawse_client_disconnects_total",
            "Total client sessions ended per client and reason.",
            "counter",
        );
        for ((client, reason), count) in &snapshot.client_disconnects {
            let _ = writeln!(
                out,
                "hawse_client_disconnects_total{{client=\"{}\",reason=\"{}\"}} {count}",
                escape_label(client),
                escape_label(reason)
            );
        }
    }
}

fn render_services(out: &mut String, services: &[hawse_core::server::metrics::ServiceSnapshot]) {
    if services.is_empty() {
        return;
    }
    write_header(
        out,
        "hawse_service_bytes_total",
        "Total bytes relayed per service and direction (in = visitor to client, out = client to visitor).",
        "counter",
    );
    for s in services {
        let client = escape_label(&s.client);
        let service = escape_label(&s.service);
        let proto = protocol_str(s.protocol);
        let _ = writeln!(
            out,
            "hawse_service_bytes_total{{client=\"{client}\",service=\"{service}\",protocol=\"{proto}\",direction=\"in\"}} {}",
            s.bytes_in
        );
        let _ = writeln!(
            out,
            "hawse_service_bytes_total{{client=\"{client}\",service=\"{service}\",protocol=\"{proto}\",direction=\"out\"}} {}",
            s.bytes_out
        );
    }

    let open_services: Vec<_> = services.iter().filter(|s| s.show_open).collect();
    if !open_services.is_empty() {
        write_header(
            out,
            "hawse_service_connections_open",
            "Currently open TCP visitor connections or active UDP visitor sessions per service.",
            "gauge",
        );
        for s in open_services {
            let _ = writeln!(
                out,
                "hawse_service_connections_open{{client=\"{}\",service=\"{}\",protocol=\"{}\"}} {}",
                escape_label(&s.client),
                escape_label(&s.service),
                protocol_str(s.protocol),
                s.connections_open
            );
        }
    }

    write_header(
        out,
        "hawse_service_connections_total",
        "Total TCP visitor connections or UDP visitor sessions opened per service.",
        "counter",
    );
    for s in services {
        let _ = writeln!(
            out,
            "hawse_service_connections_total{{client=\"{}\",service=\"{}\",protocol=\"{}\"}} {}",
            escape_label(&s.client),
            escape_label(&s.service),
            protocol_str(s.protocol),
            s.connections_total
        );
    }

    render_duration_histograms(out, services);
    render_udp_services(out, services);
    render_rejections(out, services);
}

fn render_duration_histograms(
    out: &mut String,
    services: &[hawse_core::server::metrics::ServiceSnapshot],
) {
    let timed: Vec<_> = services
        .iter()
        .filter_map(|s| s.duration.as_ref().map(|d| (s, d)))
        .collect();
    if timed.is_empty() {
        return;
    }
    write_header(
        out,
        "hawse_service_connection_duration_seconds",
        "Duration of completed TCP visitor connections per service in seconds.",
        "histogram",
    );
    for (s, hist) in timed {
        let client = escape_label(&s.client);
        let service = escape_label(&s.service);
        for (le, count) in hist.buckets {
            let _ = writeln!(
                out,
                "hawse_service_connection_duration_seconds_bucket{{client=\"{client}\",service=\"{service}\",le=\"{le}\"}} {count}"
            );
        }
        let _ = writeln!(
            out,
            "hawse_service_connection_duration_seconds_bucket{{client=\"{client}\",service=\"{service}\",le=\"+Inf\"}} {}",
            hist.count
        );
        let _ = writeln!(
            out,
            "hawse_service_connection_duration_seconds_sum{{client=\"{client}\",service=\"{service}\"}} {}",
            hist.sum_seconds
        );
        let _ = writeln!(
            out,
            "hawse_service_connection_duration_seconds_count{{client=\"{client}\",service=\"{service}\"}} {}",
            hist.count
        );
    }
}

fn render_udp_services(
    out: &mut String,
    services: &[hawse_core::server::metrics::ServiceSnapshot],
) {
    let udp_services: Vec<_> = services
        .iter()
        .filter(|s| s.protocol == Kind::Udp)
        .collect();
    if udp_services.is_empty() {
        return;
    }
    write_header(
        out,
        "hawse_service_datagrams_total",
        "Total UDP datagrams relayed per service and direction.",
        "counter",
    );
    for s in &udp_services {
        let client = escape_label(&s.client);
        let service = escape_label(&s.service);
        let _ = writeln!(
            out,
            "hawse_service_datagrams_total{{client=\"{client}\",service=\"{service}\",direction=\"in\"}} {}",
            s.datagrams_in
        );
        let _ = writeln!(
            out,
            "hawse_service_datagrams_total{{client=\"{client}\",service=\"{service}\",direction=\"out\"}} {}",
            s.datagrams_out
        );
    }

    let udp_drops: Vec<_> = udp_services
        .iter()
        .flat_map(|s| {
            [
                ("queue_full", s.udp_drops.queue_full),
                ("bulk_full", s.udp_drops.bulk_full),
                ("socket", s.udp_drops.socket),
                ("unknown", s.udp_drops.unknown),
            ]
            .into_iter()
            .filter(|&(_, n)| n > 0)
            .map(move |(reason, n)| (&s.client, &s.service, reason, n))
        })
        .collect();
    if !udp_drops.is_empty() {
        write_header(
            out,
            "hawse_service_udp_drops_total",
            "Total UDP datagrams dropped on the server per service and reason.",
            "counter",
        );
        for (client, service, reason, count) in udp_drops {
            let _ = writeln!(
                out,
                "hawse_service_udp_drops_total{{client=\"{}\",service=\"{}\",reason=\"{reason}\"}} {count}",
                escape_label(client),
                escape_label(service)
            );
        }
    }

    let udp_evictions: Vec<_> = udp_services
        .iter()
        .filter(|s| s.udp_drops.at_cap > 0)
        .collect();
    if !udp_evictions.is_empty() {
        write_header(
            out,
            "hawse_service_udp_evictions_total",
            "Total UDP visitor sessions evicted at limits.udp_sessions_per_service.",
            "counter",
        );
        for s in udp_evictions {
            let _ = writeln!(
                out,
                "hawse_service_udp_evictions_total{{client=\"{}\",service=\"{}\"}} {}",
                escape_label(&s.client),
                escape_label(&s.service),
                s.udp_drops.at_cap
            );
        }
    }
}

fn render_rejections(out: &mut String, services: &[hawse_core::server::metrics::ServiceSnapshot]) {
    let rejections: Vec<_> = services
        .iter()
        .flat_map(|s| {
            s.rejected
                .iter()
                .map(move |(&reason, &count)| (s, reason, count))
        })
        .collect();
    if rejections.is_empty() {
        return;
    }
    write_header(
        out,
        "hawse_service_rejected_total",
        "Total visitors or datagrams rejected per service, protocol, and reason.",
        "counter",
    );
    for (s, reason, count) in rejections {
        let _ = writeln!(
            out,
            "hawse_service_rejected_total{{client=\"{}\",service=\"{}\",protocol=\"{}\",reason=\"{}\"}} {count}",
            escape_label(&s.client),
            escape_label(&s.service),
            protocol_str(s.protocol),
            escape_label(reason)
        );
    }
}

/// A bound TCP listener ready to serve Prometheus scrapes on `/metrics`.
#[derive(Debug)]
pub struct Bound {
    listener: StdListener,
}

/// Binds the Prometheus HTTP listener on `addr`. Fails fast if the address cannot be bound.
pub fn bind(addr: SocketAddr) -> io::Result<Bound> {
    let listener = StdListener::bind(addr)?;
    listener.set_nonblocking(true)?;
    Ok(Bound { listener })
}

impl Bound {
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.listener.local_addr()
    }

    /// Serves `GET`/`HEAD /metrics` until the future is dropped.
    pub async fn serve(self, metrics: Metrics) {
        self.serve_with(move || metrics.snapshot()).await;
    }

    async fn serve_with(self, snapshot: impl Fn() -> Snapshot + Send + Sync + 'static) {
        let listener = match TcpListener::from_std(self.listener) {
            Ok(listener) => listener,
            Err(err) => {
                tracing::warn!(%err, "cannot serve the metrics endpoint");
                return;
            }
        };
        let snapshot = Arc::new(snapshot);
        let slots = Arc::new(Semaphore::new(MAX_CONCURRENT));
        let per_ip = Arc::new(IpSlots::default());
        let mut tasks = JoinSet::new();
        loop {
            match listener.accept().await {
                Ok((stream, peer)) => {
                    while tasks.try_join_next().is_some() {}
                    let Ok(permit) = Arc::clone(&slots).try_acquire_owned() else {
                        continue;
                    };
                    let Some(ip_permit) = per_ip.try_acquire(peer.ip().to_canonical()) else {
                        continue;
                    };
                    let snapshot = Arc::clone(&snapshot);
                    tasks.spawn(async move {
                        let _permit = permit;
                        let _ip_permit = ip_permit;
                        handle(stream, &*snapshot).await;
                    });
                }
                Err(err) => {
                    tracing::warn!(%err, "cannot accept on the metrics endpoint");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            }
        }
    }
}

#[derive(Default)]
struct IpSlots {
    active: Mutex<HashMap<IpAddr, usize>>,
}

impl IpSlots {
    fn try_acquire(self: &Arc<Self>, ip: IpAddr) -> Option<IpPermit> {
        let mut active = self.active.lock().expect("metrics ip slots lock");
        let count = active.entry(ip).or_insert(0);
        if *count >= MAX_PER_IP {
            return None;
        }
        *count += 1;
        Some(IpPermit {
            slots: Arc::clone(self),
            ip,
        })
    }
}

struct IpPermit {
    slots: Arc<IpSlots>,
    ip: IpAddr,
}

impl Drop for IpPermit {
    fn drop(&mut self) {
        let Ok(mut active) = self.slots.active.lock() else {
            return;
        };
        if let Some(count) = active.get_mut(&self.ip) {
            *count -= 1;
            if *count == 0 {
                active.remove(&self.ip);
            }
        }
    }
}

enum ReadOutcome {
    Complete(Vec<u8>),
    Closed,
    TooLarge,
}

async fn read_headers(stream: &mut TcpStream) -> io::Result<ReadOutcome> {
    let mut buf = Vec::with_capacity(512);
    let mut chunk = [0u8; 1024];
    loop {
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            return Ok(if buf.is_empty() {
                ReadOutcome::Closed
            } else {
                ReadOutcome::Complete(buf)
            });
        }
        buf.extend_from_slice(&chunk[..n]);
        if has_header_end(&buf) {
            if buf.len() > HEADER_LIMIT {
                return Ok(ReadOutcome::TooLarge);
            }
            return Ok(ReadOutcome::Complete(buf));
        }
        if buf.len() > HEADER_LIMIT {
            return Ok(ReadOutcome::TooLarge);
        }
    }
}

fn has_header_end(buf: &[u8]) -> bool {
    buf.windows(4).any(|w| w == b"\r\n\r\n") || buf.windows(2).any(|w| w == b"\n\n")
}

async fn handle(mut stream: TcpStream, snapshot: &impl Fn() -> Snapshot) {
    let deadline = Instant::now() + REQUEST_WAIT;
    let Ok(Ok(outcome)) = timeout_at(deadline, read_headers(&mut stream)).await else {
        return;
    };

    let (response, drain_buffered) = match outcome {
        ReadOutcome::Closed => return,
        ReadOutcome::TooLarge => (
            plain_response(
                "431 Request Header Fields Too Large",
                "",
                "request headers too large\n",
            ),
            true,
        ),
        ReadOutcome::Complete(raw) => (route(&raw, snapshot), false),
    };

    let _ = timeout_at(deadline, async {
        stream.write_all(response.as_bytes()).await?;
        stream.shutdown().await
    })
    .await;

    if drain_buffered {
        // Clear any immediately buffered request bytes so closing the socket does not send an RST
        // that truncates the client's read of the 431 response.
        let mut sink = [0u8; 4096];
        for _ in 0..16 {
            match stream.try_read(&mut sink) {
                Ok(0) | Err(_) => break,
                Ok(_) => {}
            }
        }
    }
}

fn route(raw: &[u8], snapshot: &impl Fn() -> Snapshot) -> String {
    let Ok(text) = std::str::from_utf8(raw) else {
        return plain_response("400 Bad Request", "", "bad request\n");
    };
    let line = text.lines().next().unwrap_or("");
    let mut parts = line.split(' ');
    let (Some(method), Some(target), Some(version), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return plain_response("400 Bad Request", "", "bad request\n");
    };
    if !version.starts_with("HTTP/1.") {
        return plain_response("400 Bad Request", "", "bad request\n");
    }
    let path = target.split_once('?').map_or(target, |(p, _)| p);
    if path != "/metrics" {
        return plain_response("404 Not Found", "", "not found\n");
    }
    match method {
        "GET" => {
            let body = render(&snapshot());
            format!(
                "HTTP/1.1 200 OK\r\nContent-Type: {PROMETHEUS_CONTENT_TYPE}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            )
        }
        "HEAD" => {
            let body = render(&snapshot());
            format!(
                "HTTP/1.1 200 OK\r\nContent-Type: {PROMETHEUS_CONTENT_TYPE}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            )
        }
        _ => plain_response(
            "405 Method Not Allowed",
            "Allow: GET, HEAD\r\n",
            "method not allowed\n",
        ),
    }
}

fn plain_response(status: &str, extra_headers: &str, body: &str) -> String {
    format!(
        "HTTP/1.1 {status}\r\nContent-Type: text/plain; charset=utf-8\r\n{extra_headers}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::io::Read as _;
    use std::net::{SocketAddr, TcpStream as StdTcpStream};
    use std::time::Duration;

    use hawse_core::server::metrics::{
        ClientSnapshot, DURATION_BUCKETS, HistogramSnapshot, ServiceSnapshot, Snapshot,
    };
    use hawse_core::transport::TransportKind;
    use hawse_core::udp::DropCounts;
    use hawse_proto::port::Kind;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;
    use tokio::time::timeout;

    use super::*;

    fn idle_snapshot() -> Snapshot {
        Snapshot {
            version: "0.17.0",
            start_time_seconds: 1_700_000_000,
            receive_buffer_bytes: Some(7_340_032),
            auth_failures: BTreeMap::new(),
            clients: vec![],
            client_sessions: BTreeMap::new(),
            client_disconnects: BTreeMap::new(),
            services: vec![],
        }
    }

    fn full_snapshot() -> Snapshot {
        let mut buckets = [(0.0, 0u64); 17];
        for (i, &le) in DURATION_BUCKETS.iter().enumerate() {
            buckets[i] = (
                le,
                if le < 0.05 {
                    1
                } else if le < 10.0 {
                    2
                } else {
                    3
                },
            );
        }
        Snapshot {
            version: "0.17.0",
            start_time_seconds: 1_700_000_000,
            receive_buffer_bytes: Some(7_340_032),
            auth_failures: BTreeMap::from([("handshake_failed", 2), ("unknown_key", 5)]),
            clients: vec![
                ClientSnapshot {
                    client: "laptop".into(),
                    connected: false,
                    transport: None,
                    agent: None,
                    rtt_seconds: None,
                },
                ClientSnapshot {
                    client: "nas".into(),
                    connected: true,
                    transport: Some(TransportKind::Quic),
                    agent: Some("hawse/0.17.0 \"quoted\" \\test".into()),
                    rtt_seconds: Some(0.038),
                },
            ],
            client_sessions: BTreeMap::from([(("nas".into(), TransportKind::Quic), 3)]),
            client_disconnects: BTreeMap::from([(("nas".into(), "peer_left"), 2)]),
            services: vec![
                ServiceSnapshot {
                    client: "nas".into(),
                    service: "old".into(),
                    protocol: Kind::Tcp,
                    bytes_in: 12,
                    bytes_out: 34,
                    show_open: false,
                    connections_open: 0,
                    connections_total: 1,
                    duration: None,
                    datagrams_in: 0,
                    datagrams_out: 0,
                    udp_drops: DropCounts::default(),
                    rejected: BTreeMap::new(),
                },
                ServiceSnapshot {
                    client: "nas".into(),
                    service: "web".into(),
                    protocol: Kind::Tcp,
                    bytes_in: 1024,
                    bytes_out: 8192,
                    show_open: true,
                    connections_open: 2,
                    connections_total: 10,
                    duration: Some(HistogramSnapshot {
                        buckets,
                        count: 3,
                        sum_seconds: 12.5,
                    }),
                    datagrams_in: 0,
                    datagrams_out: 0,
                    udp_drops: DropCounts::default(),
                    rejected: BTreeMap::from([("allowlist", 4), ("local_refused", 1)]),
                },
                ServiceSnapshot {
                    client: "nas".into(),
                    service: "wg".into(),
                    protocol: Kind::Udp,
                    bytes_in: 500,
                    bytes_out: 600,
                    show_open: true,
                    connections_open: 1,
                    connections_total: 3,
                    duration: None,
                    datagrams_in: 5,
                    datagrams_out: 6,
                    udp_drops: DropCounts {
                        queue_full: 1,
                        bulk_full: 0,
                        at_cap: 2,
                        unknown: 3,
                        socket: 0,
                        not_allowed: 4,
                    },
                    rejected: BTreeMap::from([("allowlist", 4)]),
                },
            ],
        }
    }

    #[test]
    fn escapes_prometheus_label_values() {
        assert_eq!(escape_label("a\\b\"c\nd"), "a\\\\b\\\"c\\nd");
    }

    #[test]
    fn renders_full_snapshot_in_prometheus_text_format() {
        let rendered = render(&full_snapshot());
        insta::assert_snapshot!(rendered);
    }

    #[test]
    fn renders_idle_server_cleanly() {
        let rendered = render(&idle_snapshot());
        assert!(rendered.contains("hawse_build_info{version=\"0.17.0\"} 1\n"));
        assert!(rendered.contains("hawse_start_time_seconds 1700000000\n"));
        assert!(rendered.contains("hawse_quic_receive_buffer_bytes 7340032\n"));
        assert!(!rendered.contains("hawse_auth_failures_total"));
        assert!(!rendered.contains("hawse_client_connected"));
        assert!(!rendered.contains("hawse_service_bytes_total"));
    }

    fn spawn_metrics() -> SocketAddr {
        let bound = bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let addr = bound.local_addr().unwrap();
        tokio::spawn(bound.serve_with(idle_snapshot));
        addr
    }

    async fn send_raw(addr: SocketAddr, req: &[u8]) -> String {
        try_send_raw(addr, req).await.unwrap()
    }

    async fn try_send_raw(addr: SocketAddr, req: &[u8]) -> io::Result<String> {
        let mut stream = TcpStream::connect(addr).await?;
        stream.write_all(req).await?;
        let mut reply = String::new();
        stream.read_to_string(&mut reply).await?;
        Ok(reply)
    }

    #[tokio::test]
    async fn get_metrics_returns_200_with_prometheus_content_type() {
        let addr = spawn_metrics();
        let reply = send_raw(addr, b"GET /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n").await;
        let (head, body) = reply.split_once("\r\n\r\n").unwrap();
        assert!(head.starts_with("HTTP/1.1 200 OK\r\n"), "{head}");
        assert!(head.contains("Content-Type: text/plain; version=0.0.4; charset=utf-8\r\n"));
        assert!(head.contains(&format!("Content-Length: {}\r\n", body.len())));
        assert!(head.contains("Connection: close"));
        assert!(body.contains("hawse_build_info{version=\"0.17.0\"} 1\n"));
    }

    #[tokio::test]
    async fn get_metrics_with_query_string_returns_200() {
        let addr = spawn_metrics();
        let reply = send_raw(addr, b"GET /metrics?foo=bar HTTP/1.1\r\n\r\n").await;
        assert!(reply.starts_with("HTTP/1.1 200 OK\r\n"), "{reply}");
    }

    #[tokio::test]
    async fn head_metrics_returns_headers_and_empty_body() {
        let addr = spawn_metrics();
        let reply = send_raw(addr, b"HEAD /metrics HTTP/1.1\r\n\r\n").await;
        let (head, body) = reply.split_once("\r\n\r\n").unwrap();
        assert!(head.starts_with("HTTP/1.1 200 OK\r\n"), "{head}");
        assert!(head.contains("Content-Length: "));
        assert!(!head.contains("Content-Length: 0\r\n"));
        assert_eq!(body, "");
    }

    #[tokio::test]
    async fn other_paths_return_404() {
        let addr = spawn_metrics();
        let reply = send_raw(addr, b"GET /health HTTP/1.1\r\n\r\n").await;
        assert!(reply.starts_with("HTTP/1.1 404 Not Found\r\n"), "{reply}");
    }

    #[tokio::test]
    async fn unsupported_method_on_metrics_returns_405() {
        let addr = spawn_metrics();
        let reply = send_raw(addr, b"POST /metrics HTTP/1.1\r\n\r\n").await;
        assert!(
            reply.starts_with("HTTP/1.1 405 Method Not Allowed\r\n"),
            "{reply}"
        );
        assert!(reply.contains("Allow: GET, HEAD\r\n"));
    }

    #[tokio::test]
    async fn malformed_request_returns_400() {
        let addr = spawn_metrics();
        let r1 = send_raw(addr, b"GARBAGE\r\n\r\n").await;
        assert!(r1.starts_with("HTTP/1.1 400 Bad Request\r\n"), "{r1}");
        let r2 = send_raw(addr, &[0xff, 0xfe, b'\r', b'\n', b'\r', b'\n']).await;
        assert!(r2.starts_with("HTTP/1.1 400 Bad Request\r\n"), "{r2}");
    }

    #[tokio::test]
    async fn oversized_headers_return_431() {
        let addr = spawn_metrics();
        let mut req = b"GET /metrics HTTP/1.1\r\nX-Pad: ".to_vec();
        req.extend(std::iter::repeat_n(b'a', HEADER_LIMIT + 128));
        req.extend_from_slice(b"\r\n\r\n");
        let reply = send_raw(addr, &req).await;
        assert!(
            reply.starts_with("HTTP/1.1 431 Request Header Fields Too Large\r\n"),
            "{reply}"
        );
    }

    #[allow(
        clippy::await_holding_lock,
        reason = "the guard holds off other tests, which run on runtimes of their own"
    )]
    #[tokio::test]
    async fn silent_client_is_dropped_at_deadline() {
        let _not_spawning = crate::tests::not_spawning();
        let addr = spawn_metrics();
        let silent = StdTcpStream::connect(addr).unwrap();
        silent.set_nonblocking(true).unwrap();
        // Make one real request while time is running so loopback TCP I/O cannot trigger
        // paused-time auto-advance before `silent`'s handler starts.
        let reply = send_raw(addr, b"GET /metrics HTTP/1.1\r\n\r\n").await;
        assert!(reply.starts_with("HTTP/1.1 200 OK\r\n"));

        tokio::time::pause();
        tokio::time::sleep(REQUEST_WAIT.saturating_sub(Duration::from_millis(100))).await;
        let open = (&silent).read(&mut [0; 1]).unwrap_err();
        assert_eq!(open.kind(), std::io::ErrorKind::WouldBlock);

        tokio::time::sleep(Duration::from_millis(200)).await;
        let mut silent = TcpStream::from_std(silent).unwrap();
        let mut rest = Vec::new();
        timeout(Duration::from_millis(200), silent.read_to_end(&mut rest))
            .await
            .expect("still open past deadline")
            .unwrap();
        assert_eq!(rest, b"");
    }

    #[tokio::test]
    async fn excess_idle_connections_from_one_peer_are_shed_immediately() {
        let addr = spawn_metrics();
        let mut held = Vec::new();
        for _ in 0..(MAX_CONCURRENT + 16) {
            held.push(TcpStream::connect(addr).await.unwrap());
        }
        // Connections past the per-IP cap must be closed promptly without waiting out REQUEST_WAIT.
        let last = held.last_mut().unwrap();
        let mut buf = [0u8; 16];
        let n = timeout(Duration::from_millis(500), last.read(&mut buf))
            .await
            .expect("excess idle connection was not shed promptly")
            .unwrap();
        assert_eq!(n, 0);
        // Dropping the held idle connections frees every slot so a real scrape succeeds. A slot is
        // free only once its handler sees the close, so the first scrapes may still be refused.
        drop(held);
        let scrape = async {
            loop {
                match try_send_raw(addr, b"GET /metrics HTTP/1.1\r\n\r\n").await {
                    Ok(reply) if !reply.is_empty() => break reply,
                    _ => tokio::time::sleep(Duration::from_millis(10)).await,
                }
            }
        };
        let reply = timeout(Duration::from_secs(1), scrape)
            .await
            .expect("scrape timed out after idle connections dropped");
        assert!(reply.starts_with("HTTP/1.1 200 OK\r\n"), "{reply}");
    }
}

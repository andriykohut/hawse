//! Lock-free server-side metrics for Prometheus scraping.
//!
//! Hot-path updates use relaxed atomics and never block forwarding. Snapshot assembly reads live
//! `Policy` and active session metadata alongside monotonic counters so disconnected or reloaded
//! clients leave no stale gauge series behind.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use hawse_proto::key::PublicKey;
use hawse_proto::port::Kind;

use super::policy::Policy;
use crate::traffic::Meter;
use crate::transport::{CloseReason, TransportKind};
use crate::udp::{DropCounts, Drops};

/// Upper bounds (in seconds) for `hawse_service_connection_duration_seconds`.
pub const DURATION_BUCKETS: [f64; 17] = [
    0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0, 60.0, 300.0, 600.0,
    1800.0, 3600.0,
];

/// Sentinel value for an atomic nanosecond RTT slot that has not recorded a sample yet.
pub const NO_RTT: u64 = u64::MAX;

/// Maximum distinct named `(service, protocol)` entries retained per client. Further service names
/// aggregate into [`OVERFLOW_SERVICE`] so a compromised client key cannot grow server memory or
/// Prometheus cardinality without bound.
pub const MAX_SERVICES_PER_CLIENT: usize = 256;

/// Service label used when a client exceeds [`MAX_SERVICES_PER_CLIENT`]. Valid service names only
/// contain `[a-z0-9-]`, so `_other` cannot collide with a real service.
pub const OVERFLOW_SERVICE: &str = "_other";

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum AuthFailure {
    RateLimited,
    HandshakeFailed,
    BadHello,
    UnknownKey,
}

impl AuthFailure {
    const ALL: [Self; 4] = [
        Self::RateLimited,
        Self::HandshakeFailed,
        Self::BadHello,
        Self::UnknownKey,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::RateLimited => "rate_limited",
            Self::HandshakeFailed => "handshake_failed",
            Self::BadHello => "bad_hello",
            Self::UnknownKey => "unknown_key",
        }
    }

    fn index(self) -> usize {
        match self {
            Self::RateLimited => 0,
            Self::HandshakeFailed => 1,
            Self::BadHello => 2,
            Self::UnknownKey => 3,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum RejectReason {
    Allowlist,
    StreamLimit,
    StreamOpenFailed,
    LocalRefused,
}

impl RejectReason {
    const ALL: [Self; 4] = [
        Self::Allowlist,
        Self::StreamLimit,
        Self::StreamOpenFailed,
        Self::LocalRefused,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Allowlist => "allowlist",
            Self::StreamLimit => "stream_limit",
            Self::StreamOpenFailed => "stream_open_failed",
            Self::LocalRefused => "local_refused",
        }
    }

    fn index(self) -> usize {
        match self {
            Self::Allowlist => 0,
            Self::StreamLimit => 1,
            Self::StreamOpenFailed => 2,
            Self::LocalRefused => 3,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum DisconnectReason {
    Shutdown,
    Superseded,
    Unresponsive,
    PeerLeft,
    ControlClosed,
    DuplicateHello,
}

impl DisconnectReason {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Shutdown => "shutdown",
            Self::Superseded => "superseded",
            Self::Unresponsive => "unresponsive",
            Self::PeerLeft => "peer_left",
            Self::ControlClosed => "control_closed",
            Self::DuplicateHello => "duplicate_hello",
        }
    }

    pub fn from_close(reason: CloseReason) -> Option<Self> {
        match reason {
            CloseReason::Shutdown => Some(Self::Shutdown),
            CloseReason::Superseded => Some(Self::Superseded),
            CloseReason::Unresponsive => Some(Self::Unresponsive),
            CloseReason::PeerLeft => Some(Self::PeerLeft),
            CloseReason::ControlClosed => Some(Self::ControlClosed),
            CloseReason::DuplicateHello => Some(Self::DuplicateHello),
            CloseReason::Denied
            | CloseReason::NoKey
            | CloseReason::NoHello
            | CloseReason::BadHello => None,
        }
    }
}

#[derive(Debug, Default)]
pub struct DurationHistogram {
    buckets: [AtomicU64; 17],
    count: AtomicU64,
    sum_secs_bits: AtomicU64,
}

impl DurationHistogram {
    pub fn observe(&self, duration: Duration) {
        let secs = duration.as_secs_f64();
        // Increment `count` before the bucket with Release, and read buckets before `count` with
        // Acquire in `snapshot`, so a concurrent scrape never sees a finite bucket exceed `+Inf`.
        self.count.fetch_add(1, Ordering::Release);
        if let Some(idx) = DURATION_BUCKETS.iter().position(|&le| secs <= le) {
            self.buckets[idx].fetch_add(1, Ordering::Release);
        }
        let _ = self
            .sum_secs_bits
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |bits| {
                Some((f64::from_bits(bits) + secs).to_bits())
            });
    }

    pub fn snapshot(&self) -> HistogramSnapshot {
        let mut cumulative = 0u64;
        let mut buckets = [(0.0, 0u64); 17];
        for (i, &le) in DURATION_BUCKETS.iter().enumerate() {
            cumulative += self.buckets[i].load(Ordering::Acquire);
            buckets[i] = (le, cumulative);
        }
        let count = self.count.load(Ordering::Acquire);
        let sum_seconds = f64::from_bits(self.sum_secs_bits.load(Ordering::Relaxed));
        HistogramSnapshot {
            buckets,
            count,
            sum_seconds,
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct HistogramSnapshot {
    pub buckets: [(f64, u64); 17],
    pub count: u64,
    pub sum_seconds: f64,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct ServiceKey {
    pub client: String,
    pub service: String,
    pub protocol: Kind,
}

#[derive(Debug, Default)]
pub struct ServiceMetrics {
    meter: Arc<Meter>,
    bound: AtomicU64,
    open: AtomicU64,
    connections_total: AtomicU64,
    duration: DurationHistogram,
    udp_drops: Arc<Drops>,
    rejected: [AtomicU64; 4],
}

impl ServiceMetrics {
    /// Underlying byte/datagram meter (`from_local` = visitor → client `in`, `toward_local` =
    /// client → visitor `out`), passed directly into `pump` for TCP services.
    pub fn meter(&self) -> &Arc<Meter> {
        &self.meter
    }

    /// Marks this service as bound until the returned guard drops.
    pub fn bind(self: &Arc<Self>) -> BoundGuard {
        self.bound.fetch_add(1, Ordering::Relaxed);
        BoundGuard(Arc::clone(self))
    }

    /// Counts a TCP visitor connection open until the returned guard drops, and increments total
    /// connections monotonically.
    pub fn open(self: &Arc<Self>) -> OpenGuard {
        self.open.fetch_add(1, Ordering::Relaxed);
        self.connections_total.fetch_add(1, Ordering::Relaxed);
        OpenGuard(Arc::clone(self))
    }

    /// Records a newly created UDP visitor session. An eviction replaces an existing session, so
    /// the open session gauge stays unchanged while total sessions increments.
    pub fn add_udp_session(&self, evicted: bool) {
        self.connections_total.fetch_add(1, Ordering::Relaxed);
        if !evicted {
            self.open.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Subtracts expired or torn-down UDP visitor sessions from the open session gauge.
    pub fn remove_udp_sessions(&self, count: usize) {
        let count = u64::try_from(count).expect("usize fits u64");
        self.open.fetch_sub(count, Ordering::Relaxed);
    }

    pub fn bytes_in(&self, bytes: usize) {
        self.meter.from_local(bytes);
    }

    pub fn bytes_out(&self, bytes: usize) {
        self.meter.toward_local(bytes);
    }

    pub fn datagram_in(&self, bytes: usize) {
        self.meter.datagram_from_local(bytes);
    }

    pub fn datagram_out(&self, bytes: usize) {
        self.meter.datagram_toward_local(bytes);
    }

    pub fn observe_duration(&self, duration: Duration) {
        self.duration.observe(duration);
    }

    pub fn rejected(&self, reason: RejectReason) {
        self.rejected[reason.index()].fetch_add(1, Ordering::Relaxed);
    }

    pub fn udp_drops(&self) -> Arc<Drops> {
        Arc::clone(&self.udp_drops)
    }

    fn snapshot(&self, key: &ServiceKey) -> ServiceSnapshot {
        let counts = self.meter.counts();
        let bound = self.bound.load(Ordering::Relaxed);
        let open = self.open.load(Ordering::Relaxed);
        let duration = if key.protocol == Kind::Tcp {
            let snap = self.duration.snapshot();
            (snap.count > 0).then_some(snap)
        } else {
            None
        };
        let mut rejected = BTreeMap::new();
        for reason in RejectReason::ALL {
            let n = self.rejected[reason.index()].load(Ordering::Relaxed);
            if n > 0 {
                rejected.insert(reason.as_str(), n);
            }
        }
        ServiceSnapshot {
            client: key.client.clone(),
            service: key.service.clone(),
            protocol: key.protocol,
            bytes_in: counts.up,
            bytes_out: counts.down,
            show_open: bound > 0 || open > 0,
            connections_open: open,
            connections_total: self.connections_total.load(Ordering::Relaxed),
            duration,
            datagrams_in: counts.datagrams_up,
            datagrams_out: counts.datagrams_down,
            udp_drops: self.udp_drops.snapshot(),
            rejected,
        }
    }
}

/// Decrements a service's `bound` refcount when the listener or UDP service stops.
#[derive(Debug)]
pub struct BoundGuard(Arc<ServiceMetrics>);

impl Drop for BoundGuard {
    fn drop(&mut self) {
        self.0.bound.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Decrements a TCP service's open connection count when the visitor task ends.
#[derive(Debug)]
pub struct OpenGuard(Arc<ServiceMetrics>);

impl Drop for OpenGuard {
    fn drop(&mut self) {
        self.0.open.fetch_sub(1, Ordering::Relaxed);
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LiveInfo {
    pub transport: TransportKind,
    pub agent: String,
    pub rtt: Option<Duration>,
}

#[derive(Debug)]
pub struct ServerMetrics {
    start_time_seconds: u64,
    receive_buffer_bytes: Option<u64>,
    auth_failures: [AtomicU64; 4],
    client_sessions: RwLock<BTreeMap<(String, TransportKind), Arc<AtomicU64>>>,
    client_disconnects: RwLock<BTreeMap<(String, &'static str), Arc<AtomicU64>>>,
    services: RwLock<BTreeMap<ServiceKey, Arc<ServiceMetrics>>>,
}

impl ServerMetrics {
    pub fn new(start_time_seconds: u64, receive_buffer: Option<usize>) -> Self {
        Self {
            start_time_seconds,
            receive_buffer_bytes: receive_buffer.and_then(|bytes| u64::try_from(bytes).ok()),
            auth_failures: Default::default(),
            client_sessions: RwLock::new(BTreeMap::new()),
            client_disconnects: RwLock::new(BTreeMap::new()),
            services: RwLock::new(BTreeMap::new()),
        }
    }

    pub fn auth_failed(&self, reason: AuthFailure) {
        self.auth_failures[reason.index()].fetch_add(1, Ordering::Relaxed);
    }

    pub fn client_session(&self, client: &str, transport: TransportKind) {
        increment_counter(&self.client_sessions, (client.to_owned(), transport));
    }

    pub fn client_disconnected(&self, client: &str, reason: CloseReason) {
        if let Some(reason) = DisconnectReason::from_close(reason) {
            increment_counter(
                &self.client_disconnects,
                (client.to_owned(), reason.as_str()),
            );
        }
    }

    pub fn service(&self, client: &str, service: &str, protocol: Kind) -> Arc<ServiceMetrics> {
        let key = ServiceKey {
            client: client.to_owned(),
            service: service.to_owned(),
            protocol,
        };
        if let Some(metrics) = self.services.read().expect("metrics lock").get(&key) {
            return Arc::clone(metrics);
        }
        let mut services = self.services.write().expect("metrics lock");
        if let Some(metrics) = services.get(&key) {
            return Arc::clone(metrics);
        }
        let client_named = services
            .keys()
            .filter(|k| k.client == client && k.service != OVERFLOW_SERVICE)
            .count();
        let target = if client_named >= MAX_SERVICES_PER_CLIENT {
            ServiceKey {
                client: client.to_owned(),
                service: OVERFLOW_SERVICE.to_owned(),
                protocol,
            }
        } else {
            key
        };
        Arc::clone(services.entry(target).or_default())
    }

    pub fn snapshot(&self, policy: &Policy, live: &[(PublicKey, LiveInfo)]) -> Snapshot {
        let mut auth_failures = BTreeMap::new();
        for reason in AuthFailure::ALL {
            let n = self.auth_failures[reason.index()].load(Ordering::Relaxed);
            if n > 0 {
                auth_failures.insert(reason.as_str(), n);
            }
        }

        let mut clients: Vec<ClientSnapshot> = policy
            .grants()
            .map(|(key, grant)| {
                if let Some((_, info)) = live.iter().find(|(live_key, _)| live_key == key) {
                    ClientSnapshot {
                        client: grant.name.clone(),
                        connected: true,
                        transport: Some(info.transport),
                        agent: Some(info.agent.clone()),
                        rtt_seconds: info.rtt.map(|d| d.as_secs_f64()),
                    }
                } else {
                    ClientSnapshot {
                        client: grant.name.clone(),
                        connected: false,
                        transport: None,
                        agent: None,
                        rtt_seconds: None,
                    }
                }
            })
            .collect();
        clients.sort_by(|a, b| a.client.cmp(&b.client));

        let client_sessions = self
            .client_sessions
            .read()
            .expect("metrics lock")
            .iter()
            .map(|(k, v)| (k.clone(), v.load(Ordering::Relaxed)))
            .collect();

        let client_disconnects = self
            .client_disconnects
            .read()
            .expect("metrics lock")
            .iter()
            .map(|(k, v)| (k.clone(), v.load(Ordering::Relaxed)))
            .collect();

        let services = self
            .services
            .read()
            .expect("metrics lock")
            .iter()
            .map(|(key, metrics)| metrics.snapshot(key))
            .collect();

        Snapshot {
            version: env!("CARGO_PKG_VERSION"),
            start_time_seconds: self.start_time_seconds,
            receive_buffer_bytes: self.receive_buffer_bytes,
            auth_failures,
            clients,
            client_sessions,
            client_disconnects,
            services,
        }
    }
}

fn increment_counter<K: Ord>(map: &RwLock<BTreeMap<K, Arc<AtomicU64>>>, key: K) {
    if let Some(counter) = map.read().expect("metrics lock").get(&key) {
        counter.fetch_add(1, Ordering::Relaxed);
        return;
    }
    let counter = {
        let mut guard = map.write().expect("metrics lock");
        Arc::clone(guard.entry(key).or_default())
    };
    counter.fetch_add(1, Ordering::Relaxed);
}

#[derive(Clone, Debug, PartialEq)]
pub struct Snapshot {
    pub version: &'static str,
    pub start_time_seconds: u64,
    pub receive_buffer_bytes: Option<u64>,
    pub auth_failures: BTreeMap<&'static str, u64>,
    pub clients: Vec<ClientSnapshot>,
    pub client_sessions: BTreeMap<(String, TransportKind), u64>,
    pub client_disconnects: BTreeMap<(String, &'static str), u64>,
    pub services: Vec<ServiceSnapshot>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct ClientSnapshot {
    pub client: String,
    pub connected: bool,
    pub transport: Option<TransportKind>,
    pub agent: Option<String>,
    pub rtt_seconds: Option<f64>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct ServiceSnapshot {
    pub client: String,
    pub service: String,
    pub protocol: Kind,
    pub bytes_in: u64,
    pub bytes_out: u64,
    pub show_open: bool,
    pub connections_open: u64,
    pub connections_total: u64,
    pub duration: Option<HistogramSnapshot>,
    pub datagrams_in: u64,
    pub datagrams_out: u64,
    pub udp_drops: DropCounts,
    pub rejected: BTreeMap<&'static str, u64>,
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use hawse_proto::key::PublicKey;
    use hawse_proto::port::Kind;

    use super::*;
    use crate::config::{ClientPolicy, ServerConfig};
    use crate::server::policy::Policy;
    use crate::transport::{CloseReason, TransportKind};

    fn policy(entries: &[(&str, PublicKey)]) -> Policy {
        let mut cfg = ServerConfig::default();
        for (name, key) in entries {
            cfg.clients.insert(
                (*name).to_owned(),
                ClientPolicy {
                    key: *key,
                    ports: vec![],
                    bind: None,
                    allow: vec![],
                },
            );
        }
        Policy::from_config(&cfg)
    }

    #[test]
    fn histogram_places_observations_into_cumulative_buckets() {
        let hist = DurationHistogram::default();
        hist.observe(Duration::from_millis(3));
        hist.observe(Duration::from_millis(5));
        hist.observe(Duration::from_millis(1500));
        hist.observe(Duration::from_secs(5000));
        let snap = hist.snapshot();
        assert_eq!(snap.count, 4);
        assert_eq!(snap.buckets[0], (0.005, 2));
        assert_eq!(snap.buckets[8], (2.5, 3));
        assert_eq!(snap.buckets[16], (3600.0, 3));
        assert!(
            (snap.sum_seconds - 5001.508).abs() < 1e-6,
            "{}",
            snap.sum_seconds
        );
    }

    #[test]
    fn histogram_sum_does_not_wrap_past_u64_nanos() {
        let hist = DurationHistogram::default();
        // Two observations totalling >30e9 seconds exceed u64::MAX nanoseconds (~18.4e9 s).
        hist.observe(Duration::from_secs(15_000_000_001));
        hist.observe(Duration::from_secs(15_000_000_001));
        let snap = hist.snapshot();
        assert_eq!(snap.count, 2);
        assert!(
            snap.sum_seconds >= 29_999_999_000.0,
            "sum wrapped: {}",
            snap.sum_seconds
        );
    }

    #[test]
    fn histogram_snapshot_is_always_monotonic_under_concurrent_observations() {
        use std::sync::atomic::AtomicBool;

        let hist = Arc::new(DurationHistogram::default());
        let done = Arc::new(AtomicBool::new(false));
        let writer = {
            let hist = Arc::clone(&hist);
            let done = Arc::clone(&done);
            std::thread::spawn(move || {
                for i in 0..50_000u64 {
                    hist.observe(Duration::from_millis(i % 5_000));
                }
                done.store(true, Ordering::Release);
            })
        };
        while !done.load(Ordering::Acquire) {
            let snap = hist.snapshot();
            let mut prev = 0;
            for (_, cumulative) in snap.buckets {
                assert!(cumulative >= prev);
                prev = cumulative;
            }
            assert!(
                prev <= snap.count,
                "finite bucket sum {prev} exceeded +Inf count {}",
                snap.count
            );
        }
        writer.join().unwrap();
    }

    #[test]
    fn service_open_and_bound_guards_stay_balanced_across_overlapping_binds() {
        let metrics = ServerMetrics::new(1_700_000_000, Some(7_340_032));
        let svc = metrics.service("nas", "web", Kind::Tcp);
        let b1 = svc.bind();
        let b2 = svc.bind();
        let o1 = svc.open();
        svc.bytes_in(100);
        svc.bytes_out(250);

        let snap = metrics.snapshot(&Policy::default(), &[]);
        assert_eq!(snap.services.len(), 1);
        assert!(snap.services[0].show_open);
        assert_eq!(snap.services[0].connections_open, 1);
        assert_eq!(snap.services[0].connections_total, 1);
        assert_eq!(snap.services[0].bytes_in, 100);
        assert_eq!(snap.services[0].bytes_out, 250);

        drop(b1);
        let snap = metrics.snapshot(&Policy::default(), &[]);
        assert!(snap.services[0].show_open);

        drop(b2);
        let snap = metrics.snapshot(&Policy::default(), &[]);
        assert!(snap.services[0].show_open);
        assert_eq!(snap.services[0].connections_open, 1);

        drop(o1);
        let snap = metrics.snapshot(&Policy::default(), &[]);
        assert!(!snap.services[0].show_open);
        assert_eq!(snap.services[0].connections_open, 0);
        assert_eq!(snap.services[0].connections_total, 1);
        assert_eq!(snap.services[0].bytes_in, 100);
        assert_eq!(snap.services[0].bytes_out, 250);
    }

    #[test]
    fn udp_sessions_open_balances_adds_evictions_and_removals() {
        let metrics = ServerMetrics::new(1_700_000_000, None);
        let svc = metrics.service("nas", "wg", Kind::Udp);
        let _bound = svc.bind();
        svc.add_udp_session(false);
        svc.add_udp_session(false);
        svc.add_udp_session(true);
        let snap = metrics.snapshot(&Policy::default(), &[]);
        assert_eq!(snap.services[0].connections_open, 2);
        assert_eq!(snap.services[0].connections_total, 3);

        svc.remove_udp_sessions(1);
        assert_eq!(
            metrics.snapshot(&Policy::default(), &[]).services[0].connections_open,
            1
        );
        svc.remove_udp_sessions(1);
        assert_eq!(
            metrics.snapshot(&Policy::default(), &[]).services[0].connections_open,
            0
        );
    }

    #[test]
    fn snapshot_tracks_connected_clients_and_omits_removed_or_disconnected_gauges() {
        let nas = PublicKey::from_bytes([1; 32]);
        let laptop = PublicKey::from_bytes([2; 32]);
        let metrics = ServerMetrics::new(1_700_000_000, Some(425_984));
        metrics.client_session("nas", TransportKind::Quic);
        metrics.service("nas", "web", Kind::Tcp).bytes_in(42);

        let both = policy(&[("nas", nas), ("laptop", laptop)]);
        let live = [(
            nas,
            LiveInfo {
                transport: TransportKind::Quic,
                agent: "hawse/0.17.0".to_owned(),
                rtt: Some(Duration::ZERO),
            },
        )];
        let snap = metrics.snapshot(&both, &live);
        assert_eq!(snap.clients.len(), 2);
        assert_eq!(snap.clients[0].client, "laptop");
        assert!(!snap.clients[0].connected);
        assert_eq!(snap.clients[0].transport, None);
        assert_eq!(snap.clients[0].agent, None);
        assert_eq!(snap.clients[0].rtt_seconds, None);

        assert_eq!(snap.clients[1].client, "nas");
        assert!(snap.clients[1].connected);
        assert_eq!(snap.clients[1].transport, Some(TransportKind::Quic));
        assert_eq!(snap.clients[1].agent.as_deref(), Some("hawse/0.17.0"));
        assert_eq!(snap.clients[1].rtt_seconds, Some(0.0));

        // Reload removes nas from policy: client gauge disappears, counters persist.
        let only_laptop = policy(&[("laptop", laptop)]);
        let snap = metrics.snapshot(&only_laptop, &[]);
        assert_eq!(snap.clients.len(), 1);
        assert_eq!(snap.clients[0].client, "laptop");
        assert_eq!(
            snap.client_sessions[&("nas".to_owned(), TransportKind::Quic)],
            1
        );
        assert_eq!(snap.services[0].bytes_in, 42);
    }

    #[test]
    fn disconnect_reason_maps_every_session_close_reason_to_snake_case() {
        assert_eq!(
            DisconnectReason::from_close(CloseReason::Shutdown)
                .unwrap()
                .as_str(),
            "shutdown"
        );
        assert_eq!(
            DisconnectReason::from_close(CloseReason::Superseded)
                .unwrap()
                .as_str(),
            "superseded"
        );
        assert_eq!(
            DisconnectReason::from_close(CloseReason::Unresponsive)
                .unwrap()
                .as_str(),
            "unresponsive"
        );
        assert_eq!(
            DisconnectReason::from_close(CloseReason::PeerLeft)
                .unwrap()
                .as_str(),
            "peer_left"
        );
        assert_eq!(
            DisconnectReason::from_close(CloseReason::ControlClosed)
                .unwrap()
                .as_str(),
            "control_closed"
        );
        assert_eq!(
            DisconnectReason::from_close(CloseReason::DuplicateHello)
                .unwrap()
                .as_str(),
            "duplicate_hello"
        );
    }

    #[test]
    fn services_past_per_client_cap_aggregate_into_overflow_bucket() {
        let metrics = ServerMetrics::new(1_700_000_000, None);
        let first = metrics.service("nas", "s0", Kind::Tcp);
        for i in 1..MAX_SERVICES_PER_CLIENT {
            metrics.service("nas", &format!("s{i}"), Kind::Tcp);
        }

        // Re-fetching an existing named service still returns its own entry.
        assert!(Arc::ptr_eq(
            &first,
            &metrics.service("nas", "s0", Kind::Tcp)
        ));

        // Further distinct service names for the same client land in `_other`.
        let extra_a = metrics.service("nas", "overflow-a", Kind::Tcp);
        let extra_b = metrics.service("nas", "overflow-b", Kind::Tcp);
        assert!(Arc::ptr_eq(&extra_a, &extra_b));
        extra_a.bytes_in(10);
        extra_b.bytes_in(25);

        let extra_udp = metrics.service("nas", "overflow-udp", Kind::Udp);
        extra_udp.datagram_in(40);

        // Another client keeps its own quota unaffected.
        metrics.service("laptop", "web", Kind::Tcp).bytes_in(7);

        let snap = metrics.snapshot(&Policy::default(), &[]);
        let nas_services: Vec<_> = snap.services.iter().filter(|s| s.client == "nas").collect();
        assert_eq!(nas_services.len(), MAX_SERVICES_PER_CLIENT + 2);

        let tcp_other = nas_services
            .iter()
            .find(|s| s.service == OVERFLOW_SERVICE && s.protocol == Kind::Tcp)
            .expect("missing tcp overflow bucket");
        assert_eq!(tcp_other.bytes_in, 35);

        let udp_other = nas_services
            .iter()
            .find(|s| s.service == OVERFLOW_SERVICE && s.protocol == Kind::Udp)
            .expect("missing udp overflow bucket");
        assert_eq!(udp_other.datagrams_in, 1);
        assert_eq!(udp_other.bytes_in, 40);

        let laptop_web = snap
            .services
            .iter()
            .find(|s| s.client == "laptop" && s.service == "web")
            .expect("other client should not overflow");
        assert_eq!(laptop_web.bytes_in, 7);
    }
}

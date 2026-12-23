mod limiter;
mod listener;
pub mod metrics;
pub mod policy;
pub mod ports;
mod session;
mod udp;

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use hawse_proto::key::PublicKey;
use hawse_proto::port::Port;
use quinn::{Endpoint, Incoming, VarInt};
use tokio::net::TcpListener;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, broadcast, watch};
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

use crate::config::ServerConfig;
use crate::error::chain;
use crate::identity::{Identity, IdentityError};
use crate::transport::quic::{self, QuicError, QuicTransport, Tuning};
use crate::transport::{CloseReason, Transport, TransportKind, tcp};
use crate::{net, tls};
use limiter::Limiter;
use metrics::{AuthFailure, LiveInfo, ServerMetrics};
use policy::Policy;
use ports::PortAllocator;

pub const AGENT: &str = concat!("hawse/", env!("CARGO_PKG_VERSION"));
/// Events held for a receiver that has not read them yet.
const EVENTS: usize = 256;

const DRAIN: Duration = Duration::from_secs(5);
const ACCEPT_BACKOFF: Duration = Duration::from_millis(100);

/// How many TCP connections may be on their way in at once, from the accept until the policy names
/// the key their TLS handshake proved. TLS admits any key, so until then a connection can be a
/// stranger's, and each one holds a descriptor for up to `idle_timeout` and then the wait for its
/// Hello, so an unbounded accept lets a stranger reach EMFILE and take every public port's
/// `accept` down with it. A real
/// deployment has one connection per configured client and reconnects them one at a time, so this
/// is several orders of magnitude of headroom; past it the sockets wait in the kernel's backlog,
/// where they cost this process nothing.
const TCP_HANDSHAKES: usize = 256;

/// How many QUIC handshakes may be in flight before an address QUIC has not validated gets a
/// Retry first, as `quic_retry` would give it. Such an address can be forged, so the limiter never
/// charges it, and a handshake nobody answers keeps its connection's state until `idle_timeout`.
/// Past the cap a forged address costs one Retry packet and no state, and a real client pays one
/// round trip. A validated handshake goes ahead past the cap. The headroom is `TCP_HANDSHAKES`'s.
const QUIC_HANDSHAKES: usize = 256;

/// The only accept failure worth pausing for. `accept` also reports a connection the peer reset
/// between the SYN and the accept — `ECONNABORTED`, `EPROTO` — and pausing on those would let a
/// peer that connects and resets in a loop pace this server's whole accept loop for free.
///
/// `io::ErrorKind` names neither of these, and their numbers are identical on every platform hawse
/// builds for.
fn out_of_descriptors(err: &std::io::Error) -> bool {
    matches!(err.raw_os_error(), Some(ENFILE | EMFILE))
}

const ENFILE: i32 = 23;
const EMFILE: i32 = 24;

/// What a server tells whoever watches it, beside what it logs: enough to show a person which
/// clients are connected and what they have bound.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    Connected {
        client: String,
        remote: SocketAddr,
        transport: TransportKind,
        agent: String,
    },
    /// `bind` is the address the public port listens on.
    Bound {
        client: String,
        service: String,
        bind: IpAddr,
        port: Port,
    },
    Unbound {
        client: String,
        service: String,
        port: Port,
    },
    /// The session's services are unbound with it, and no `Unbound` says so for each.
    Ended {
        client: String,
        reason: &'static str,
    },
    /// A key no `[clients.*]` table names.
    Denied { key: PublicKey, remote: SocketAddr },
}

pub struct Shared {
    /// Replaced by a reload. Each session watches it for what became of its own grant.
    pub policy: watch::Sender<Policy>,
    pub ports: Mutex<PortAllocator>,
    pub buffer: usize,
    pub udp_sessions: usize,
    /// Streams one session may open toward its client: `limits.streams_per_client` less the
    /// control stream.
    pub streams: usize,
    /// One live session per client key, so a reconnecting client is not locked out of its own
    /// ports by the session its previous connection left behind.
    pub sessions: Mutex<HashMap<PublicKey, Arc<Live>>>,
    /// Failed authentications per address, checked before any handshake work.
    pub(crate) limiter: Mutex<Limiter>,
    /// Nothing waits on a receiver: one that falls behind misses events, and none at all is the
    /// usual case.
    pub(crate) events: broadcast::Sender<Event>,
    /// Server-side Prometheus metrics store.
    pub(crate) metrics: Arc<ServerMetrics>,
}

impl Shared {
    fn permits(&self, ip: IpAddr) -> bool {
        self.limiter
            .lock()
            .expect("limiter lock")
            .permits(ip, Instant::now())
    }

    /// Only for a failure whose source address is proven: a forged one would limit its victim.
    fn auth_failed(&self, ip: IpAddr) {
        self.limiter
            .lock()
            .expect("limiter lock")
            .failed(ip, Instant::now());
    }

    /// `permits` for a TCP connection holding `slot`, which also sets one of the address's tokens
    /// aside until the returned hold drops: otherwise each of an address's connections passes the
    /// check, and their failures are counted only when they end, up to a handshake timeout later.
    fn admit(self: &Arc<Self>, ip: IpAddr, slot: OwnedSemaphorePermit) -> Option<Unproven> {
        let begun = self
            .limiter
            .lock()
            .expect("limiter lock")
            .begin(ip, Instant::now());
        begun.then(|| Unproven {
            _slot: slot,
            shared: Arc::clone(self),
            ip,
        })
    }
}

/// What a TCP connection holds until the policy names its key: one of the `TCP_HANDSHAKES` slots
/// and one of its address's tokens.
pub(crate) struct Unproven {
    _slot: OwnedSemaphorePermit,
    shared: Arc<Shared>,
    ip: IpAddr,
}

impl Drop for Unproven {
    fn drop(&mut self) {
        // This runs during an unwind as well, where a second panic would abort the process.
        if let Ok(mut limiter) = self.shared.limiter.lock() {
            limiter.end(self.ip);
        }
    }
}

#[cfg(test)]
impl Shared {
    pub(crate) fn for_tests() -> Self {
        Self {
            policy: watch::Sender::new(Policy::default()),
            ports: Mutex::new(PortAllocator::new(hawse_proto::port::PortSpan {
                first: 40000,
                last: 41000,
            })),
            buffer: 16 << 10,
            udp_sessions: 16,
            streams: 16,
            sessions: Mutex::new(HashMap::new()),
            limiter: Mutex::new(Limiter::new(0)),
            events: broadcast::Sender::new(EVENTS),
            metrics: Arc::new(ServerMetrics::new(0, None)),
        }
    }
}

/// `done` is cancelled once the session has released its ports, so a session superseding this one
/// can wait for them. A session that unwinds cancels it having only told its listeners to stop.
pub struct Live {
    pub cancel: CancellationToken,
    pub done: CancellationToken,
    pub remote: SocketAddr,
    pub transport: TransportKind,
    pub agent: String,
    pub quic_transport: Arc<dyn Transport>,
    pub ping_rtt_nanos: AtomicU64,
}

/// A read-only view of a server's live sessions, taken with [`Server::sessions`] before
/// `serve` consumes the server.
#[derive(Clone)]
pub struct Sessions(Arc<Shared>);

impl Sessions {
    /// The key and remote address of each session holding its client's key right now.
    pub fn live(&self) -> Vec<(PublicKey, SocketAddr)> {
        self.0
            .sessions
            .lock()
            .expect("sessions lock")
            .iter()
            .map(|(key, live)| (*key, live.remote))
            .collect()
    }
}

/// A read-only view of a server's Prometheus metrics, taken with [`Server::metrics`] before
/// `serve` consumes the server.
#[derive(Clone)]
pub struct Metrics(Arc<Shared>);

impl Metrics {
    /// Captures a point-in-time snapshot of live session gauges and monotonic counters.
    pub fn snapshot(&self) -> metrics::Snapshot {
        let live: Vec<(PublicKey, LiveInfo)> = self
            .0
            .sessions
            .lock()
            .expect("sessions lock")
            .iter()
            .map(|(key, live)| {
                let rtt = live.quic_transport.rtt().or_else(|| {
                    let nanos = live.ping_rtt_nanos.load(Ordering::Relaxed);
                    (nanos != metrics::NO_RTT).then(|| Duration::from_nanos(nanos))
                });
                (
                    *key,
                    LiveInfo {
                        transport: live.transport,
                        agent: live.agent.clone(),
                        rtt,
                    },
                )
            })
            .collect();
        self.0.metrics.snapshot(&self.0.policy.borrow(), &live)
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ServerError {
    #[error(transparent)]
    Identity(#[from] IdentityError),
    #[error("TLS setup failed")]
    Tls(#[from] rustls::Error),
    #[error(transparent)]
    Quic(#[from] QuicError),
    #[error(
        "cannot bind TCP {0}: the listen port now carries the TCP fallback transport as well as QUIC, so it must be free on TCP too, or the fallback turned off with transport.tcp_fallback = false"
    )]
    Listen(SocketAddr, #[source] std::io::Error),
    #[error("stream window {0} bytes does not fit a QUIC window")]
    Window(u64),
    #[error("transport buffer {0} bytes does not fit this machine's address space")]
    Buffer(u64),
}

pub struct Server {
    endpoint: Endpoint,
    receive_buffer: Option<usize>,
    tcp: Option<TcpListener>,
    tls: Arc<rustls::ServerConfig>,
    tuning: Tuning,
    quic_retry: bool,
    shared: Arc<Shared>,
}

impl Server {
    pub fn bind(cfg: &ServerConfig, identity: &Identity) -> Result<Self, ServerError> {
        let stream_window = u32::try_from(cfg.transport.stream_window.0)
            .map_err(|_| ServerError::Window(cfg.transport.stream_window.0))?;
        let buffer = usize::try_from(cfg.transport.buffer.0)
            .map_err(|_| ServerError::Buffer(cfg.transport.buffer.0))?;
        let tuning = Tuning {
            idle_timeout: cfg.transport.idle_timeout,
            congestion: cfg.transport.congestion,
            stream_window,
            connection_window: cfg.transport.connection_window.0,
            max_streams: cfg.limits.streams_in_effect(),
        };
        // Cloned rather than minted twice, so both listeners present the same certificate and not
        // just the same key.
        let (cert, key) = identity.certificate()?;
        // A client opens the control stream and nothing more. quinn sets aside a slot for every
        // stream a peer may open as soon as its Initial arrives, so allowing more would cost every
        // handshake memory in proportion, a forged source's included. The TCP fallback keeps
        // `tuning`: yamux has one stream limit for both directions, and the server opens many.
        let (endpoint, receive_buffer) = quic::listen(
            cfg.listen,
            tls::server_config(cert.clone(), key.clone_key(), tls::provider())?,
            Tuning {
                max_streams: 1,
                ..tuning
            },
        )?;
        // Both listeners must answer on one address, and only the bound endpoint knows which:
        // `listen` may have fallen back to IPv4, and a port of 0 is decided by the kernel.
        let bound = endpoint
            .local_addr()
            .expect("a bound endpoint has an address");
        let tcp = if cfg.transport.tcp_fallback {
            Some(
                net::bind_tcp(bound.ip(), bound.port())
                    .map_err(|err| ServerError::Listen(bound, err))?,
            )
        } else {
            None
        };
        let tls = Arc::new(tls::server_config(cert, key, tls::provider())?);
        let mut ports = PortAllocator::new(cfg.dynamic_ports);
        ports.reserve(bound.port());
        let start_time = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let shared = Arc::new(Shared {
            policy: watch::Sender::new(Policy::from_config(cfg)),
            ports: Mutex::new(ports),
            buffer,
            udp_sessions: usize::try_from(cfg.limits.udp_sessions_per_service)
                .expect("a u32 fits usize on every target hawse builds for"),
            // Saturating, as `bind` can be handed a config that was never validated.
            streams: usize::try_from(cfg.limits.streams_in_effect())
                .expect("a u32 fits usize on every target hawse builds for")
                .saturating_sub(1),
            sessions: Mutex::new(HashMap::new()),
            limiter: Mutex::new(Limiter::new(cfg.limits.auth_failures_per_minute)),
            events: broadcast::Sender::new(EVENTS),
            metrics: Arc::new(ServerMetrics::new(start_time, receive_buffer)),
        });
        Ok(Self {
            endpoint,
            receive_buffer,
            tcp,
            tls,
            tuning,
            quic_retry: cfg.quic_retry,
            shared,
        })
    }

    /// The UDP port QUIC answers on; the TCP fallback shares its number.
    pub fn local_addr(&self) -> SocketAddr {
        self.endpoint
            .local_addr()
            .expect("a bound endpoint has an address")
    }

    /// The QUIC socket's receive buffer as the kernel reports it, or `None` when it could not be
    /// sized. Short of [`quic::RECEIVE_BUFFER`] when `net.core.rmem_max` capped it at the start.
    pub fn receive_buffer(&self) -> Option<usize> {
        self.receive_buffer
    }

    /// Where a reload sends the `[clients.*]` it read. A session whose key is gone from them ends
    /// at once, and so does one whose `bind` or `allow` changed, for its client to bind afresh; one
    /// whose `ports` changed loses the fixed ports it is no longer granted. Nothing else in a
    /// config changes under a running server.
    pub fn policy(&self) -> watch::Sender<Policy> {
        self.shared.policy.clone()
    }

    /// What happens to sessions from here on. A receiver that falls 256 events behind misses
    /// the oldest, and a session never waits for one.
    pub fn events(&self) -> broadcast::Receiver<Event> {
        self.shared.events.subscribe()
    }

    /// Which clients hold a session now; it stays valid after `serve` takes the server.
    pub fn sessions(&self) -> Sessions {
        Sessions(Arc::clone(&self.shared))
    }

    /// Server metrics handle; stays valid after `serve` takes the server.
    pub fn metrics(&self) -> Metrics {
        Metrics(Arc::clone(&self.shared))
    }

    /// Runs until `cancel` fires or the QUIC endpoint stops accepting. Cancelling reaches every
    /// session through a child token, so clients receive `Shutdown`; the endpoint then closes,
    /// waiting up to 5 s for sessions to drain first.
    pub async fn serve(self, cancel: CancellationToken) {
        let sessions = TaskTracker::new();
        let tcp = self.tcp.as_ref();
        let handshakes = Arc::new(Semaphore::new(TCP_HANDSHAKES));
        let quic_handshakes = Arc::new(Semaphore::new(QUIC_HANDSHAKES));
        // An instant, not a duration: the arm holding it is rebuilt every time another arm wins,
        // and a relative sleep would restart from zero each time and never elapse.
        let mut resume_tcp: Option<tokio::time::Instant> = None;
        loop {
            let handshakes = Arc::clone(&handshakes);
            tokio::select! {
                () = cancel.cancelled() => break,
                incoming = self.endpoint.accept() => {
                    let Some(incoming) = incoming else { break };
                    self.accept_quic(incoming, &quic_handshakes, &sessions, &cancel);
                }
                // The pause waits inside this arm rather than in its body, so a descriptor
                // shortage on the TCP side cannot stall QUIC, which needs no descriptor of its own.
                // It cannot move to a `, if …` precondition on the arm either: a guarded arm
                // builds no future, so nothing holds the timer, and with QUIC idle the arm would
                // never wake to re-enable itself. The permit is taken before the accept and not
                // after it: a socket this process has not accepted waits in the kernel's backlog,
                // where it holds no descriptor of ours.
                (permit, accepted) = async move {
                    let Some(tcp) = tcp else {
                        // Without the fallback this arm never fires.
                        return std::future::pending().await;
                    };
                    if let Some(at) = resume_tcp {
                        tokio::time::sleep_until(at).await;
                    }
                    let permit = handshakes.acquire_owned().await.expect("never closed");
                    (permit, tcp.accept().await)
                } => {
                    let (socket, remote) = match accepted {
                        Ok((socket, remote)) => {
                            resume_tcp = None;
                            (socket, remote)
                        }
                        Err(err) if out_of_descriptors(&err) => {
                            tracing::warn!(err = %chain(&err), "tcp accept failed");
                            // Every accept fails until something closes, so without this the arm
                            // spins on it.
                            resume_tcp = Some(tokio::time::Instant::now() + ACCEPT_BACKOFF);
                            continue;
                        }
                        Err(err) => {
                            tracing::debug!(err = %chain(&err), "tcp accept failed");
                            continue;
                        }
                    };
                    // Dropped here, with its permit and before TLS: a limited address costs one
                    // accept.
                    let Some(unproven) = self.shared.admit(remote.ip(), permit) else {
                        self.shared.metrics.auth_failed(AuthFailure::RateLimited);
                        continue;
                    };
                    let shared = Arc::clone(&self.shared);
                    let cancel = cancel.child_token();
                    let tls = Arc::clone(&self.tls);
                    let tuning = self.tuning;
                    sessions.spawn(async move {
                        match tcp::accept(socket, tls, tuning).await {
                            Ok(transport) => {
                                let transport = Arc::new(transport);
                                session::run(transport, remote, shared, cancel, Some(unproven))
                                    .await;
                            }
                            Err(err) => {
                                // The TCP handshake has already proved this address.
                                shared.auth_failed(remote.ip());
                                shared.metrics.auth_failed(AuthFailure::HandshakeFailed);
                                tracing::debug!(%remote, err = %chain(&err), "tcp handshake failed");
                            }
                        }
                    });
                }
            }
        }
        sessions.close();
        if tokio::time::timeout(DRAIN, sessions.wait()).await.is_err() {
            tracing::warn!("some sessions did not drain in time");
        }
        let shutdown = CloseReason::Shutdown;
        self.endpoint.close(
            VarInt::from_u32(shutdown.code()),
            shutdown.as_str().as_bytes(),
        );
        self.endpoint.wait_idle().await;
    }

    /// Starts `incoming`'s handshake and the session after it on `sessions`, unless its address is
    /// limited, which refuses it, or it is unvalidated and `quic_retry` is set or every one of
    /// `slots` is taken, which sends it a Retry.
    fn accept_quic(
        &self,
        incoming: Incoming,
        slots: &Arc<Semaphore>,
        sessions: &TaskTracker,
        cancel: &CancellationToken,
    ) {
        let remote = incoming.remote_address();
        if !self.shared.permits(remote.ip()) {
            self.shared.metrics.auth_failed(AuthFailure::RateLimited);
            incoming.refuse();
            return;
        }
        let validated = incoming.remote_address_validated();
        let slot = Arc::clone(slots).try_acquire_owned().ok();
        if !validated && (self.quic_retry || slot.is_none()) {
            // Defensive: quinn refuses a retry only for an Initial that already carried a retry
            // token, and such an address counts as validated, so this branch cannot normally run.
            if let Err(err) = incoming.retry() {
                err.into_incoming().ignore();
            }
            return;
        }
        let shared = Arc::clone(&self.shared);
        let cancel = cancel.child_token();
        sessions.spawn(async move {
            let handshake = incoming.await;
            drop(slot);
            match handshake {
                // A completed handshake proves `remote`: the peer received the server's handshake
                // packets there.
                Ok(conn) => {
                    let transport = Arc::new(QuicTransport(conn));
                    session::run(transport, remote, shared, cancel, None).await;
                }
                Err(err) => {
                    // An unvalidated source can be forged, and counting it would let a stranger
                    // limit the address it names.
                    if validated {
                        shared.auth_failed(remote.ip());
                    }
                    shared.metrics.auth_failed(AuthFailure::HandshakeFailed);
                    tracing::debug!(%remote, err = %chain(&err), "handshake failed");
                }
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io;

    #[test]
    fn a_descriptor_shortage_is_told_apart_from_a_reset_connection() {
        assert!(out_of_descriptors(&io::Error::from_raw_os_error(ENFILE)));
        assert!(out_of_descriptors(&io::Error::from_raw_os_error(EMFILE)));
        // Linux's ECONNABORTED and EPROTO — what a peer resetting between the SYN and the accept
        // reaches this code as. They have to be errno values rather than `ErrorKind`s: a negative
        // case carrying no errno at all leaves `Some(_)` passing for the allowlist.
        for errno in [103, 71] {
            assert!(!out_of_descriptors(&io::Error::from_raw_os_error(errno)));
        }
        assert!(!out_of_descriptors(&io::Error::other("not an os error")));
    }
}

#![allow(dead_code)]

use std::assert_matches;
use std::collections::BTreeMap;
use std::hash::{BuildHasher, RandomState};
use std::io;
use std::net::{Ipv6Addr, SocketAddr};
use std::ops::RangeInclusive;
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::{Arc, LazyLock};
use std::time::Duration;

use hawse_core::client::{Client, ClientError, Event};
use hawse_core::config::{
    ClientConfig, ClientPolicy, ClientTransport, Expose, Prefer, ServerConfig,
};
use hawse_core::control::Control;
use hawse_core::frame::read_frame;
use hawse_core::identity::Identity;
use hawse_core::net;
use hawse_core::server::policy::Policy;
use hawse_core::server::{self, Server, ServerError, Sessions};
use hawse_core::tls;
use hawse_core::transport::quic::{self, QuicTransport, Tuning};
use hawse_core::transport::tcp;
use hawse_core::transport::{RecvHalf, SendHalf, Transport};
use hawse_proto::key::PublicKey;
use hawse_proto::msg::{BindFailure, ClientMessage, ServerMessage, StreamOpen};
use hawse_proto::port::{Kind, Port, PortSpan};
use quinn::{Connection, Endpoint};
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::{broadcast, mpsc, watch};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

pub struct Pair {
    pub server: Connection,
    pub client: Connection,
    pub server_endpoint: Endpoint,
    pub client_endpoint: Endpoint,
}

impl Pair {
    pub fn client_transport(&self) -> Arc<dyn Transport> {
        Arc::new(QuicTransport(self.client.clone()))
    }

    pub fn server_transport(&self) -> Arc<dyn Transport> {
        Arc::new(QuicTransport(self.server.clone()))
    }
}

pub async fn quic_pair() -> Pair {
    let server_id = Identity::generate().unwrap();
    let client_id = Identity::generate().unwrap();
    let (cert, key) = server_id.certificate().unwrap();
    let (server_endpoint, _) = quic::listen(
        "127.0.0.1:0".parse().unwrap(),
        tls::server_config(cert, key, tls::provider()).unwrap(),
        Tuning::SERVER,
    )
    .unwrap();
    let addr = server_endpoint.local_addr().unwrap();
    let (cert, key) = client_id.certificate().unwrap();
    let client_endpoint = quic::dialer(
        tls::client_config(cert, key, server_id.public_key(), tls::provider()).unwrap(),
        Tuning::CLIENT,
        addr,
    )
    .unwrap();
    let (server, client) = tokio::join!(
        async { server_endpoint.accept().await.unwrap().await.unwrap() },
        async { quic::connect(&client_endpoint, addr).await.unwrap() },
    );
    Pair {
        server,
        client,
        server_endpoint,
        client_endpoint,
    }
}

pub struct TcpPair {
    pub client: Arc<dyn Transport>,
    pub server: Arc<dyn Transport>,
    pub client_key: PublicKey,
    pub server_key: PublicKey,
}

pub async fn tcp_pair() -> TcpPair {
    tcp_pair_tuned(Tuning::SERVER, Tuning::CLIENT).await
}

pub async fn tcp_pair_tuned(server: Tuning, client: Tuning) -> TcpPair {
    let server_id = Identity::generate().unwrap();
    let client_id = Identity::generate().unwrap();
    let (cert, key) = server_id.certificate().unwrap();
    let server_tls = Arc::new(tls::server_config(cert, key, tls::provider()).unwrap());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (cert, key) = client_id.certificate().unwrap();
    let client_tls =
        tls::client_config(cert, key, server_id.public_key(), tls::provider()).unwrap();
    let (server, client) = tokio::join!(
        async {
            let (stream, _) = listener.accept().await.unwrap();
            tcp::accept(stream, server_tls, server).await.unwrap()
        },
        tcp::connect(addr, client_tls, client),
    );
    TcpPair {
        client: Arc::new(client.unwrap()),
        server: Arc::new(server),
        client_key: client_id.public_key(),
        server_key: server_id.public_key(),
    }
}

pub struct RunningServer {
    pub addr: SocketAddr,
    pub key: PublicKey,
    pub policy: watch::Sender<Policy>,
    pub events: broadcast::Receiver<server::Event>,
    pub sessions: Sessions,
    pub metrics: server::Metrics,
    pub cancel: CancellationToken,
    pub task: JoinHandle<()>,
}

pub const DYNAMIC_PORTS: RangeInclusive<u16> = 47000..=47999;

pub fn server_config(clients: &[(&str, PublicKey, &[&str])]) -> ServerConfig {
    let mut cfg = ServerConfig {
        listen: "127.0.0.1:0".parse().unwrap(),
        dynamic_ports: PortSpan {
            first: *DYNAMIC_PORTS.start(),
            last: *DYNAMIC_PORTS.end(),
        },
        ..ServerConfig::default()
    };
    for (name, key, ports) in clients {
        let ports = ports.iter().map(|p| p.parse().unwrap()).collect();
        cfg.clients.insert(
            (*name).to_owned(),
            ClientPolicy {
                key: *key,
                ports,
                bind: None,
                allow: vec![],
            },
        );
    }
    cfg
}

/// Draws another listen port when the TCP half of the bind loses a race: on port 0 the kernel
/// picks a port free on *UDP* for QUIC, and the server then demands that same number on TCP, which
/// the independent port spaces do not promise. No production config reaches this, as
/// `ConfigError::ListenPort` rejects a listen port of 0.
fn bind_retrying(cfg: &ServerConfig, identity: &Identity) -> Server {
    let mut attempts = 0;
    loop {
        attempts += 1;
        match Server::bind(cfg, identity) {
            Err(ServerError::Listen(_, err))
                if err.kind() == io::ErrorKind::AddrInUse && attempts < 16 => {}
            result => return result.unwrap(),
        }
    }
}

pub fn start_server(cfg: &ServerConfig, identity: &Identity) -> RunningServer {
    let server = bind_retrying(cfg, identity);
    let addr = server.local_addr();
    let policy = server.policy();
    let events = server.events();
    let sessions = server.sessions();
    let metrics = server.metrics();
    let cancel = CancellationToken::new();
    let task = tokio::spawn(server.serve(cancel.clone()));
    RunningServer {
        addr,
        key: identity.public_key(),
        policy,
        events,
        sessions,
        metrics,
        cancel,
        task,
    }
}

pub fn client_config(
    server_addr: SocketAddr,
    server_key: PublicKey,
    exposes: &[(&str, &str, &str)],
) -> ClientConfig {
    let mut expose = BTreeMap::new();
    for (name, local, port) in exposes {
        expose.insert(
            (*name).to_owned(),
            Expose {
                local: (*local).to_owned(),
                port: port.parse().unwrap(),
                allow: vec![],
                proxy_protocol: false,
            },
        );
    }
    ClientConfig {
        server: server_addr.to_string(),
        server_key,
        key: None,
        name: Some("test".to_owned()),
        expose,
        transport: ClientTransport::default(),
    }
}

pub fn client_config_over(
    server_addr: SocketAddr,
    server_key: PublicKey,
    exposes: &[(&str, &str, &str)],
    prefer: Prefer,
) -> ClientConfig {
    ClientConfig {
        transport: ClientTransport {
            prefer,
            ..ClientTransport::default()
        },
        ..client_config(server_addr, server_key, exposes)
    }
}

pub struct RunningClient {
    pub events: mpsc::Receiver<Event>,
    pub cancel: CancellationToken,
    pub task: JoinHandle<Result<(), ClientError>>,
}

pub fn start_client(cfg: ClientConfig, identity: Identity) -> RunningClient {
    start(Client::new(cfg, identity))
}

pub fn start(client: Client) -> RunningClient {
    let (tx, events) = mpsc::channel(256);
    let cancel = CancellationToken::new();
    let task = tokio::spawn({
        let cancel = cancel.clone();
        async move { client.run_once(cancel, &tx).await }
    });
    RunningClient {
        events,
        cancel,
        task,
    }
}

pub async fn next_event(events: &mut mpsc::Receiver<Event>) -> Event {
    tokio::time::timeout(Duration::from_secs(5), events.recv())
        .await
        .expect("event within 5 s")
        .expect("event channel open")
}

pub async fn expect_bound(events: &mut mpsc::Receiver<Event>, service: &str) -> Port {
    bind_outcome(events, service)
        .await
        .unwrap_or_else(|reason| panic!("{service} failed to bind: {reason}"))
}

/// For a test with more than one session, whose failure has to say which of them was refused.
pub async fn bind_outcome(
    events: &mut mpsc::Receiver<Event>,
    service: &str,
) -> Result<Port, BindFailure> {
    loop {
        match next_event(events).await {
            Event::Bound { service: s, port } if s == service => return Ok(port),
            Event::BindFailed { service: s, reason } if s == service => return Err(reason),
            _ => {}
        }
    }
}

pub async fn echo_server() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (mut socket, _) = listener
                .accept()
                .await
                .expect("the echo server accepts a connection");
            tokio::spawn(async move {
                let (mut rd, mut wr) = socket.split();
                let _ = tokio::io::copy(&mut rd, &mut wr).await;
                let _ = wr.shutdown().await;
            });
        }
    });
    addr
}

/// Where tests take their fixed public ports: below the range the kernel draws from, on Linux and
/// on macOS, for a bind to port 0 and for an outgoing connection, and clear of `DYNAMIC_PORTS`. A
/// port from that range is free only until the next socket on the machine draws the same number,
/// and a test leaves its port unbound twice: before the server binds it, and between two sessions.
const FIXED_PORTS: RangeInclusive<u16> = 20000..=29999;
const FIXED_PORTS_LEN: u16 = *FIXED_PORTS.end() - *FIXED_PORTS.start() + 1;

/// A port in `FIXED_PORTS` that nothing holds, and that no other caller in this process is given.
/// Probed with the server's own bind on every interface: a port free on loopback can be held on
/// another of the machine's addresses, and the server is then refused it.
pub fn fixed_port(kind: Kind) -> u16 {
    // Each process starts somewhere else in the range, so two test binaries running side by side
    // do not walk the same ports in the same order.
    static NEXT: LazyLock<AtomicU16> = LazyLock::new(|| {
        let start = RandomState::new().hash_one(()) % u64::from(FIXED_PORTS_LEN);
        AtomicU16::new(u16::try_from(start).expect("below the range's length"))
    });
    for _ in 0..FIXED_PORTS_LEN {
        let port = FIXED_PORTS.start() + NEXT.fetch_add(1, Ordering::Relaxed) % FIXED_PORTS_LEN;
        let every_interface = Ipv6Addr::UNSPECIFIED.into();
        let free = match kind {
            Kind::Tcp => net::bind_tcp(every_interface, port).is_ok(),
            Kind::Udp => net::bind_udp(every_interface, port).is_ok(),
        };
        if free {
            return port;
        }
    }
    panic!("no free port in {FIXED_PORTS:?}");
}

/// A client that speaks the protocol by hand, for testing the server without ours.
pub struct RawClient {
    pub conn: Connection,
    pub control: Control,
    _endpoint: Endpoint,
}

pub async fn raw_client(server: &RunningServer, identity: &Identity) -> RawClient {
    let mut client = raw_hello(server, identity).await;
    assert_matches!(client.reply().await, ServerMessage::Welcome { .. });
    client
}

/// `raw_client` up to its `Hello`, for a test that cares what the server does before it answers.
pub async fn raw_hello(server: &RunningServer, identity: &Identity) -> RawClient {
    let (cert, key) = identity.certificate().unwrap();
    let endpoint = quic::dialer(
        tls::client_config(cert, key, server.key, tls::provider()).unwrap(),
        Tuning::CLIENT,
        server.addr,
    )
    .unwrap();
    let conn = quic::connect(&endpoint, server.addr).await.unwrap();
    let (send, recv) = conn.open_bi().await.unwrap();
    let mut control = Control::new(SendHalf::Quic(send), RecvHalf::Quic(recv));
    control
        .send(&ClientMessage::Hello {
            name: None,
            agent: "raw".to_owned(),
        })
        .await
        .unwrap();
    RawClient {
        conn,
        control,
        _endpoint: endpoint,
    }
}

impl RawClient {
    /// The next message that is not a keepalive; the server pings as soon as a session starts.
    pub async fn reply(&mut self) -> ServerMessage {
        loop {
            let msg =
                tokio::time::timeout(Duration::from_secs(5), self.control.next::<ServerMessage>())
                    .await
                    .expect("a reply within 5 s")
                    .expect("control stream open");
            if !matches!(msg, ServerMessage::Ping { .. }) {
                return msg;
            }
        }
    }

    pub async fn bind_udp(&mut self, service: &str, port: Option<u16>) -> ServerMessage {
        self.control
            .send(&ClientMessage::Bind {
                service: service.to_owned(),
                kind: Kind::Udp,
                port,
                allow: vec![],
                proxy_protocol: false,
            })
            .await
            .unwrap();
        self.reply().await
    }

    /// `(service_id, public port)` of a dynamic UDP bind.
    pub async fn bound_udp(&mut self, service: &str) -> (u16, u16) {
        match self.bind_udp(service, None).await {
            ServerMessage::Bound {
                service_id, port, ..
            } => (service_id, port),
            other => panic!("expected Bound, got {other:?}"),
        }
    }

    pub async fn accept_bulk(&self) -> (u16, SendHalf, RecvHalf) {
        let (send, recv) = tokio::time::timeout(Duration::from_secs(5), self.conn.accept_bi())
            .await
            .expect("a bulk stream within 5 s")
            .unwrap();
        let mut recv = RecvHalf::Quic(recv);
        match read_frame::<StreamOpen>(&mut recv).await.unwrap() {
            StreamOpen::Bulk { service_id } => (service_id, SendHalf::Quic(send), recv),
            other @ StreamOpen::Visitor(_) => panic!("expected Bulk, got {other:?}"),
        }
    }
}

pub async fn udp_visitor() -> UdpSocket {
    UdpSocket::bind("127.0.0.1:0").await.unwrap()
}

/// `None` after half a second of silence.
pub async fn udp_recv(socket: &UdpSocket) -> Option<Vec<u8>> {
    let mut buf = vec![0u8; 65536];
    let len = tokio::time::timeout(Duration::from_millis(500), socket.recv(&mut buf))
        .await
        .ok()?
        .ok()?;
    buf.truncate(len);
    Some(buf)
}

pub async fn udp_echo_server() -> SocketAddr {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 65536];
        while let Ok((len, peer)) = socket.recv_from(&mut buf).await {
            let _ = socket.send_to(&buf[..len], peer).await;
        }
    });
    addr
}

/// Answers every datagram with `len` bytes of `0xAB`.
pub async fn udp_replier(len: usize) -> SocketAddr {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = [0u8; 64];
        let reply = vec![0xAB; len];
        while let Ok((_, peer)) = socket.recv_from(&mut buf).await {
            let _ = socket.send_to(&reply, peer).await;
        }
    });
    addr
}

/// Asks up to five times, half a second apart: UDP may lose a packet without the tunnel being wrong.
pub async fn udp_ask(visitor: &UdpSocket, port: u16, payload: &[u8]) -> Vec<u8> {
    for _ in 0..5 {
        visitor.send_to(payload, ("127.0.0.1", port)).await.unwrap();
        if let Some(reply) = udp_recv(visitor).await {
            return reply;
        }
    }
    panic!("no reply from port {port} in five tries");
}

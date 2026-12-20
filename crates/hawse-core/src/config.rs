use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::time::Duration;

use hawse_proto::key::PublicKey;
use hawse_proto::name::{self, NameError};
use hawse_proto::port::{PortRange, PortRequest, PortSpan};
use ipnet::{IpNet, Ipv4Net};
use serde::Deserialize;

pub mod units;

use units::ByteSize;

use crate::transport::quic::Tuning;

pub const DEFAULT_PORT: u16 = 4433;

#[derive(Clone, Debug, Default, Deserialize, PartialEq)]
#[serde(deny_unknown_fields, default)]
pub struct MetricsConfig {
    pub listen: Option<SocketAddr>,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
#[serde(deny_unknown_fields, default)]
pub struct ServerConfig {
    pub listen: SocketAddr,
    pub bind: IpAddr,
    pub key: Option<PathBuf>,
    pub dynamic_ports: PortSpan,
    pub quic_retry: bool,
    pub limits: Limits,
    pub transport: ServerTransport,
    pub metrics: MetricsConfig,
    pub clients: BTreeMap<String, ClientPolicy>,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            listen: SocketAddr::from(([0u16; 8], DEFAULT_PORT)),
            bind: IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            key: None,
            dynamic_ports: PortSpan {
                first: 40000,
                last: 41000,
            },
            quic_retry: false,
            limits: Limits::default(),
            transport: ServerTransport::default(),
            metrics: MetricsConfig::default(),
            clients: BTreeMap::new(),
        }
    }
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ClientPolicy {
    pub key: PublicKey,
    #[serde(default)]
    pub ports: Vec<PortRange>,
    /// Overrides the server-wide `bind` for this client's public ports.
    #[serde(default)]
    pub bind: Option<IpAddr>,
    /// Caps every service this client binds: a service admits only what this and its own `allow`
    /// both cover.
    #[serde(default)]
    pub allow: Vec<IpNet>,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
#[serde(deny_unknown_fields, default)]
pub struct Limits {
    pub auth_failures_per_minute: u32,
    /// The control stream and every stream the server opens toward one client: one per visitor
    /// connection and one per UDP service. A visitor past it is reset. `streams_in_effect` is
    /// what the server goes by.
    ///
    /// Costs 512 KiB of receive window per stream on the TCP fallback, where yamux guarantees
    /// every stream 256 KiB, its stream limit is twice this one, and the connection window has to
    /// cover the whole guarantee: the default 4096 reserves ~2.06 GiB per session, counting
    /// `connection_window`, against QUIC's 64 MiB for the same config.
    pub streams_per_client: u32,
    pub udp_sessions_per_service: u32,
}

impl Limits {
    /// `streams_per_client` as far as it can take effect. A client accepts
    /// `Tuning::CLIENT.max_streams` streams from the server and no more, the control stream being
    /// its own, so a budget past that would admit visitors the client has no stream for.
    pub fn streams_in_effect(&self) -> u32 {
        self.streams_per_client
            .min(Tuning::CLIENT.max_streams.saturating_add(1))
    }
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            auth_failures_per_minute: 30,
            streams_per_client: 4096,
            udp_sessions_per_service: 4096,
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Congestion {
    Cubic,
    Bbr,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
#[serde(deny_unknown_fields, default)]
pub struct ServerTransport {
    #[serde(with = "units::duration")]
    pub idle_timeout: Duration,
    pub stream_window: ByteSize,
    pub connection_window: ByteSize,
    pub congestion: Congestion,
    pub buffer: ByteSize,
    /// Off for a server whose clients all use QUIC: the listen port is then bound on UDP only.
    pub tcp_fallback: bool,
}

impl Default for ServerTransport {
    fn default() -> Self {
        Self {
            idle_timeout: Duration::from_secs(30),
            stream_window: ByteSize(8 << 20),
            connection_window: ByteSize(64 << 20),
            congestion: Congestion::Cubic,
            buffer: ByteSize(16 << 10),
            tcp_fallback: true,
        }
    }
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ClientConfig {
    pub server: String,
    pub server_key: PublicKey,
    #[serde(default)]
    pub key: Option<PathBuf>,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub expose: BTreeMap<String, Expose>,
    #[serde(default)]
    pub transport: ClientTransport,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Expose {
    pub local: String,
    #[serde(default)]
    pub port: PortRequest,
    #[serde(default)]
    pub allow: Vec<IpNet>,
    #[serde(default)]
    pub proxy_protocol: bool,
}

/// `Auto` dials QUIC, and when QUIC has not connected after `client::FALLBACK_AFTER` it dials the
/// TCP fallback beside it and takes whichever connects first. `Quic` never falls back.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Prefer {
    Auto,
    Quic,
    Tcp,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
#[serde(deny_unknown_fields, default)]
pub struct ClientTransport {
    pub prefer: Prefer,
    pub congestion: Congestion,
    #[serde(with = "units::duration")]
    pub idle_timeout: Duration,
    pub stream_window: ByteSize,
    pub connection_window: ByteSize,
    pub buffer: ByteSize,
}

impl Default for ClientTransport {
    fn default() -> Self {
        Self {
            prefer: Prefer::Auto,
            congestion: Congestion::Bbr,
            idle_timeout: Duration::from_secs(30),
            stream_window: ByteSize(2 << 20),
            connection_window: ByteSize(16 << 20),
            buffer: ByteSize(16 << 10),
        }
    }
}

impl ClientTransport {
    /// The keys that tune QUIC alone and are off their defaults under `Prefer::Tcp`, where they
    /// are validated and then do nothing; `Tuning` says why. A key written out at its default
    /// reads the same as one left out, so it is not named.
    pub fn inert(&self) -> Vec<&'static str> {
        let mut inert = Vec::new();
        if self.prefer != Prefer::Tcp {
            return inert;
        }
        let default = Self::default();
        if self.stream_window != default.stream_window {
            inert.push("stream_window");
        }
        if self.congestion != default.congestion {
            inert.push("congestion");
        }
        inert
    }
}

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum ConfigError {
    #[error("client `{0}`: {1}")]
    ClientName(String, NameError),
    #[error("clients `{0}` and `{1}` have the same key")]
    DuplicateKey(String, String),
    #[error("expose `{0}`: {1}")]
    ServiceName(String, NameError),
    #[error("expose `{0}`: local `{1}` must be host:port")]
    LocalAddr(String, String),
    #[error(
        "client `{0}`: allow entry {1} is an IPv4-mapped network, which never matches; write {2}"
    )]
    ClientAllow(String, IpNet, IpNet),
    #[error(
        "expose `{0}`: allow entry {1} is an IPv4-mapped network, which never matches; write {2}"
    )]
    ExposeAllow(String, IpNet, IpNet),
    #[error("server `{0}` must be host or host:port")]
    ServerAddr(String),
    #[error("name: {0}")]
    Name(NameError),
    #[error("listen port cannot be 0")]
    ListenPort,
    #[error("metrics listen port cannot be 0")]
    MetricsPort,
    #[error("listen port {0} falls inside dynamic_ports; move the pool or the port")]
    ListenInPool(u16),
    #[error("client `{0}` is granted the listen port {1}; a grant cannot name it")]
    ListenGranted(String, u16),
    #[error(
        "client `{0}` is granted {1}, inside dynamic_ports, where any client can take it first; move the pool or the grant"
    )]
    GrantInPool(String, PortRange),
    #[error("transport buffer must be between 1 KiB and 1 GiB, not {0} bytes")]
    Buffer(u64),
    #[error("transport stream_window must be at least 1 byte and under 4 GiB, not {0} bytes")]
    StreamWindow(u64),
    #[error("transport connection_window cannot be 0")]
    ConnectionWindow,
    #[error("transport stream_window of {0} bytes is larger than connection_window of {1} bytes")]
    Windows(u64, u64),
    #[error(
        "transport idle_timeout must be at least 1s, not {0:?}; the TCP fallback sets its keepalive in whole seconds, and anything shorter rounds down to a zero the kernel rejects"
    )]
    IdleTimeout(Duration),
    #[error("limits streams_per_client must be at least 2: the control stream takes one")]
    StreamsPerClient,
    #[error("limits udp_sessions_per_service cannot be 0")]
    UdpSessions,
}

/// The IPv4 network an IPv4-mapped IPv6 one stands for. Visitors are compared in canonical form,
/// so a mapped entry would never match anyone.
fn ipv4_form(net: &IpNet) -> Option<IpNet> {
    let IpNet::V6(v6) = net else { return None };
    let v4 = v6.network().to_ipv4_mapped()?;
    let prefix = v6.prefix_len().checked_sub(96)?;
    Ipv4Net::new(v4, prefix).ok().map(IpNet::V4)
}

fn mapped_entry(allow: &[IpNet]) -> Option<(IpNet, IpNet)> {
    allow
        .iter()
        .find_map(|net| ipv4_form(net).map(|ipv4| (*net, ipv4)))
}

fn validate_transport(
    buffer: ByteSize,
    stream_window: ByteSize,
    connection_window: ByteSize,
    idle_timeout: Duration,
) -> Result<(), ConfigError> {
    // A zero buffer reads nothing at all: `BytesMut` never gains capacity and the pump takes the
    // empty read for end of stream.
    if !(1024..=1 << 30).contains(&buffer.0) {
        return Err(ConfigError::Buffer(buffer.0));
    }
    if idle_timeout < Duration::from_secs(1) {
        return Err(ConfigError::IdleTimeout(idle_timeout));
    }
    if stream_window.0 == 0 || u32::try_from(stream_window.0).is_err() {
        return Err(ConfigError::StreamWindow(stream_window.0));
    }
    if connection_window.0 == 0 {
        return Err(ConfigError::ConnectionWindow);
    }
    if stream_window.0 > connection_window.0 {
        return Err(ConfigError::Windows(stream_window.0, connection_window.0));
    }
    Ok(())
}

impl ServerConfig {
    /// Whether `new` changes what only a start reads: anything but `[clients.*]` and the `bind`
    /// their ports default to.
    pub fn needs_restart(&self, new: &Self) -> bool {
        let fixed = |cfg: &Self| Self {
            clients: BTreeMap::new(),
            bind: self.bind,
            ..cfg.clone()
        };
        fixed(self) != fixed(new)
    }

    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.listen.port() == 0 {
            return Err(ConfigError::ListenPort);
        }
        if self.metrics.listen.is_some_and(|addr| addr.port() == 0) {
            return Err(ConfigError::MetricsPort);
        }
        let listen = self.listen.port();
        if self.dynamic_ports.contains_number(listen) {
            return Err(ConfigError::ListenInPool(listen));
        }
        for (name, policy) in &self.clients {
            if policy
                .ports
                .iter()
                .any(|r| r.first <= listen && listen <= r.last)
            {
                return Err(ConfigError::ListenGranted(name.clone(), listen));
            }
            let pool = self.dynamic_ports;
            if let Some(range) = policy
                .ports
                .iter()
                .find(|r| r.first <= pool.last && pool.first <= r.last)
            {
                return Err(ConfigError::GrantInPool(name.clone(), *range));
            }
        }
        validate_transport(
            self.transport.buffer,
            self.transport.stream_window,
            self.transport.connection_window,
            self.transport.idle_timeout,
        )?;
        // The control stream takes one, so anything under two leaves no visitor a stream. Nor is a
        // zero budget "no limit": yamux answers the first stream over the cap by tearing the
        // connection down.
        if self.limits.streams_per_client < 2 {
            return Err(ConfigError::StreamsPerClient);
        }
        if self.limits.udp_sessions_per_service == 0 {
            return Err(ConfigError::UdpSessions);
        }
        let mut seen: BTreeMap<PublicKey, &str> = BTreeMap::new();
        for (client, policy) in &self.clients {
            name::validate(client).map_err(|e| ConfigError::ClientName(client.clone(), e))?;
            if let Some(other) = seen.insert(policy.key, client) {
                return Err(ConfigError::DuplicateKey(other.to_owned(), client.clone()));
            }
            if let Some((net, ipv4)) = mapped_entry(&policy.allow) {
                return Err(ConfigError::ClientAllow(client.clone(), net, ipv4));
            }
        }
        Ok(())
    }
}

impl ClientConfig {
    /// Whether `new` changes what only a new connection takes up: anything but `[expose.*]`.
    pub fn needs_reconnect(&self, new: &Self) -> bool {
        let fixed = |cfg: &Self| Self {
            expose: BTreeMap::new(),
            ..cfg.clone()
        };
        fixed(self) != fixed(new)
    }

    pub fn validate(&self) -> Result<(), ConfigError> {
        match split_host_port(&self.server) {
            Some(_) => {}
            None => return Err(ConfigError::ServerAddr(self.server.clone())),
        }
        if let Some(name) = &self.name {
            name::validate(name).map_err(ConfigError::Name)?;
        }
        validate_transport(
            self.transport.buffer,
            self.transport.stream_window,
            self.transport.connection_window,
            self.transport.idle_timeout,
        )?;
        for (service, expose) in &self.expose {
            name::validate(service).map_err(|e| ConfigError::ServiceName(service.clone(), e))?;
            match split_host_port(&expose.local) {
                Some((_, Some(_))) => {}
                _ => {
                    return Err(ConfigError::LocalAddr(
                        service.clone(),
                        expose.local.clone(),
                    ));
                }
            }
            if let Some((net, ipv4)) = mapped_entry(&expose.allow) {
                return Err(ConfigError::ExposeAllow(service.clone(), net, ipv4));
            }
        }
        Ok(())
    }
}

/// `None` port means the text had no port; a port of 0 or an empty host is rejected.
pub fn split_host_port(text: &str) -> Option<(String, Option<u16>)> {
    if text.is_empty() {
        return None;
    }
    if let Some(rest) = text.strip_prefix('[') {
        let (host, tail) = rest.split_once(']')?;
        if host.is_empty() {
            return None;
        }
        return match tail {
            "" => Some((host.to_owned(), None)),
            tail => Some((host.to_owned(), Some(parse_port(tail.strip_prefix(':')?)?))),
        };
    }
    if text.matches(':').count() > 1 {
        return Some((text.to_owned(), None));
    }
    match text.split_once(':') {
        None => Some((text.to_owned(), None)),
        Some((host, port)) => {
            if host.is_empty() {
                return None;
            }
            Some((host.to_owned(), Some(parse_port(port)?)))
        }
    }
}

fn parse_port(text: &str) -> Option<u16> {
    text.parse::<u16>().ok().filter(|p| *p != 0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use hawse_proto::port::{Kind, Port};
    use std::assert_matches;
    use std::net::Ipv4Addr;
    use std::time::Duration;

    const SERVER: &str = r#"
listen = "0.0.0.0:4433"
key = "server.key"
dynamic_ports = "40000-41000"

[limits]
auth_failures_per_minute = 10

[transport]
idle_timeout = "20s"
stream_window = "4MiB"
congestion = "bbr"

[clients.homelab]
key = "ed25519:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
ports = ["443", "2222", "51820/udp", "8000-8100"]

[clients.laptop]
key = "ed25519:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBA"
"#;

    const CLIENT: &str = r#"
server = "tunnel.example.com:4433"
server_key = "ed25519:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
name = "homelab"

[expose.web]
local = "127.0.0.1:8443"
port = 443

[expose.ssh]
local = "127.0.0.1:22"
port = 2222
allow = ["203.0.113.0/24"]
proxy_protocol = true

[expose.wireguard]
local = "127.0.0.1:51820"
port = "51820/udp"

[expose.dev]
local = "localhost:3000"

[transport]
prefer = "tcp"
"#;

    fn sample_key() -> PublicKey {
        PublicKey::from_bytes([7u8; 32])
    }

    #[test]
    fn bind_defaults_to_every_interface_and_a_client_can_override_it() {
        let cfg: ServerConfig = toml::from_str(SERVER).unwrap();
        assert_eq!(cfg.bind, IpAddr::V6(Ipv6Addr::UNSPECIFIED));
        assert_eq!(cfg.clients["homelab"].bind, None);

        let text = format!("bind = \"127.0.0.1\"\n{SERVER}");
        let cfg: ServerConfig = toml::from_str(&text).unwrap();
        assert_eq!(cfg.bind, IpAddr::V4(Ipv4Addr::LOCALHOST));

        let text = format!("{SERVER}bind = \"127.0.0.1\"\n");
        let cfg: ServerConfig = toml::from_str(&text).unwrap();
        assert_eq!(cfg.bind, IpAddr::V6(Ipv6Addr::UNSPECIFIED));
        assert_eq!(
            cfg.clients["laptop"].bind,
            Some(IpAddr::V4(Ipv4Addr::LOCALHOST))
        );
    }

    #[test]
    fn server_example_parses() {
        let cfg: ServerConfig = toml::from_str(SERVER).unwrap();
        assert_eq!(cfg.listen, "0.0.0.0:4433".parse().unwrap());
        assert_eq!(cfg.key.as_deref(), Some(std::path::Path::new("server.key")));
        assert_eq!(
            cfg.dynamic_ports,
            PortSpan {
                first: 40000,
                last: 41000
            }
        );
        assert_eq!(cfg.limits.auth_failures_per_minute, 10);
        assert_eq!(cfg.limits.streams_per_client, 4096);
        assert_eq!(cfg.transport.idle_timeout, Duration::from_secs(20));
        assert_eq!(cfg.transport.stream_window, units::ByteSize(4 << 20));
        assert_eq!(cfg.transport.connection_window, units::ByteSize(64 << 20));
        assert_eq!(cfg.transport.congestion, Congestion::Bbr);
        assert_eq!(cfg.clients.len(), 2);
        assert_eq!(cfg.clients["homelab"].ports.len(), 4);
        assert_eq!(cfg.clients["laptop"].ports, Vec::<PortRange>::new());
        cfg.validate().unwrap();
    }

    #[test]
    fn empty_server_config_is_all_defaults() {
        let cfg: ServerConfig = toml::from_str("").unwrap();
        assert_eq!(cfg.listen, "[::]:4433".parse().unwrap());
        assert_eq!(cfg.key, None);
        assert_eq!(
            cfg.dynamic_ports,
            PortSpan {
                first: 40000,
                last: 41000
            }
        );
        assert!(!cfg.quic_retry);
        assert_eq!(cfg.metrics.listen, None);
        assert_eq!(cfg.transport.buffer, units::ByteSize(16 * 1024));
        assert!(cfg.clients.is_empty());
        cfg.validate().unwrap();
    }

    #[test]
    fn the_tcp_fallback_is_on_unless_turned_off() {
        assert!(ServerConfig::default().transport.tcp_fallback);
        let cfg: ServerConfig = toml::from_str("[transport]\ntcp_fallback = false").unwrap();
        assert!(!cfg.transport.tcp_fallback);
    }

    #[test]
    fn unknown_fields_are_rejected() {
        assert!(toml::from_str::<ServerConfig>("listne = \"[::]:1\"").is_err());
        assert!(toml::from_str::<ClientConfig>("server = \"x\"\nserver_key = \"ed25519:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\"\nbogus = 1").is_err());
    }

    #[test]
    fn client_example_parses() {
        let cfg: ClientConfig = toml::from_str(CLIENT).unwrap();
        assert_eq!(cfg.name.as_deref(), Some("homelab"));
        assert_eq!(cfg.key, None);
        assert_eq!(cfg.transport.prefer, Prefer::Tcp);
        assert_eq!(cfg.transport.stream_window, units::ByteSize(2 << 20));
        assert_eq!(cfg.transport.congestion, Congestion::Bbr);
        assert_eq!(
            cfg.expose["web"].port,
            PortRequest::Fixed(Port {
                number: 443,
                kind: Kind::Tcp
            })
        );
        assert_eq!(
            cfg.expose["wireguard"].port,
            PortRequest::Fixed(Port {
                number: 51820,
                kind: Kind::Udp
            })
        );
        assert_eq!(cfg.expose["dev"].port, PortRequest::Any(Kind::Tcp));
        assert!(cfg.expose["ssh"].proxy_protocol);
        assert_eq!(cfg.expose["ssh"].allow.len(), 1);
        cfg.validate().unwrap();
    }

    #[test]
    fn a_zero_listen_port_is_rejected() {
        let cfg = ServerConfig {
            listen: "127.0.0.1:0".parse().unwrap(),
            ..Default::default()
        };
        assert_eq!(cfg.validate(), Err(ConfigError::ListenPort));
    }

    #[test]
    fn listen_port_inside_the_dynamic_pool_is_rejected() {
        let cfg = ServerConfig {
            listen: "127.0.0.1:40500".parse().unwrap(),
            dynamic_ports: "40000-41000".parse().unwrap(),
            ..Default::default()
        };
        assert_eq!(cfg.validate(), Err(ConfigError::ListenInPool(40500)));
    }

    #[test]
    fn a_grant_reaching_into_the_dynamic_pool_is_rejected() {
        let grant = |ports: &str| {
            let mut cfg = ServerConfig {
                dynamic_ports: "40000-41000".parse().unwrap(),
                ..Default::default()
            };
            cfg.clients.insert(
                "laptop".into(),
                ClientPolicy {
                    key: sample_key(),
                    ports: vec!["8080".parse().unwrap(), ports.parse().unwrap()],
                    bind: None,
                    allow: vec![],
                },
            );
            cfg.validate()
        };
        for ports in ["39000-40000", "40500/udp", "41000-42000"] {
            assert_eq!(
                grant(ports),
                Err(ConfigError::GrantInPool(
                    "laptop".into(),
                    ports.parse().unwrap()
                )),
                "{ports}"
            );
        }
        assert_eq!(grant("39000-39999"), Ok(()));
        assert_eq!(grant("41001/udp"), Ok(()));
    }

    #[test]
    fn a_grant_naming_the_listen_port_is_rejected() {
        let mut cfg = ServerConfig {
            listen: "127.0.0.1:4433".parse().unwrap(),
            ..Default::default()
        };
        cfg.clients.insert(
            "laptop".into(),
            ClientPolicy {
                key: sample_key(),
                ports: vec!["4433".parse().unwrap()],
                bind: None,
                allow: vec![],
            },
        );
        assert_eq!(
            cfg.validate(),
            Err(ConfigError::ListenGranted("laptop".into(), 4433))
        );
    }

    #[test]
    fn a_client_can_be_given_an_allow_ceiling() {
        let text = format!("{SERVER}allow = [\"203.0.113.0/24\"]\n");
        let cfg: ServerConfig = toml::from_str(&text).unwrap();
        assert_eq!(
            cfg.clients["laptop"].allow,
            vec!["203.0.113.0/24".parse::<IpNet>().unwrap()]
        );
        assert_eq!(cfg.clients["homelab"].allow, Vec::<IpNet>::new());
    }

    #[test]
    fn an_ipv4_mapped_allow_entry_is_rejected_with_its_ipv4_form() {
        let mapped: IpNet = "::ffff:203.0.113.0/120".parse().unwrap();
        let ipv4: IpNet = "203.0.113.0/24".parse().unwrap();

        let text = format!("{SERVER}allow = [\"{mapped}\"]\n");
        let cfg: ServerConfig = toml::from_str(&text).unwrap();
        assert_eq!(
            cfg.validate(),
            Err(ConfigError::ClientAllow("laptop".into(), mapped, ipv4))
        );

        let mut cfg: ClientConfig = toml::from_str(CLIENT).unwrap();
        cfg.expose.get_mut("ssh").unwrap().allow = vec![mapped];
        assert_eq!(
            cfg.validate(),
            Err(ConfigError::ExposeAllow("ssh".into(), mapped, ipv4))
        );

        cfg.expose.get_mut("ssh").unwrap().allow = vec!["2001:db8::/48".parse().unwrap()];
        assert_eq!(cfg.validate(), Ok(()));
    }

    #[test]
    fn proxy_protocol_on_a_udp_service_is_accepted() {
        let mut cfg: ClientConfig = toml::from_str(CLIENT).unwrap();
        cfg.expose.get_mut("wireguard").unwrap().proxy_protocol = true;
        assert_eq!(cfg.validate(), Ok(()));
    }

    #[test]
    fn validation_catches_names_keys_and_addresses() {
        let mut cfg: ServerConfig = toml::from_str(SERVER).unwrap();
        let dup = cfg.clients["homelab"].clone();
        cfg.clients.insert("copy".into(), dup);
        assert_matches!(cfg.validate(), Err(ConfigError::DuplicateKey(_, _)));

        let mut cfg: ServerConfig = toml::from_str(SERVER).unwrap();
        let entry = cfg.clients.remove("laptop").unwrap();
        cfg.clients.insert("Bad Name".into(), entry);
        assert_matches!(cfg.validate(), Err(ConfigError::ClientName(_, _)));

        let mut cfg: ClientConfig = toml::from_str(CLIENT).unwrap();
        cfg.expose.get_mut("dev").unwrap().local = "localhost".into();
        assert_matches!(cfg.validate(), Err(ConfigError::LocalAddr(_, _)));

        let mut cfg: ClientConfig = toml::from_str(CLIENT).unwrap();
        cfg.server = ":4433".into();
        assert_matches!(cfg.validate(), Err(ConfigError::ServerAddr(_)));

        let mut cfg: ClientConfig = toml::from_str(CLIENT).unwrap();
        cfg.name = Some("Home Lab".into());
        assert_matches!(cfg.validate(), Err(ConfigError::Name(_)));
    }

    #[test]
    fn a_service_name_with_an_uppercase_letter_is_rejected() {
        let mut cfg: ClientConfig = toml::from_str(CLIENT).unwrap();
        let entry = cfg.expose.remove("dev").unwrap();
        cfg.expose.insert("Dev".into(), entry);
        assert_eq!(
            cfg.validate(),
            Err(ConfigError::ServiceName("Dev".into(), NameError::Char('D')))
        );
    }

    #[test]
    fn a_zero_buffer_is_rejected() {
        let mut cfg: ServerConfig = toml::from_str(SERVER).unwrap();
        cfg.transport.buffer = ByteSize(0);
        assert_eq!(cfg.validate(), Err(ConfigError::Buffer(0)));

        let mut cfg: ClientConfig = toml::from_str(CLIENT).unwrap();
        cfg.transport.buffer = ByteSize(0);
        assert_eq!(cfg.validate(), Err(ConfigError::Buffer(0)));
    }

    #[test]
    fn a_stream_window_larger_than_the_connection_window_is_rejected() {
        let mut cfg: ServerConfig = toml::from_str(SERVER).unwrap();
        cfg.transport.stream_window = ByteSize(2 << 20);
        cfg.transport.connection_window = ByteSize(1 << 20);
        assert_eq!(cfg.validate(), Err(ConfigError::Windows(2 << 20, 1 << 20)));

        let mut cfg: ClientConfig = toml::from_str(CLIENT).unwrap();
        cfg.transport.stream_window = ByteSize(2 << 20);
        cfg.transport.connection_window = ByteSize(1 << 20);
        assert_eq!(cfg.validate(), Err(ConfigError::Windows(2 << 20, 1 << 20)));
    }

    #[test]
    fn a_non_default_quic_setting_under_prefer_tcp_is_named_as_inert() {
        let transport = |text| toml::from_str::<ClientTransport>(text).unwrap();
        let none = Vec::<&str>::new();
        assert_eq!(transport("prefer = \"tcp\"").inert(), none);
        assert_eq!(
            transport("prefer = \"tcp\"\nstream_window = \"4MiB\"").inert(),
            ["stream_window"]
        );
        assert_eq!(
            transport("prefer = \"tcp\"\ncongestion = \"cubic\"").inert(),
            ["congestion"]
        );
        assert_eq!(
            transport("prefer = \"tcp\"\nstream_window = \"4MiB\"\ncongestion = \"cubic\"").inert(),
            ["stream_window", "congestion"]
        );
        assert_eq!(
            transport("stream_window = \"4MiB\"\ncongestion = \"cubic\"").inert(),
            none
        );
        assert_eq!(
            transport("prefer = \"quic\"\ncongestion = \"cubic\"").inert(),
            none
        );
    }

    #[test]
    fn a_quic_setting_written_at_its_default_is_not_named_as_inert() {
        let transport: ClientTransport =
            toml::from_str("prefer = \"tcp\"\nstream_window = \"2MiB\"\ncongestion = \"bbr\"")
                .unwrap();
        assert_eq!(transport.inert(), Vec::<&str>::new());
    }

    #[test]
    fn a_sub_second_idle_timeout_is_rejected() {
        let short = Duration::from_millis(500);

        let mut cfg: ServerConfig = toml::from_str(SERVER).unwrap();
        cfg.transport.idle_timeout = short;
        assert_eq!(cfg.validate(), Err(ConfigError::IdleTimeout(short)));

        let mut cfg: ClientConfig = toml::from_str(CLIENT).unwrap();
        cfg.transport.idle_timeout = short;
        assert_eq!(cfg.validate(), Err(ConfigError::IdleTimeout(short)));
    }

    #[test]
    fn a_stream_budget_with_no_room_for_a_visitor_is_rejected() {
        let mut cfg: ServerConfig = toml::from_str(SERVER).unwrap();
        for streams in [0, 1] {
            cfg.limits.streams_per_client = streams;
            assert_eq!(cfg.validate(), Err(ConfigError::StreamsPerClient));
        }
        cfg.limits.streams_per_client = 2;
        assert_eq!(cfg.validate(), Ok(()));
    }

    #[test]
    fn a_stream_budget_takes_effect_up_to_what_a_client_accepts() {
        // A client takes 4096 streams from the server, and the control stream is the client's own.
        for (set, in_effect) in [
            (2, 2),
            (4096, 4096),
            (4097, 4097),
            (4098, 4097),
            (u32::MAX, 4097),
        ] {
            let limits = Limits {
                streams_per_client: set,
                ..Limits::default()
            };
            assert_eq!(limits.streams_in_effect(), in_effect, "set to {set}");
        }
    }

    #[test]
    fn a_zero_udp_session_cap_is_rejected() {
        let mut cfg: ServerConfig = toml::from_str(SERVER).unwrap();
        cfg.limits.udp_sessions_per_service = 0;
        assert_eq!(cfg.validate(), Err(ConfigError::UdpSessions));
    }

    #[test]
    fn splits_host_and_port() {
        assert_eq!(
            split_host_port("example.com:4433"),
            Some(("example.com".into(), Some(4433)))
        );
        assert_eq!(
            split_host_port("example.com"),
            Some(("example.com".into(), None))
        );
        assert_eq!(
            split_host_port("[::1]:4433"),
            Some(("::1".into(), Some(4433)))
        );
        assert_eq!(split_host_port("[::1]"), Some(("::1".into(), None)));
        assert_eq!(split_host_port("::1"), Some(("::1".into(), None)));
        assert_eq!(
            split_host_port("10.0.0.1:22"),
            Some(("10.0.0.1".into(), Some(22)))
        );
        assert_eq!(split_host_port(":4433"), None);
        assert_eq!(split_host_port("host:"), None);
        assert_eq!(split_host_port("host:0"), None);
        assert_eq!(split_host_port(""), None);
    }

    #[test]
    fn metrics_listen_parses_and_validates() {
        let cfg: ServerConfig = toml::from_str("[metrics]\nlisten = \"127.0.0.1:9433\"\n").unwrap();
        assert_eq!(cfg.metrics.listen, Some("127.0.0.1:9433".parse().unwrap()));
        cfg.validate().unwrap();
    }

    #[test]
    fn a_zero_metrics_port_is_rejected() {
        let cfg: ServerConfig = toml::from_str("[metrics]\nlisten = \"127.0.0.1:0\"\n").unwrap();
        assert_eq!(cfg.validate(), Err(ConfigError::MetricsPort));
    }

    #[test]
    fn unknown_metrics_field_is_rejected() {
        assert!(toml::from_str::<ServerConfig>("[metrics]\nport = 9433\n").is_err());
    }

    #[test]
    fn changing_metrics_listen_needs_restart() {
        let started = ServerConfig::default();
        let mut new = started.clone();
        new.metrics.listen = Some("127.0.0.1:9433".parse().unwrap());
        assert!(started.needs_restart(&new));
    }
}

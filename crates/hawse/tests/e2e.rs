use std::fs;
use std::hash::{BuildHasher, RandomState};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Ipv6Addr, TcpListener, TcpStream, UdpSocket};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use hawse_core::config::ServerConfig;
use hawse_core::net;
use hawse_proto::port::Kind;

struct Proc(Child);

impl Drop for Proc {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn hawse() -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_hawse"));
    cmd.stdin(Stdio::null()).stderr(Stdio::inherit());
    // Tests read what a child logs, so it logs at its defaults whatever the runner's filter is.
    cmd.env_remove("HAWSE_LOG");
    // A child's status socket goes in a directory of its own, never where a real server or
    // client keeps one; under a runner's `NOTIFY_SOCKET` it would place none. The directory
    // outlives the child, and is left behind.
    let run = tempfile::tempdir().unwrap().keep();
    cmd.env("RUNTIME_DIRECTORY", run)
        .env_remove("NOTIFY_SOCKET");
    cmd
}

fn free_udp_port() -> u16 {
    UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// The server answers its listen port on UDP and on TCP, and the two port spaces are independent:
/// a port the kernel hands out as free on UDP can be taken on TCP, and the server then refuses to
/// start rather than come up without the fallback. It also refuses a listen port inside its
/// dynamic pool, and the default pool lies within Linux's ephemeral range.
fn free_listen_port() -> u16 {
    let pool = ServerConfig::default().dynamic_ports;
    for _ in 0..16 {
        let port = free_udp_port();
        if pool.contains_number(port) {
            continue;
        }
        if TcpListener::bind(("127.0.0.1", port)).is_ok() {
            return port;
        }
    }
    panic!("no port free on both UDP and TCP, outside the dynamic pool, in 16 tries");
}

fn free_tcp_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// A public port nothing holds on any interface, from below the range the kernel draws from for a
/// bind to port 0 and for an outgoing connection, which also keeps it out of the default dynamic
/// pool. A port from that range is free only until the next socket on the machine draws the same
/// number, and the server binds this one some time after it is picked.
fn free_public_port(kind: Kind) -> u16 {
    const FIRST: u16 = 20000;
    const COUNT: u16 = 10000;
    // The probe is the server's own bind, and its sockets register with a runtime.
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .build()
        .unwrap();
    let _entered = runtime.enter();
    let every_interface = Ipv6Addr::UNSPECIFIED.into();
    // Each process starts somewhere else in the range, so two runs side by side do not probe the
    // same ports in the same order.
    let start = RandomState::new().hash_one(()) % u64::from(COUNT);
    let start = u16::try_from(start).expect("below the count");
    (0..COUNT)
        .map(|step| FIRST + (start + step) % COUNT)
        .find(|&port| match kind {
            Kind::Tcp => net::bind_tcp(every_interface, port).is_ok(),
            Kind::Udp => net::bind_udp(every_interface, port).is_ok(),
        })
        .expect("a free port below the ephemeral range")
}

fn keygen(path: &std::path::Path) -> String {
    let out = hawse()
        .args(["keygen", "--out"])
        .arg(path)
        .output()
        .unwrap();
    assert!(out.status.success());
    String::from_utf8(out.stdout).unwrap().trim().to_owned()
}

#[test]
fn echo_round_trip_through_real_binaries() {
    let dir = tempfile::tempdir().unwrap();
    let server_key = keygen(&dir.path().join("server.key"));
    let client_key = keygen(&dir.path().join("client.key"));
    let server_port = free_listen_port();
    let public_port = free_public_port(Kind::Tcp);

    let echo = TcpListener::bind("127.0.0.1:0").unwrap();
    let echo_addr = echo.local_addr().unwrap();
    std::thread::spawn(move || {
        for socket in echo.incoming().flatten() {
            std::thread::spawn(move || {
                let mut reader = socket.try_clone().unwrap();
                let mut writer = socket;
                let mut buf = [0u8; 4096];
                while let Ok(n) = reader.read(&mut buf) {
                    if n == 0 || writer.write_all(&buf[..n]).is_err() {
                        break;
                    }
                }
            });
        }
    });

    fs::write(
        dir.path().join("server.toml"),
        format!("listen = \"127.0.0.1:{server_port}\"\n\n[clients.e2e]\nkey = \"{client_key}\"\nports = [\"{public_port}\"]\n"),
    )
    .unwrap();
    fs::write(
        dir.path().join("client.toml"),
        format!("server = \"127.0.0.1:{server_port}\"\nserver_key = \"{server_key}\"\nname = \"e2e\"\n\n[expose.echo]\nlocal = \"{echo_addr}\"\nport = {public_port}\n"),
    )
    .unwrap();

    let _server = Proc(
        hawse()
            .args(["server", "--config"])
            .arg(dir.path().join("server.toml"))
            .spawn()
            .unwrap(),
    );
    let _client = Proc(
        hawse()
            .args(["client", "--config"])
            .arg(dir.path().join("client.toml"))
            .spawn()
            .unwrap(),
    );

    let deadline = Instant::now() + Duration::from_secs(15);
    let mut visitor = loop {
        if let Ok(s) = TcpStream::connect(("127.0.0.1", public_port)) {
            break s;
        }
        assert!(Instant::now() < deadline, "public port never opened");
        std::thread::sleep(Duration::from_millis(200));
    };
    visitor
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    visitor.write_all(b"ping").unwrap();
    let mut buf = [0u8; 4];
    visitor.read_exact(&mut buf).unwrap();
    assert_eq!(&buf, b"ping");
}

/// The reply to a status request on the socket at `path`, or `None` while nothing answers there.
fn ask_status(path: &Path) -> Option<serde_json::Value> {
    let mut stream = UnixStream::connect(path).ok()?;
    stream.set_read_timeout(Some(Duration::from_secs(5))).ok()?;
    stream.write_all(b"{\"request\":\"status\"}\n").ok()?;
    let mut line = String::new();
    BufReader::new(stream).read_line(&mut line).ok()?;
    serde_json::from_str(&line).ok()
}

/// A server and a client that reaches it, each with its status socket in `run`, once the client
/// is up and the server has answered its bind.
struct Pair {
    _server: Proc,
    _client: Proc,
    run: tempfile::TempDir,
    _dir: tempfile::TempDir,
}

fn running_pair() -> Pair {
    let dir = tempfile::tempdir().unwrap();
    let run = tempfile::tempdir().unwrap();
    let server_key = keygen(&dir.path().join("server.key"));
    let client_key = keygen(&dir.path().join("client.key"));
    let server_port = free_listen_port();
    let public_port = free_public_port(Kind::Tcp);
    let echo = TcpListener::bind("127.0.0.1:0").unwrap();
    let echo_addr = echo.local_addr().unwrap();

    fs::write(
        dir.path().join("server.toml"),
        format!("listen = \"127.0.0.1:{server_port}\"\n\n[clients.e2e]\nkey = \"{client_key}\"\nports = [\"{public_port}\"]\n"),
    )
    .unwrap();
    fs::write(
        dir.path().join("client.toml"),
        format!("server = \"127.0.0.1:{server_port}\"\nserver_key = \"{server_key}\"\nname = \"e2e\"\n\n[expose.echo]\nlocal = \"{echo_addr}\"\nport = {public_port}\n"),
    )
    .unwrap();
    let server = Proc(
        hawse()
            .args(["server", "--config"])
            .arg(dir.path().join("server.toml"))
            .env("RUNTIME_DIRECTORY", run.path())
            .spawn()
            .unwrap(),
    );
    let client = Proc(
        hawse()
            .args(["client", "--config"])
            .arg(dir.path().join("client.toml"))
            .env("RUNTIME_DIRECTORY", run.path())
            .spawn()
            .unwrap(),
    );

    let (server_sock, client_sock) = (
        run.path().join("server.sock"),
        run.path().join("client.sock"),
    );
    let deadline = Instant::now() + Duration::from_secs(15);
    while !(server_sock.exists() && client_sock.exists()) {
        assert!(Instant::now() < deadline, "no socket within 15 s");
        std::thread::sleep(Duration::from_millis(200));
    }
    // Up comes before the server answers the bind, and the bind's answer is what is checked.
    while !ask_status(&client_sock).is_some_and(|s| {
        s["link"]["state"] == "up" && s["services"][0]["answer"]["state"] != "pending"
    }) {
        assert!(Instant::now() < deadline, "the client never said it was up");
        std::thread::sleep(Duration::from_millis(200));
    }
    Pair {
        _server: server,
        _client: client,
        run,
        _dir: dir,
    }
}

#[test]
fn a_running_server_and_client_each_answer_on_a_socket() {
    let pair = running_pair();
    let client = ask_status(&pair.run.path().join("client.sock")).expect("the client answers");
    assert_eq!(client["role"], "client");
    assert_eq!(
        client["services"][0]["answer"]["state"], "bound",
        "{client}"
    );

    let server = ask_status(&pair.run.path().join("server.sock")).expect("the server answers");
    assert_eq!(server["role"], "server");
    assert_eq!(server["clients"][0]["state"], "connected", "{server}");
    assert_eq!(server["clients"][0]["name"], "e2e");
}

/// `hawse status` with `args`, asking the sockets in `run`.
fn status(run: &Path, args: &[&str]) -> (Option<i32>, String, String) {
    let out = hawse()
        .arg("status")
        .args(args)
        .env("RUNTIME_DIRECTORY", run)
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    let text = |bytes| String::from_utf8(bytes).unwrap();
    (out.status.code(), text(out.stdout), text(out.stderr))
}

#[test]
fn status_shows_the_server_and_the_client_it_reaches() {
    let pair = running_pair();
    let (code, stdout, stderr) = status(pair.run.path(), &[]);
    assert_eq!(code, Some(0), "{stderr}");
    for needle in [
        "hawse server",
        "1 of 1 clients",
        "hawse client",
        "connected",
    ] {
        assert!(stdout.contains(needle), "{needle} in {stdout}");
    }
    // Piped, it is text for a file or a pipe: no colour and no links.
    assert!(!stdout.contains('\x1b'), "{stdout:?}");
}

#[test]
fn status_json_prints_one_line_per_role() {
    let pair = running_pair();
    let (code, stdout, stderr) = status(pair.run.path(), &["--json"]);
    assert_eq!(code, Some(0), "{stderr}");
    let lines: Vec<serde_json::Value> = stdout
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(lines.len(), 2, "{stdout}");
    assert_eq!(lines[0]["role"], "server");
    assert_eq!(lines[1]["role"], "client");
}

#[test]
fn status_with_nothing_running_exits_1_and_says_so() {
    // `hawse status` always tries the units' sockets under /run, which a hawse unit running on
    // this machine would answer on.
    let units = ["server", "client"].map(|role| format!("/run/hawse-{role}/{role}.sock"));
    if units.iter().any(|path| std::path::Path::new(path).exists()) {
        eprintln!("skipped: a hawse unit runs on this machine");
        return;
    }
    let empty = tempfile::tempdir().unwrap();
    let out = hawse()
        .arg("status")
        .env("RUNTIME_DIRECTORY", empty.path())
        .env("XDG_RUNTIME_DIR", empty.path())
        .env("HOME", empty.path())
        .env_remove("XDG_STATE_HOME")
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert_eq!(out.status.code(), Some(1), "{stderr}");
    assert!(
        stderr.contains("no hawse server or client answered here"),
        "{stderr}"
    );
}

/// Whether a visitor to `port` gets its bytes back, tried until `open` is what it sees.
fn wait_for_echo(port: u16, open: bool, what: &str) {
    let echoed = || {
        let mut visitor = TcpStream::connect(("127.0.0.1", port)).ok()?;
        visitor
            .set_read_timeout(Some(Duration::from_secs(5)))
            .ok()?;
        visitor.write_all(b"ping").ok()?;
        let mut buf = [0u8; 4];
        visitor.read_exact(&mut buf).ok()?;
        (&buf == b"ping").then_some(())
    };
    let deadline = Instant::now() + Duration::from_secs(15);
    while echoed().is_some() != open {
        assert!(Instant::now() < deadline, "{what}");
        std::thread::sleep(Duration::from_millis(200));
    }
}

#[test]
fn a_config_edited_under_running_binaries_takes_effect_without_a_restart() {
    let dir = tempfile::tempdir().unwrap();
    let server_key = keygen(&dir.path().join("server.key"));
    let client_key = keygen(&dir.path().join("client.key"));
    let server_port = free_listen_port();
    let first = free_public_port(Kind::Tcp);
    let second = (first + 1..30000)
        .find(|&port| TcpListener::bind(("::", port)).is_ok())
        .unwrap();

    let echo = TcpListener::bind("127.0.0.1:0").unwrap();
    let echo_addr = echo.local_addr().unwrap();
    std::thread::spawn(move || {
        for socket in echo.incoming().flatten() {
            std::thread::spawn(move || {
                let mut reader = socket.try_clone().unwrap();
                let mut writer = socket;
                let _ = std::io::copy(&mut reader, &mut writer);
            });
        }
    });

    let server_toml = dir.path().join("server.toml");
    let client_toml = dir.path().join("client.toml");
    let listen = format!("listen = \"127.0.0.1:{server_port}\"\n");
    let granted = format!(
        "{listen}\n[clients.e2e]\nkey = \"{client_key}\"\nports = [\"{first}\", \"{second}\"]\n"
    );
    let one = format!(
        "server = \"127.0.0.1:{server_port}\"\nserver_key = \"{server_key}\"\n\n[expose.one]\nlocal = \"{echo_addr}\"\nport = {first}\n"
    );
    fs::write(&server_toml, &granted).unwrap();
    fs::write(&client_toml, &one).unwrap();
    let _server = Proc(
        hawse()
            .args(["server", "--config"])
            .arg(&server_toml)
            .spawn()
            .unwrap(),
    );
    let _client = Proc(
        hawse()
            .args(["client", "--config"])
            .arg(&client_toml)
            .spawn()
            .unwrap(),
    );
    wait_for_echo(first, true, "the first service never opened");

    let two = format!("{one}\n[expose.two]\nlocal = \"{echo_addr}\"\nport = {second}\n");
    fs::write(&client_toml, two).unwrap();
    wait_for_echo(
        second,
        true,
        "the service added to client.toml never opened",
    );

    // A config that does not load changes nothing, however long it is left there.
    fs::write(&server_toml, format!("{granted}key = 7\n")).unwrap();
    std::thread::sleep(Duration::from_secs(1));
    wait_for_echo(
        first,
        true,
        "a server.toml that does not load took the tunnel down",
    );

    fs::write(&server_toml, listen).unwrap();
    wait_for_echo(
        first,
        false,
        "a client removed from server.toml kept its port",
    );
}

#[test]
fn udp_echo_round_trip_through_real_binaries() {
    let dir = tempfile::tempdir().unwrap();
    let server_key = keygen(&dir.path().join("server.key"));
    let client_key = keygen(&dir.path().join("client.key"));
    let server_port = free_listen_port();
    let public_port = free_public_port(Kind::Udp);

    let echo = UdpSocket::bind("127.0.0.1:0").unwrap();
    let echo_addr = echo.local_addr().unwrap();
    std::thread::spawn(move || {
        let mut buf = [0u8; 2048];
        while let Ok((len, peer)) = echo.recv_from(&mut buf) {
            let _ = echo.send_to(&buf[..len], peer);
        }
    });

    fs::write(
        dir.path().join("server.toml"),
        format!("listen = \"127.0.0.1:{server_port}\"\n\n[clients.e2e]\nkey = \"{client_key}\"\nports = [\"{public_port}/udp\"]\n"),
    )
    .unwrap();
    fs::write(
        dir.path().join("client.toml"),
        format!("server = \"127.0.0.1:{server_port}\"\nserver_key = \"{server_key}\"\nname = \"e2e\"\n\n[expose.echo]\nlocal = \"{echo_addr}\"\nport = \"{public_port}/udp\"\n"),
    )
    .unwrap();

    let _server = Proc(
        hawse()
            .args(["server", "--config"])
            .arg(dir.path().join("server.toml"))
            .spawn()
            .unwrap(),
    );
    let _client = Proc(
        hawse()
            .args(["client", "--config"])
            .arg(dir.path().join("client.toml"))
            .spawn()
            .unwrap(),
    );

    let visitor = UdpSocket::bind("127.0.0.1:0").unwrap();
    visitor
        .set_read_timeout(Some(Duration::from_millis(200)))
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(15);
    let mut buf = [0u8; 16];
    // Until the service is bound nothing answers, so keep asking.
    let len = loop {
        visitor
            .send_to(b"ping", ("127.0.0.1", public_port))
            .unwrap();
        if let Ok((len, _)) = visitor.recv_from(&mut buf) {
            break len;
        }
        assert!(Instant::now() < deadline, "no UDP reply through the tunnel");
    };
    assert_eq!(&buf[..len], b"ping");
}

/// Runs `role` on a config holding `text`, and returns its exit code and what it wrote to stderr.
fn run_with_config(role: &str, text: &str) -> (Option<i32>, String) {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("hawse.toml");
    fs::write(&config, text).unwrap();
    let out = hawse()
        .args([role, "--config"])
        .arg(&config)
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    (out.status.code(), String::from_utf8(out.stderr).unwrap())
}

#[test]
fn a_server_config_that_does_not_parse_exits_2_with_its_diagnostic() {
    let (code, stderr) = run_with_config("server", "listne = \"[::]:4433\"\n");
    assert!(stderr.contains("listne"), "{stderr}");
    assert_eq!(code, Some(2), "{stderr}");
}

#[test]
fn a_client_config_that_does_not_validate_exits_2_with_its_diagnostic() {
    let text = "server = \"tunnel.example.com:4433\"\nserver_key = \"ed25519:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\"\n\n[expose.Web]\nlocal = \"127.0.0.1:8080\"\n";
    let (code, stderr) = run_with_config("client", text);
    assert!(stderr.contains("expose `Web`"), "{stderr}");
    assert_eq!(code, Some(2), "{stderr}");
}

#[test]
fn check_exits_2_on_a_config_that_does_not_validate() {
    let text = "server = \"tunnel.example.com:4433\"\nserver_key = \"ed25519:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\"\n\n[expose.Web]\nlocal = \"127.0.0.1:8080\"\n";
    let (code, stderr) = run_with_config("check", text);
    assert!(stderr.contains("expose `Web`"), "{stderr}");
    assert_eq!(code, Some(2), "{stderr}");
}

#[test]
fn check_tells_the_roles_apart_and_creates_no_key() {
    let client = "server = \"tunnel.example.com\"\nserver_key = \"ed25519:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\"\n";
    for (role, text) in [("server", "listen = \"[::]:4433\"\n"), ("client", client)] {
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("hawse.toml");
        fs::write(&config, text).unwrap();
        let out = hawse()
            .args(["check", "--config"])
            .arg(&config)
            .stderr(Stdio::piped())
            .output()
            .unwrap();
        let stderr = String::from_utf8(out.stderr).unwrap();
        assert!(stderr.contains(&format!("valid {role} config")), "{stderr}");
        assert_eq!(out.status.code(), Some(0), "{stderr}");
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1, "{role}");
    }
}

/// `/etc/hawse` is the host's and cannot be emptied from here, so this asserts only what a config
/// there would not change: a role's config in the user's directory is the one read.
#[test]
fn check_with_no_config_named_reads_each_role_it_finds() {
    let dir = tempfile::tempdir().unwrap();
    let configs = dir.path().join("hawse");
    fs::create_dir(&configs).unwrap();
    fs::write(configs.join("server.toml"), "").unwrap();
    fs::write(
        configs.join("client.toml"),
        "server = \"tunnel.example.com\"\nserver_key = \"ed25519:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\"\n",
    )
    .unwrap();
    let out = hawse()
        .arg("check")
        .env("XDG_CONFIG_HOME", dir.path())
        .env_remove("HAWSE_CONFIG")
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    let stderr = String::from_utf8(out.stderr).unwrap();
    for role in ["server", "client"] {
        let config = configs.join(format!("{role}.toml"));
        assert!(stderr.contains(&format!("valid {role} config")), "{stderr}");
        assert!(stderr.contains(config.to_str().unwrap()), "{stderr}");
    }
    assert_eq!(out.status.code(), Some(0), "{stderr}");
}

#[test]
fn check_connect_reports_the_transport_a_server_answered_on() {
    let dir = tempfile::tempdir().unwrap();
    let server_key = keygen(&dir.path().join("server.key"));
    keygen(&dir.path().join("client.key"));
    let server_port = free_listen_port();
    fs::write(
        dir.path().join("server.toml"),
        format!("listen = \"127.0.0.1:{server_port}\"\n"),
    )
    .unwrap();
    let config = dir.path().join("client.toml");
    fs::write(
        &config,
        // A QUIC dial nobody answers runs to the idle timeout, and the first check below is one.
        format!("server = \"127.0.0.1:{server_port}\"\nserver_key = \"{server_key}\"\n\n[transport]\nidle_timeout = \"1s\"\n"),
    )
    .unwrap();
    let check = || {
        let out = hawse()
            .args(["check", "--connect", "--config"])
            .arg(&config)
            .stderr(Stdio::piped())
            .output()
            .unwrap();
        (out.status.code(), String::from_utf8(out.stderr).unwrap())
    };

    let (code, stderr) = check();
    assert!(stderr.contains("cannot connect to"), "{stderr}");
    assert_eq!(code, Some(1), "{stderr}");

    let _server = Proc(
        hawse()
            .args(["server", "--config"])
            .arg(dir.path().join("server.toml"))
            .spawn()
            .unwrap(),
    );
    // The server is listening some time after it is spawned, and until then nothing answers.
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let (code, stderr) = check();
        if code == Some(0) {
            assert!(stderr.contains("quic"), "{stderr}");
            break;
        }
        assert!(Instant::now() < deadline, "no answer in 15 s: {stderr}");
        std::thread::sleep(Duration::from_millis(100));
    }
}

#[test]
fn a_server_that_cannot_bind_its_listen_port_exits_1() {
    let pool = ServerConfig::default().dynamic_ports;
    // A listen port inside the pool is a config error, which is not what this is about.
    let held = loop {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        if !pool.contains_number(socket.local_addr().unwrap().port()) {
            break socket;
        }
    };
    let port = held.local_addr().unwrap().port();
    let (code, stderr) = run_with_config("server", &format!("listen = \"127.0.0.1:{port}\"\n"));
    assert!(stderr.contains("cannot start the server"), "{stderr}");
    assert_eq!(code, Some(1), "{stderr}");
}

/// Runs `keygen` with `HAWSE_CONFIG` naming `config`.
fn keygen_under(config: &std::path::Path) {
    let out = hawse()
        .arg("keygen")
        .env("HAWSE_CONFIG", config)
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(out.status.success(), "{stderr}");
}

#[test]
fn keygen_writes_beside_the_config_the_environment_names() {
    let dir = tempfile::tempdir().unwrap();
    // The config is not written yet, which is the order the documentation gives.
    keygen_under(&dir.path().join("client.toml"));
    assert!(dir.path().join("client.key").is_file());
}

#[test]
fn keygen_writes_the_key_the_config_names() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("client.toml");
    fs::write(
        &config,
        "server = \"tunnel.example.com:4433\"\nserver_key = \"ed25519:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\"\nkey = \"laptop.key\"\n",
    )
    .unwrap();
    keygen_under(&config);
    assert!(dir.path().join("laptop.key").is_file());
    assert!(!dir.path().join("client.key").exists());
}

#[test]
fn completions_prints_a_script_for_each_shell() {
    for shell in ["bash", "zsh", "fish", "elvish", "powershell"] {
        let out = hawse().args(["completions", shell]).output().unwrap();
        assert!(out.status.success(), "{shell}");
        let script = String::from_utf8(out.stdout).unwrap();
        // A subcommand and a flag of another one, which no shell's boilerplate would hold.
        assert!(script.contains("keygen"), "{shell}: {script}");
        assert!(script.contains("server-key"), "{shell}: {script}");
    }
}

#[test]
fn a_client_that_stops_on_a_config_error_exits_2() {
    let dir = tempfile::tempdir().unwrap();
    let server_key = keygen(&dir.path().join("server.key"));
    let client_key = keygen(&dir.path().join("client.key"));
    let server_port = free_listen_port();
    // The config loads, and the one bind that carries this list does not fit in a frame: a
    // mistake the client only meets once a server has welcomed it.
    let allow: Vec<String> = (0..5000)
        .map(|n| format!("\"2001:db8::{n:x}/128\""))
        .collect();
    fs::write(
        dir.path().join("server.toml"),
        format!("listen = \"127.0.0.1:{server_port}\"\n\n[clients.e2e]\nkey = \"{client_key}\"\n"),
    )
    .unwrap();
    fs::write(
        dir.path().join("client.toml"),
        format!("server = \"127.0.0.1:{server_port}\"\nserver_key = \"{server_key}\"\nname = \"e2e\"\n\n[expose.web]\nlocal = \"127.0.0.1:8080\"\nallow = [{}]\n", allow.join(", ")),
    )
    .unwrap();
    let _server = Proc(
        hawse()
            .args(["server", "--config"])
            .arg(dir.path().join("server.toml"))
            .spawn()
            .unwrap(),
    );
    let out = hawse()
        .args(["client", "--config"])
        .arg(dir.path().join("client.toml"))
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(stderr.contains("cannot be retried"), "{stderr}");
    assert_eq!(out.status.code(), Some(2), "{stderr}");
}

#[test]
fn a_client_warns_at_startup_about_a_quic_setting_under_prefer_tcp() {
    let dir = tempfile::tempdir().unwrap();
    let server_key = keygen(&dir.path().join("server.key"));
    let config = dir.path().join("client.toml");
    fs::write(
        &config,
        format!("server = \"127.0.0.1:{}\"\nserver_key = \"{server_key}\"\n\n[transport]\nprefer = \"tcp\"\nstream_window = \"1MiB\"\n", free_tcp_port()),
    )
    .unwrap();
    let mut client = Proc(
        hawse()
            .args(["client", "--config"])
            .arg(&config)
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let stderr = BufReader::new(client.0.stderr.take().unwrap());
    // A read of the pipe blocks for as long as the client says nothing, so the lines come through
    // a channel, which can be waited on with a deadline.
    let (tx, lines) = mpsc::channel();
    std::thread::spawn(move || {
        for line in stderr.lines().map_while(Result::ok) {
            if tx.send(line).is_err() {
                break;
            }
        }
    });
    let deadline = Instant::now() + Duration::from_secs(15);
    let mut startup = Vec::new();
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        let line = lines
            .recv_timeout(left)
            .unwrap_or_else(|err| panic!("no warning, {err}: {startup:#?}"));
        if line.contains("WARN") && line.contains("stream_window") {
            break;
        }
        // Nothing listens on the port, so the first dial is refused at once, and by then startup
        // is over.
        assert!(
            !line.contains("disconnected"),
            "the first dial ended with no warning before it: {startup:#?}"
        );
        startup.push(line);
    }
}

#[test]
fn a_client_whose_stderr_reader_went_away_stops_on_sigterm() {
    let dir = tempfile::tempdir().unwrap();
    let server_key = keygen(&dir.path().join("server.key"));
    let config = dir.path().join("client.toml");
    fs::write(
        &config,
        format!("server = \"127.0.0.1:{}\"\nserver_key = \"{server_key}\"\n\n[transport]\nprefer = \"tcp\"\n", free_tcp_port()),
    )
    .unwrap();
    let mut client = Proc(
        hawse()
            .args(["client", "--config"])
            .arg(&config)
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let mut stderr = BufReader::new(client.0.stderr.take().unwrap());
    // Nothing listens on the port, so the first dial is refused at once. By then the client has
    // installed its signal handler, and a SIGTERM before that would end it the default way.
    // A read of the pipe blocks for as long as the client says nothing, so a thread does the
    // reading and hands the pipe back, which can be waited on with a deadline.
    let (tx, started) = mpsc::channel();
    std::thread::spawn(move || {
        let mut line = String::new();
        while !line.contains("disconnected") {
            line.clear();
            if stderr.read_line(&mut line).unwrap_or(0) == 0 {
                return;
            }
        }
        let _ = tx.send(stderr);
    });
    let stderr = started
        .recv_timeout(Duration::from_secs(15))
        .expect("the client logs its first disconnect");
    // From here every log write fails, the one on the way out included.
    drop(stderr);
    let killed = Command::new("kill")
        .args(["-TERM", &client.0.id().to_string()])
        .status()
        .unwrap();
    assert!(killed.success());
    let deadline = Instant::now() + Duration::from_secs(5);
    let status = loop {
        if let Some(status) = client.0.try_wait().unwrap() {
            break status;
        }
        assert!(Instant::now() < deadline, "still running 5 s after SIGTERM");
        std::thread::sleep(Duration::from_millis(50));
    };
    assert_eq!(status.code(), Some(0));
}

/// What a child logs, line by line. A read of the pipe blocks for as long as the child says
/// nothing, so the lines come through a channel, which can be waited on with a deadline.
fn stderr_lines(child: &mut Child) -> mpsc::Receiver<String> {
    let stderr = BufReader::new(child.stderr.take().unwrap());
    let (tx, lines) = mpsc::channel();
    std::thread::spawn(move || {
        for line in stderr.lines().map_while(Result::ok) {
            if tx.send(line).is_err() {
                break;
            }
        }
    });
    lines
}

fn wait_for_line(lines: &mpsc::Receiver<String>, needle: &str) -> String {
    let deadline = Instant::now() + Duration::from_secs(30);
    let mut seen = Vec::new();
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        let line = lines
            .recv_timeout(left)
            .unwrap_or_else(|err| panic!("no line with `{needle}`, {err}: {seen:#?}"));
        if line.contains(needle) {
            return line;
        }
        seen.push(line);
    }
}

#[test]
fn join_writes_a_config_and_ends_once_the_server_authorizes_its_key() {
    let dir = tempfile::tempdir().unwrap();
    let server_key = keygen(&dir.path().join("server.key"));
    let server_port = free_listen_port();
    let server_config = dir.path().join("server.toml");
    fs::write(
        &server_config,
        format!("listen = \"127.0.0.1:{server_port}\"\n"),
    )
    .unwrap();
    let mut server = Proc(
        hawse()
            .args(["server", "--config"])
            .arg(&server_config)
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    // Held to the end: a server whose log has no reader left fails every write to it.
    let server_log = stderr_lines(&mut server.0);
    // The line an operator copies, and by then the server is listening.
    let invitation = wait_for_line(&server_log, "hawse join");
    assert!(invitation.contains(&server_key), "{invitation}");

    // A directory that is not there yet, as on a machine that has never run hawse.
    let config = dir.path().join("laptop").join("client.toml");
    let mut join = Proc(
        hawse()
            .args(["join", &format!("127.0.0.1:{server_port}")])
            .args(["--server-key", &server_key, "--config"])
            .arg(&config)
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let join_log = stderr_lines(&mut join.0);
    wait_for_line(&join_log, "not authorized yet");
    assert!(config.is_file(), "no config after the server answered");
    assert_eq!(join.0.try_wait().unwrap(), None, "join ended while denied");

    // The key `join` created, read back the way `keygen` reads one that exists.
    let client_key = keygen(&dir.path().join("laptop").join("client.key"));
    fs::write(
        &server_config,
        format!(
            "listen = \"127.0.0.1:{server_port}\"\n\n[clients.laptop]\nkey = \"{client_key}\"\n"
        ),
    )
    .unwrap();
    wait_for_line(&join_log, "joined as laptop");
    let deadline = Instant::now() + Duration::from_secs(5);
    let status = loop {
        if let Some(status) = join.0.try_wait().unwrap() {
            break status;
        }
        assert!(Instant::now() < deadline, "still running 5 s after joining");
        std::thread::sleep(Duration::from_millis(50));
    };
    assert_eq!(status.code(), Some(0));

    let check = hawse()
        .args(["check", "--connect", "--config"])
        .arg(&config)
        .stderr(Stdio::null())
        .status()
        .unwrap();
    assert_eq!(
        check.code(),
        Some(0),
        "the config join wrote does not check"
    );
}

#[test]
fn join_leaves_a_config_that_is_there_alone() {
    let dir = tempfile::tempdir().unwrap();
    let server_key = keygen(&dir.path().join("server.key"));
    let config = dir.path().join("client.toml");
    fs::write(&config, "mine").unwrap();
    let out = hawse()
        .args(["join", "tunnel.example.com", "--server-key", &server_key])
        .arg("--config")
        .arg(&config)
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(stderr.contains("already"), "{stderr}");
    assert_eq!(out.status.code(), Some(1), "{stderr}");
    assert_eq!(fs::read_to_string(&config).unwrap(), "mine");
    assert!(!dir.path().join("client.key").exists(), "a key was created");
}

#[test]
fn join_writes_no_config_when_the_server_has_another_key() {
    let dir = tempfile::tempdir().unwrap();
    keygen(&dir.path().join("server.key"));
    let another_key = keygen(&dir.path().join("another.key"));
    let server_port = free_listen_port();
    let server_config = dir.path().join("server.toml");
    fs::write(
        &server_config,
        format!("listen = \"127.0.0.1:{server_port}\"\n"),
    )
    .unwrap();
    let mut server = Proc(
        hawse()
            .args(["server", "--config"])
            .arg(&server_config)
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    // Held to the end: a server whose log has no reader left fails every write to it.
    let server_log = stderr_lines(&mut server.0);
    wait_for_line(&server_log, "hawse join");

    let config = dir.path().join("laptop").join("client.toml");
    let out = hawse()
        .args(["join", &format!("127.0.0.1:{server_port}")])
        .args(["--server-key", &another_key, "--config"])
        .arg(&config)
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(stderr.contains("no config was written"), "{stderr}");
    assert_eq!(out.status.code(), Some(1), "{stderr}");
    assert!(
        !config.exists(),
        "a config naming a server that is not the one"
    );
    // The key is this machine's whichever server it joins, so it stays for the next try.
    assert!(dir.path().join("laptop").join("client.key").is_file());
}

/// A terminal for a child to be run on: the side a terminal emulator holds, and the side the
/// child is given.
fn pty() -> (fs::File, fs::File) {
    use rustix::fs::{Mode, OFlags};
    use rustix::pty::{OpenptFlags, grantpt, openpt, ptsname, unlockpt};
    let held = openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY).unwrap();
    grantpt(&held).unwrap();
    unlockpt(&held).unwrap();
    let name = ptsname(&held, Vec::new()).unwrap();
    // Opened any other way it could become the test runner's own terminal.
    let given = rustix::fs::open(name, OFlags::RDWR | OFlags::NOCTTY, Mode::empty()).unwrap();
    (held.into(), given.into())
}

/// What a child writes to `read`, as `stderr_lines` gives what it logs.
fn lines_of(read: impl Read + Send + 'static) -> mpsc::Receiver<String> {
    let (tx, lines) = mpsc::channel();
    std::thread::spawn(move || {
        for line in BufReader::new(read).lines().map_while(Result::ok) {
            if tx.send(line).is_err() {
                break;
            }
        }
    });
    lines
}

fn hang_up(child: &Child) {
    let sent = Command::new("kill")
        .args(["-HUP", &child.id().to_string()])
        .status()
        .unwrap();
    assert!(sent.success());
}

fn server_config(dir: &std::path::Path) -> std::path::PathBuf {
    let config = dir.join("server.toml");
    let listen = free_listen_port();
    fs::write(&config, format!("listen = \"127.0.0.1:{listen}\"\n")).unwrap();
    config
}

#[test]
fn a_server_logs_the_transports_it_listens_on() {
    for (tcp_fallback, transports) in [(true, "quic/udp, tcp"), (false, "quic/udp")] {
        let dir = tempfile::tempdir().unwrap();
        let config = server_config(dir.path());
        let listen = fs::read_to_string(&config).unwrap();
        fs::write(
            &config,
            format!("{listen}[transport]\ntcp_fallback = {tcp_fallback}\n"),
        )
        .unwrap();
        let mut server = Proc(
            hawse()
                .args(["server", "--log", "json", "--config"])
                .arg(&config)
                .stderr(Stdio::piped())
                .spawn()
                .unwrap(),
        );
        let line = wait_for_line(&stderr_lines(&mut server.0), "listening");
        assert!(
            line.contains(&format!("\"{transports}\"")),
            "tcp_fallback = {tcp_fallback}: {line}"
        );
    }
}

/// Hangs `server` up and has it stop by itself: the signal's default leaves no exit code.
fn stops_on_sighup(server: &mut Proc) {
    hang_up(&server.0);
    let deadline = Instant::now() + Duration::from_secs(5);
    let status = loop {
        if let Some(status) = server.0.try_wait().unwrap() {
            break status;
        }
        assert!(Instant::now() < deadline, "still running 5 s after SIGHUP");
        std::thread::sleep(Duration::from_millis(50));
    };
    assert_eq!(status.code(), Some(0));
}

#[test]
fn a_server_on_a_terminal_stops_on_sighup() {
    let dir = tempfile::tempdir().unwrap();
    let (held, given) = pty();
    let mut server = Proc(
        hawse()
            .args(["server", "--config"])
            .arg(server_config(dir.path()))
            .stdin(given.try_clone().unwrap())
            .stderr(given)
            .spawn()
            .unwrap(),
    );
    // The header of the terminal form, which the stop signals are in place before.
    wait_for_line(&lines_of(held), "hawse server");
    stops_on_sighup(&mut server);
}

#[test]
fn a_server_on_a_terminal_shows_a_client_that_connects() {
    let dir = tempfile::tempdir().unwrap();
    let server_key = keygen(&dir.path().join("server.key"));
    let client_key = keygen(&dir.path().join("client.key"));
    let listen = free_listen_port();
    let server_config = dir.path().join("server.toml");
    fs::write(
        &server_config,
        format!("listen = \"127.0.0.1:{listen}\"\n\n[clients.laptop]\nkey = \"{client_key}\"\n"),
    )
    .unwrap();
    let client_config = dir.path().join("client.toml");
    fs::write(
        &client_config,
        format!("server = \"127.0.0.1:{listen}\"\nserver_key = \"{server_key}\"\n"),
    )
    .unwrap();
    let (held, given) = pty();
    let _server = Proc(
        hawse()
            .args(["server", "--config"])
            .arg(&server_config)
            .stdin(given.try_clone().unwrap())
            .stderr(given)
            .spawn()
            .unwrap(),
    );
    let lines = lines_of(held);
    wait_for_line(&lines, "hawse server");
    let _client = Proc(
        hawse()
            .args(["client", "--config"])
            .arg(&client_config)
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let row = wait_for_line(&lines, "connected from");
    assert!(row.contains("laptop"), "{row}");
}

/// A pty opened as `pty` gives no size, so this also runs the panel on a terminal that does
/// not say how wide it is.
#[test]
fn a_client_on_a_terminal_draws_its_panel() {
    let dir = tempfile::tempdir().unwrap();
    let server_key = keygen(&dir.path().join("server.key"));
    let client_key = keygen(&dir.path().join("client.key"));
    let listen = free_listen_port();
    let server_config = dir.path().join("server.toml");
    fs::write(
        &server_config,
        format!("listen = \"127.0.0.1:{listen}\"\n\n[clients.laptop]\nkey = \"{client_key}\"\n"),
    )
    .unwrap();
    let client_config = dir.path().join("client.toml");
    fs::write(
        &client_config,
        // A service, so a row follows the header and ends its line.
        format!("server = \"127.0.0.1:{listen}\"\nserver_key = \"{server_key}\"\n\n[expose.web]\nlocal = \"127.0.0.1:3000\"\n"),
    )
    .unwrap();
    let _server = Proc(
        hawse()
            .args(["server", "--config"])
            .arg(&server_config)
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let (held, given) = pty();
    let _client = Proc(
        hawse()
            .args(["client", "--config"])
            .arg(&client_config)
            .stdin(given.try_clone().unwrap())
            .stderr(given)
            .spawn()
            .unwrap(),
    );
    let header = wait_for_line(&lines_of(held), "up <1 min");
    assert!(header.contains("hawse client"), "{header}");
}

/// A first run has no config directory yet, so nothing can be watched, and on a terminal no
/// SIGHUP reloads either. The server waits on neither and runs.
#[test]
fn a_server_on_a_terminal_runs_with_nothing_to_reload_it() {
    let dir = tempfile::tempdir().unwrap();
    let (held, given) = pty();
    let mut server = Proc(
        hawse()
            .args(["server", "--listen"])
            .arg(format!("127.0.0.1:{}", free_listen_port()))
            // Named, so the lookup cannot land on a config or a directory the host has.
            .arg("--config")
            .arg(dir.path().join("missing").join("server.toml"))
            .stdin(given.try_clone().unwrap())
            .stderr(given)
            .spawn()
            .unwrap(),
    );
    let lines = lines_of(held);
    wait_for_line(&lines, "cannot watch the config's directory");
    wait_for_line(&lines, "hawse join");
    // Long enough for the wait on a reload to have started, which is where it went wrong.
    std::thread::sleep(Duration::from_millis(500));
    assert!(server.0.try_wait().unwrap().is_none(), "stopped by itself");
    stops_on_sighup(&mut server);
}

/// `nohup` leaves stdin on the terminal and moves stderr off it, and a server run under it is
/// meant to outlive the terminal.
#[test]
fn a_server_whose_stderr_is_not_the_terminal_reloads_on_sighup() {
    let dir = tempfile::tempdir().unwrap();
    let (_held, given) = pty();
    let mut server = Proc(
        hawse()
            .args(["server", "--config"])
            .arg(server_config(dir.path()))
            .stdin(given)
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let lines = stderr_lines(&mut server.0);
    wait_for_line(&lines, "listening");
    hang_up(&server.0);
    wait_for_line(&lines, "config reloaded");
    assert!(server.0.try_wait().unwrap().is_none(), "stopped on SIGHUP");
}

fn scrape_metrics(port: u16, expected_line: &str) -> (String, String) {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let mut scrape = TcpStream::connect(("127.0.0.1", port)).unwrap();
        scrape
            .write_all(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .unwrap();
        let mut raw = String::new();
        scrape.read_to_string(&mut raw).unwrap();
        if raw.contains(expected_line) {
            let (head, body) = raw.split_once("\r\n\r\n").unwrap();
            return (head.to_owned(), body.to_owned());
        }
        assert!(Instant::now() < deadline, "metrics never settled:\n{raw}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn server_serves_prometheus_metrics_when_configured() {
    let dir = tempfile::tempdir().unwrap();
    let server_key = keygen(&dir.path().join("server.key"));
    let client_key = keygen(&dir.path().join("client.key"));
    let server_port = free_listen_port();
    let metrics_port = free_tcp_port();
    let public_port = free_public_port(Kind::Tcp);

    let echo = TcpListener::bind("127.0.0.1:0").unwrap();
    let echo_addr = echo.local_addr().unwrap();
    std::thread::spawn(move || {
        for socket in echo.incoming().flatten() {
            std::thread::spawn(move || {
                let mut reader = socket.try_clone().unwrap();
                let mut writer = socket;
                let _ = std::io::copy(&mut reader, &mut writer);
                let _ = writer.shutdown(std::net::Shutdown::Write);
            });
        }
    });

    let server_cfg = dir.path().join("server.toml");
    fs::write(
        &server_cfg,
        format!(
            "listen = \"127.0.0.1:{server_port}\"\n\
             key = \"server.key\"\n\
             \n\
             [metrics]\n\
             listen = \"127.0.0.1:{metrics_port}\"\n\
             \n\
             [clients.laptop]\n\
             key = \"{client_key}\"\n\
             ports = [\"{public_port}\"]\n"
        ),
    )
    .unwrap();

    let client_cfg = dir.path().join("client.toml");
    fs::write(
        &client_cfg,
        format!(
            "server = \"127.0.0.1:{server_port}\"\n\
             server_key = \"{server_key}\"\n\
             key = \"client.key\"\n\
             \n\
             [expose.echo]\n\
             local = \"{echo_addr}\"\n\
             port = {public_port}\n"
        ),
    )
    .unwrap();

    let mut server = Proc(
        hawse()
            .args(["server", "--config"])
            .arg(&server_cfg)
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    wait_for_line(&stderr_lines(&mut server.0), "serving prometheus metrics");

    let mut client = Proc(
        hawse()
            .args(["client", "--config"])
            .arg(&client_cfg)
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    wait_for_line(&stderr_lines(&mut client.0), &format!(":{public_port}"));

    let mut visitor = TcpStream::connect(("127.0.0.1", public_port)).unwrap();
    let payload = [b'm'; 32];
    visitor.write_all(&payload).unwrap();
    visitor.shutdown(std::net::Shutdown::Write).unwrap();
    let mut got = Vec::new();
    visitor.read_to_end(&mut got).unwrap();
    assert_eq!(got, payload);
    drop(visitor);

    let (head, body) = scrape_metrics(
        metrics_port,
        "hawse_service_connections_open{client=\"laptop\",service=\"echo\",protocol=\"tcp\"} 0\n",
    );
    assert!(head.starts_with("HTTP/1.1 200 OK\r\n"), "{head}");
    assert!(
        head.contains("Content-Type: text/plain; version=0.0.4; charset=utf-8\r\n"),
        "{head}"
    );
    for expected in [
        "hawse_build_info{version=",
        "hawse_client_connected{client=\"laptop\"} 1\n",
        "hawse_service_bytes_total{client=\"laptop\",service=\"echo\",protocol=\"tcp\",direction=\"in\"} 32\n",
        "hawse_service_bytes_total{client=\"laptop\",service=\"echo\",protocol=\"tcp\",direction=\"out\"} 32\n",
        "hawse_service_connections_total{client=\"laptop\",service=\"echo\",protocol=\"tcp\"} 1\n",
    ] {
        assert!(body.contains(expected), "missing `{expected}` in:\n{body}");
    }
}

#[test]
fn server_fails_to_start_when_metrics_port_is_taken() {
    let dir = tempfile::tempdir().unwrap();
    let held = TcpListener::bind("127.0.0.1:0").unwrap();
    let held_addr = held.local_addr().unwrap();
    let listen_port = free_listen_port();

    let out = hawse()
        .args(["server", "--config"])
        .arg(dir.path().join("missing.toml"))
        .args(["--listen", &format!("127.0.0.1:{listen_port}")])
        .args(["--metrics", &held_addr.to_string()])
        .stderr(Stdio::piped())
        .output()
        .unwrap();

    assert!(!out.status.success(), "server started despite taken port");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("cannot bind the metrics endpoint"),
        "{stderr}"
    );
}

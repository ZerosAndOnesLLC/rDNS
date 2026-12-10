use crate::auth::{AuthEngine, ZoneCatalog};
use crate::cache::CacheStore;
use crate::config::{AuthSource, Config, ServerMode};
use crate::dnssec::DnssecValidator;
use crate::listener;
use crate::resolver::Resolver;
use crate::rpz::RpzEngine;
use crate::security::acl::RecursionAcl;
use crate::security::rate_limit::RateLimiter;
use std::net::SocketAddr;
use std::time::Duration;
use tokio::signal;
use tracing::info;

/// Sources allowed to recurse when `security.allow_recursion` is unset.
const DEFAULT_ALLOW_RECURSION: &[&str] = &["127.0.0.0/8", "::1/128"];

/// Build the recursion ACL. No `allow_recursion` means loopback only, never
/// open: an open resolver must be asked for explicitly (0.0.0.0/0, ::/0).
/// Every entry must parse (see [`RecursionAcl::parse`]).
pub(crate) fn recursion_acl(allow_recursion: &[String]) -> anyhow::Result<RecursionAcl> {
    if allow_recursion.is_empty() {
        let loopback: Vec<String> = DEFAULT_ALLOW_RECURSION
            .iter()
            .map(|s| s.to_string())
            .collect();
        RecursionAcl::parse(&loopback)
    } else {
        RecursionAcl::parse(allow_recursion)
    }
}

/// Run the server as the `rdns` daemon: until SIGINT / SIGTERM, with the
/// SIGHUP RPZ reload, PID file, privilege drop and sandbox.
pub async fn run(cfg: Config) -> anyhow::Result<()> {
    serve_until(cfg, Hardening::Daemon, shutdown_signal()).await
}

/// Process-wide steps [`serve_until`] takes around the listeners.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Hardening {
    /// The `rdns` daemon: SIGHUP handler, PID file, privilege drop, sandbox.
    Daemon,
    /// Inside another process (tests): none of those, which would outlive
    /// the server and change the whole process (signal dispositions,
    /// uid/gid, Capsicum / seccomp).
    #[cfg(test)]
    InProcess,
}

/// Start every listener and service from `cfg`, then serve until
/// `shutdown` completes.
pub(crate) async fn serve_until(
    cfg: Config,
    hardening: Hardening,
    shutdown: impl std::future::Future<Output = ()>,
) -> anyhow::Result<()> {
    let daemon = hardening == Hardening::Daemon;
    // Install EDNS runtime before any listener or resolver starts — they
    // read it lazily and the first read wins forever.
    crate::protocol::edns::install_runtime(crate::protocol::edns::EdnsRuntime::from_config(
        cfg.edns.udp_payload_size,
    ));

    // Initialize cache
    let cache = CacheStore::with_limits(
        cfg.cache.max_entries,
        cfg.cache.max_bytes,
        cfg.cache.min_ttl,
        cfg.cache.max_ttl,
        cfg.cache.negative_ttl,
    );
    if cfg.cache.serve_stale {
        cache.set_stale_window(cfg.cache.stale_max_ttl);
        info!(
            stale_max_ttl = cfg.cache.stale_max_ttl,
            stale_answer_ttl = cfg.cache.stale_answer_ttl,
            "Serve-stale enabled (RFC 8767)"
        );
    }

    // Spawn cache expiry background task (sweep every 60s)
    let _expiry_handle = cache.clone().spawn_expiry_task(Duration::from_secs(60));

    // Parse forwarder addresses
    let forwarders: Vec<SocketAddr> = cfg
        .resolver
        .forwarders
        .iter()
        .filter_map(|s| {
            if s.contains(':') {
                s.parse().ok()
            } else {
                format!("{}:53", s).parse().ok()
            }
        })
        .collect();

    // Create DNSSEC validator
    let dnssec_validator = DnssecValidator::with_settings(
        crate::dnssec::validator::ValidatorSettings::from_config(&cfg.resolver)?,
    );
    if dnssec_validator.is_enabled() {
        dnssec_validator.warn_if_clock_wrong();
    }

    // Resolver uses the cache's stale-answer TTL regardless of whether
    // serve-stale is on — if the cache has no stale entries, the resolver
    // never reaches the stale-response builder.
    let stale_answer_ttl = cfg.cache.stale_answer_ttl;

    // Create resolver (used in resolver and both modes)
    let resolver = match cfg.server.mode {
        ServerMode::Resolver | ServerMode::Both => {
            if cfg.resolver.forward_zones.is_empty() {
                Some(Resolver::new(
                    cache.clone(),
                    forwarders,
                    cfg.resolver.max_recursion_depth,
                    dnssec_validator,
                    cfg.resolver.qname_minimization,
                    stale_answer_ttl,
                ))
            } else {
                Some(Resolver::with_forward_zones(
                    cache.clone(),
                    forwarders,
                    cfg.resolver.max_recursion_depth,
                    dnssec_validator,
                    cfg.resolver.qname_minimization,
                    stale_answer_ttl,
                    &cfg.resolver.forward_zones,
                ))
            }
        }
        ServerMode::Authoritative => None,
    };

    // DNS64 (RFC 6147): enable AAAA synthesis when configured. An invalid
    // prefix logs an error and leaves DNS64 off rather than failing boot —
    // the resolver still answers, just without synthesis.
    let resolver = match (resolver, cfg.resolver.dns64) {
        (Some(r), true) => match parse_dns64_prefix(&cfg.resolver.dns64_prefix) {
            Some(prefix) => Some(r.with_dns64(prefix)),
            None => {
                tracing::error!(
                    prefix = %cfg.resolver.dns64_prefix,
                    "invalid dns64_prefix (expected an IPv6 address or addr/96); DNS64 disabled"
                );
                Some(r)
            }
        },
        (r, _) => r,
    };

    // Create authoritative engine (used in authoritative and both modes)
    let auth_engine = match cfg.server.mode {
        ServerMode::Authoritative | ServerMode::Both => {
            let catalog = ZoneCatalog::new();

            match cfg.authoritative.source {
                AuthSource::ZoneFiles => {
                    let count = catalog.load_directory(&cfg.authoritative.directory)?;
                    info!(zones = count, "Loaded zone files");
                }
                AuthSource::Database => {
                    if let Some(ref db_cfg) = cfg.authoritative.database {
                        info!(connection = %db_cfg.connection, "Database backend configured (enable 'postgres' feature to use)");
                    }
                }
                AuthSource::None => {}
            }

            Some(AuthEngine::new(catalog))
        }
        ServerMode::Resolver => None,
    };

    // Create RPZ engine, attach event sink for live block streaming, then load
    // policy zones from config.
    let rpz_engine = RpzEngine::new();
    let block_events = crate::rpz::BlockEvents::new();
    rpz_engine.set_event_sink(block_events.clone());
    for zone_cfg in &cfg.rpz.zones {
        let zone_name = crate::protocol::name::DnsName::from_str(&zone_cfg.name)
            .unwrap_or_else(|_| crate::protocol::name::DnsName::root());
        match rpz_engine.load_zone_file(&zone_cfg.file, &zone_name) {
            Ok(count) => info!(zone = %zone_cfg.name, rules = count, "RPZ zone loaded"),
            Err(e) => tracing::error!(zone = %zone_cfg.name, error = %e, "Failed to load RPZ zone"),
        }
    }
    let rpz_engine_arc = std::sync::Arc::new(rpz_engine.clone());

    // Create rate limiter
    let rate_limiter = RateLimiter::new(cfg.security.rate_limit);
    if cfg.security.rate_limit > 0 {
        info!(
            rate_limit = cfg.security.rate_limit,
            "Per-source rate limiting enforced"
        );
    }

    let acl = recursion_acl(&cfg.security.allow_recursion)?;
    // The ACL only matters when there is a resolver to recurse with.
    if resolver.is_some() {
        if cfg.security.allow_recursion.is_empty() {
            info!(
                "No allow_recursion configured — recursion limited to loopback; set security.allow_recursion to serve other clients"
            );
        } else {
            info!(
                entries = cfg.security.allow_recursion.len(),
                "Recursion ACL enforced"
            );
        }
    }

    let mut handles = Vec::new();

    // Start UDP listeners
    for addr in &cfg.listeners.udp {
        let addr = *addr;
        let resolver = resolver.clone();
        let cache = cache.clone();
        let auth = auth_engine.clone();
        let rpz = rpz_engine.clone();
        let rl = rate_limiter.clone();
        let acl = acl.clone();
        handles.push(tokio::spawn(async move {
            if let Err(e) = listener::udp::serve(addr, cache, resolver, auth, rpz, rl, acl).await {
                tracing::error!(%addr, error = %e, "UDP listener failed");
            }
        }));
        info!(%addr, "UDP listener started");
    }

    // Start TCP listeners
    for addr in &cfg.listeners.tcp {
        let addr = *addr;
        let ctx = listener::StreamContext {
            cache: cache.clone(),
            resolver: resolver.clone(),
            auth: auth_engine.clone(),
            rpz: rpz_engine.clone(),
            rate_limiter: rate_limiter.clone(),
            acl: acl.clone(),
        };
        handles.push(tokio::spawn(async move {
            if let Err(e) = listener::tcp::serve(addr, ctx).await {
                tracing::error!(%addr, error = %e, "TCP listener failed");
            }
        }));
        info!(%addr, "TCP listener started");
    }

    // Start TLS listeners (DNS-over-TLS)
    if let Some(ref tls_cfg) = cfg.listeners.tls {
        let acceptor = listener::tls::build_tls_acceptor(&tls_cfg.cert, &tls_cfg.key)?;
        for addr in &tls_cfg.addresses {
            let addr = *addr;
            let acceptor = acceptor.clone();
            let ctx = listener::StreamContext {
                cache: cache.clone(),
                resolver: resolver.clone(),
                auth: auth_engine.clone(),
                rpz: rpz_engine.clone(),
                rate_limiter: rate_limiter.clone(),
                acl: acl.clone(),
            };
            handles.push(tokio::spawn(async move {
                if let Err(e) = listener::tls::serve(addr, acceptor, ctx).await {
                    tracing::error!(%addr, error = %e, "DoT listener failed");
                }
            }));
            info!(%addr, "DNS-over-TLS listener started");
        }
    }

    // Start control socket (with RPZ + block events for stats-json / watch /
    // tail-blocks / top-blocked / reload-rpz commands).
    {
        let mut control = crate::control::ControlServer::new(cache.clone())
            .with_rpz(rpz_engine_arc.clone())
            .with_events(block_events.clone());
        if let Some(r) = &resolver {
            control = control.with_resolver(r.clone());
        }
        let socket_path = cfg.control.socket.clone();
        handles.push(tokio::spawn(async move {
            if let Err(e) = control.serve(&socket_path).await {
                tracing::error!(error = %e, "Control socket failed");
            }
        }));
        info!(path = %cfg.control.socket.display(), "Control socket started");
    }

    // SIGHUP handler: rebuild RPZ state from disk without restarting.
    #[cfg(unix)]
    if daemon {
        use tokio::signal::unix::{SignalKind, signal};
        let rpz_for_sighup = rpz_engine_arc.clone();
        if let Ok(mut hup) = signal(SignalKind::hangup()) {
            handles.push(tokio::spawn(async move {
                while hup.recv().await.is_some() {
                    match rpz_for_sighup.reload_all() {
                        Ok(n) => info!(rules = n, "SIGHUP: RPZ reloaded"),
                        Err(e) => tracing::error!(error = %e, "SIGHUP: RPZ reload failed"),
                    }
                }
            }));
        }
    }

    // Start Prometheus metrics endpoint
    if cfg.metrics.enabled {
        let addr = cfg.metrics.address;
        let cache = cache.clone();
        let resolver = resolver.clone();
        handles.push(tokio::spawn(async move {
            if let Err(e) = crate::metrics::serve(addr, cache, resolver).await {
                tracing::error!(%addr, error = %e, "Metrics endpoint failed");
            }
        }));
        info!(addr = %cfg.metrics.address, "Prometheus metrics endpoint started");
    }

    if daemon {
        // Write PID file
        crate::security::privilege::write_pidfile(&cfg.server.pidfile)?;

        // Drop privileges after all ports are bound
        // When running as root, failure is fatal to avoid running the server with full privileges
        if let Err(e) =
            crate::security::privilege::drop_privileges(&cfg.server.user, &cfg.server.group)
        {
            #[cfg(unix)]
            if nix::unistd::Uid::effective().is_root() {
                anyhow::bail!("Running as root but failed to drop privileges: {}", e);
            }
            tracing::warn!(error = %e, "Could not drop privileges (not running as root)");
        }

        // Enter platform sandbox — fatal when explicitly enabled
        if cfg.security.sandbox {
            crate::security::sandbox::enter_sandbox()?;
        }
    }

    info!("rDNS ready");

    shutdown.await;
    info!("Shutting down");

    if daemon {
        crate::security::privilege::remove_pidfile(&cfg.server.pidfile);
    }

    for handle in handles {
        handle.abort();
    }

    Ok(())
}

async fn shutdown_signal() {
    let ctrl_c = signal::ctrl_c();
    #[cfg(unix)]
    let mut sigterm = signal::unix::signal(signal::unix::SignalKind::terminate())
        .expect("failed to install SIGTERM handler");

    #[cfg(unix)]
    tokio::select! {
        _ = ctrl_c => {},
        _ = sigterm.recv() => {},
    }

    #[cfg(not(unix))]
    ctrl_c.await.ok();
}

/// Parse a `dns64_prefix` config value: a bare IPv6 address or `addr/96`.
/// Only /96 is supported (RFC 6052 well-known-prefix layout).
fn parse_dns64_prefix(s: &str) -> Option<std::net::Ipv6Addr> {
    let (addr, len) = match s.split_once('/') {
        Some((a, l)) => (a, l),
        None => (s, "96"),
    };
    if len.trim() != "96" {
        return None;
    }
    addr.trim().parse().ok()
}

#[cfg(test)]
mod dns64_config_tests {
    use super::parse_dns64_prefix;

    #[test]
    fn parses_valid_prefixes_and_rejects_others() {
        assert_eq!(
            parse_dns64_prefix("64:ff9b::/96"),
            Some("64:ff9b::".parse().unwrap())
        );
        assert_eq!(
            parse_dns64_prefix("2001:db8:2::1"),
            Some("2001:db8:2::1".parse().unwrap())
        );
        assert_eq!(parse_dns64_prefix("64:ff9b::/64"), None);
        assert_eq!(parse_dns64_prefix("not-an-ip"), None);
        assert_eq!(parse_dns64_prefix("10.0.0.1/96"), None);
    }
}

#[cfg(test)]
mod recursion_acl_tests {
    use super::recursion_acl;
    use std::net::IpAddr;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    /// GHSA-7x96-93m8-j7wp: an unset allow_recursion must not be an open
    /// resolver.
    #[test]
    fn unset_allow_recursion_is_loopback_only() {
        let acl = recursion_acl(&[]).unwrap();
        assert!(acl.is_allowed(ip("127.0.0.1")));
        assert!(acl.is_allowed(ip("::1")));
        assert!(acl.is_allowed(ip("::ffff:127.0.0.1")));
        assert!(!acl.is_allowed(ip("8.8.8.8")));
        assert!(!acl.is_allowed(ip("192.168.1.10")));
        assert!(!acl.is_allowed(ip("2001:db8::1")));
    }

    #[test]
    fn explicit_open_acl_still_works() {
        let acl = recursion_acl(&["0.0.0.0/0".to_string(), "::/0".to_string()]).unwrap();
        assert!(acl.is_allowed(ip("8.8.8.8")));
        assert!(acl.is_allowed(ip("2001:db8::1")));
    }

    #[test]
    fn configured_acl_replaces_the_default() {
        let acl = recursion_acl(&["10.0.0.0/8".to_string()]).unwrap();
        assert!(acl.is_allowed(ip("10.1.2.3")));
        assert!(!acl.is_allowed(ip("127.0.0.1")));
    }
}

#[cfg(test)]
mod run_acl_tests {
    use crate::protocol::message::Message;
    use crate::protocol::name::DnsName;
    use crate::protocol::rcode::Rcode;
    use crate::protocol::record::RecordType;
    use crate::resolver::transport::{QueryFlags, build_query};
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn query(id: u16) -> Vec<u8> {
        build_query(
            id,
            &DnsName::from_str("www.example.test").unwrap(),
            RecordType::A,
            QueryFlags {
                rd: true,
                dnssec_ok: false,
                cd: false,
            },
        )
        .encode()
    }

    /// A temp directory removed when the test ends, pass or fail.
    struct TempDir(std::path::PathBuf);
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// A port free on 127.0.0.1 for both UDP and TCP right now.
    fn free_udp_tcp_port() -> u16 {
        for _ in 0..100 {
            let udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            let port = udp.local_addr().unwrap().port();
            if std::net::TcpListener::bind(("127.0.0.1", port)).is_ok() {
                return port;
            }
        }
        panic!("no port free for both UDP and TCP");
    }

    /// GHSA-7x96-93m8-j7wp: the server as started from the config builds
    /// its recursion ACL from it and applies it on UDP and TCP — a loopback
    /// client is REFUSED when the ACL lists only 10.0.0.0/8. Runs the real
    /// startup path in-process, without the daemon-only steps (signal
    /// handlers, privilege drop, sandbox, PID file).
    #[tokio::test]
    async fn run_applies_configured_acl() {
        let dir = TempDir(std::env::temp_dir().join(format!(
            "rdns-run-acl-{}-{}",
            std::process::id(),
            line!()
        )));
        std::fs::create_dir_all(&dir.0).unwrap();
        // A forwarder that never answers: nothing may need it.
        let blackhole = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let port = free_udp_tcp_port();
        let toml = format!(
            r#"
[server]
mode = "resolver"
[listeners]
udp = ["127.0.0.1:{port}"]
tcp = ["127.0.0.1:{port}"]
[resolver]
forwarders = ["{fwd}"]
[control]
socket = "{dir}/control.sock"
[security]
rate_limit = 0
allow_recursion = ["10.0.0.0/8"]
"#,
            dir = dir.0.display(),
            fwd = blackhole.local_addr().unwrap(),
        );
        let cfg = crate::config::Config::parse(&toml).unwrap();
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let server = tokio::spawn(super::serve_until(
            cfg,
            super::Hardening::InProcess,
            async move {
                let _ = stopped.await;
            },
        ));

        // UDP, retried until the listener is up.
        let client = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut udp_reply = None;
        for _ in 0..50 {
            client
                .send_to(&query(1), ("127.0.0.1", port))
                .await
                .unwrap();
            let mut buf = [0u8; 512];
            if let Ok(Ok((n, from))) =
                tokio::time::timeout(Duration::from_millis(100), client.recv_from(&mut buf)).await
            {
                assert_eq!(from.port(), port, "reply from our listener");
                udp_reply = Some(Message::decode(&buf[..n]).unwrap());
                break;
            }
        }
        let m = udp_reply.expect("UDP listener answered");
        assert_eq!(m.header.id, 1);
        assert_eq!(m.header.rcode, Rcode::Refused, "UDP");

        // TCP.
        let mut stream = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .unwrap();
        let q = query(2);
        let mut framed = (q.len() as u16).to_be_bytes().to_vec();
        framed.extend_from_slice(&q);
        stream.write_all(&framed).await.unwrap();
        let len = tokio::time::timeout(Duration::from_secs(5), stream.read_u16())
            .await
            .unwrap()
            .unwrap() as usize;
        let mut buf = vec![0u8; len];
        stream.read_exact(&mut buf).await.unwrap();
        let m = Message::decode(&buf).unwrap();
        assert_eq!(m.header.id, 2);
        assert_eq!(m.header.rcode, Rcode::Refused, "TCP");

        // Clean shutdown through the same path the daemon uses.
        stop.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(5), server)
            .await
            .expect("server stopped")
            .unwrap()
            .unwrap();
    }
}

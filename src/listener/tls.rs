use super::StreamContext;
use super::stream_context::{
    ConnectionTracker, MAX_CONNECTIONS_PER_SOURCE, StreamConfig, serve_connection,
};
use rustls::ServerConfig;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use tokio_rustls::TlsAcceptor;

/// Maximum concurrent DoT connections.
const MAX_DOT_CONNECTIONS: usize = 2048;

/// Server-side TLS session cache size (stateful resumption).
const TLS_SESSION_CACHE_SIZE: usize = 64 * 1024;

/// Timeout for TLS handshake completion.
const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);

/// Idle timeout for DoT connections waiting for the next query.
const DOT_IDLE_TIMEOUT: Duration = Duration::from_secs(10);

/// Timeout for reading a single DNS query payload.
const DOT_READ_TIMEOUT: Duration = Duration::from_secs(5);

/// Timeout for writing a response back to the client.
const DOT_WRITE_TIMEOUT: Duration = Duration::from_secs(5);

/// Timeout for overall query resolution.
const DOT_QUERY_TIMEOUT: Duration = Duration::from_secs(30);

/// Load TLS certificate and key, returning a configured TlsAcceptor.
pub fn build_tls_acceptor(cert_path: &Path, key_path: &Path) -> anyhow::Result<TlsAcceptor> {
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};

    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(cert_path)
        .map_err(|e| anyhow::anyhow!("Failed to read cert {}: {}", cert_path.display(), e))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| anyhow::anyhow!("Failed to parse cert {}: {}", cert_path.display(), e))?;

    if certs.is_empty() {
        anyhow::bail!("No certificates found in {}", cert_path.display());
    }

    let key = PrivateKeyDer::from_pem_file(key_path)
        .map_err(|e| anyhow::anyhow!("Failed to read key {}: {}", key_path.display(), e))?;

    // Pin the aws-lc-rs provider explicitly rather than relying on the
    // process default, so the acceptor never depends on which rustls
    // providers happen to be compiled in. aws-lc-rs is also the provider
    // that offers the X25519MLKEM768 post-quantum hybrid key exchange.
    let mut config = ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()?
    .with_no_client_auth()
    .with_single_cert(certs, key)?;
    enable_resumption(&mut config)?;

    Ok(TlsAcceptor::from(Arc::new(config)))
}

/// Session resumption: DoT clients reconnect often (idle timeout), and a
/// resumed handshake skips the certificate signature. Stateless tickets
/// (keys rotated by rustls every 6 h), plus a far larger stateful cache
/// than rustls's 256-entry default.
fn enable_resumption(config: &mut ServerConfig) -> anyhow::Result<()> {
    config.ticketer = rustls::crypto::aws_lc_rs::Ticketer::new()?;
    config.session_storage = rustls::server::ServerSessionMemoryCache::new(TLS_SESSION_CACHE_SIZE);
    Ok(())
}

/// Serve DNS-over-TLS (RFC 7858) on the given address.
pub async fn serve(
    addr: SocketAddr,
    acceptor: TlsAcceptor,
    ctx: StreamContext,
) -> anyhow::Result<()> {
    let listener = TcpListener::bind(addr).await?;
    tracing::info!(%addr, max_connections = MAX_DOT_CONNECTIONS, per_source = MAX_CONNECTIONS_PER_SOURCE, "DNS-over-TLS listener bound");
    serve_listener(listener, acceptor, Arc::new(ctx)).await
}

async fn serve_listener(
    listener: TcpListener,
    acceptor: TlsAcceptor,
    ctx: Arc<StreamContext>,
) -> anyhow::Result<()> {
    let addr = listener.local_addr()?;
    let semaphore = Arc::new(Semaphore::new(MAX_DOT_CONNECTIONS));
    let per_source = ConnectionTracker::new(MAX_CONNECTIONS_PER_SOURCE);

    loop {
        let (stream, src) = match listener.accept().await {
            Ok(pair) => pair,
            Err(e) if super::is_resource_exhaustion(&e) => {
                tracing::warn!(%addr, error = %e, "DoT accept() failed: resource exhaustion (EMFILE/ENFILE); backing off");
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }
            Err(e) if super::is_transient_accept_error(&e) => {
                // Peer aborted before accept(); kernel discards the queued
                // sockaddr, so source IP is unrecoverable here. Use tcpdump
                // on the listening interface if you need to identify the client.
                tracing::debug!(%addr, error = %e, "DoT accept() aborted before peer address available (peer RST mid-handshake)");
                continue;
            }
            Err(e) => return Err(e.into()),
        };
        tracing::debug!(%src, "DoT connection accepted");
        if !ctx.rate_limiter.check(src.ip()) {
            drop(stream);
            continue;
        }

        let permit = match semaphore.clone().try_acquire_owned() {
            Ok(permit) => permit,
            Err(_) => {
                tracing::debug!(%src, "DoT connection rejected: at capacity");
                drop(stream);
                continue;
            }
        };
        let Some(source_slot) = per_source.try_acquire(src.ip()) else {
            tracing::debug!(%src, "DoT connection rejected: per-source connection cap");
            drop(stream);
            continue;
        };

        // Each batch of responses is one write (one TLS record); don't let
        // Nagle hold it back.
        if let Err(e) = stream.set_nodelay(true) {
            tracing::debug!(%src, error = %e, "TCP_NODELAY failed");
        }

        let acceptor = acceptor.clone();
        let ctx = ctx.clone();

        tokio::spawn(async move {
            let _permit = permit; // held until task completes
            let _source_slot = source_slot;

            // Timeout the TLS handshake
            let tls_stream =
                match tokio::time::timeout(TLS_HANDSHAKE_TIMEOUT, acceptor.accept(stream)).await {
                    Ok(Ok(s)) => s,
                    Ok(Err(e)) => {
                        tracing::debug!(%src, error = %e, "TLS handshake failed");
                        return;
                    }
                    Err(_) => {
                        tracing::debug!(%src, "TLS handshake timed out");
                        return;
                    }
                };

            let (rd, wr) = tokio::io::split(tls_stream);
            let cfg = StreamConfig {
                transport: "tls",
                idle_timeout: DOT_IDLE_TIMEOUT,
                read_timeout: DOT_READ_TIMEOUT,
                write_timeout: DOT_WRITE_TIMEOUT,
                query_timeout: super::effective_query_timeout(DOT_QUERY_TIMEOUT),
            };
            if let Err(e) = serve_connection(rd, wr, ctx, src, &cfg).await {
                tracing::debug!(%src, error = %e, "DoT connection error");
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::listener::tcp::tests::{context, frame};
    use crate::protocol::message::Message;
    use crate::protocol::rcode::Rcode;
    use crate::security::acl::RecursionAcl;
    use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
    use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
    use rustls::server::AlwaysResolvesServerRawPublicKeys;
    use rustls::sign::CertifiedKey;
    use rustls::{ClientConfig, DigitallySignedStruct, SignatureScheme};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;
    use tokio_rustls::TlsConnector;
    use tokio_rustls::client::TlsStream;

    #[test]
    fn resumption_is_enabled() {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut config = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(rustls::server::ResolvesServerCertUsingSni::new()));
        assert!(!config.ticketer.enabled());
        enable_resumption(&mut config).unwrap();
        assert!(config.ticketer.enabled());
        assert!(config.session_storage.can_cache());
    }

    /// Accepts any server key: the test server's is made up on the spot.
    #[derive(Debug)]
    struct AnyServerKey;

    impl ServerCertVerifier for AnyServerKey {
        fn verify_server_cert(
            &self,
            _: &CertificateDer<'_>,
            _: &[CertificateDer<'_>],
            _: &ServerName<'_>,
            _: &[u8],
            _: UnixTime,
        ) -> Result<ServerCertVerified, rustls::Error> {
            Ok(ServerCertVerified::assertion())
        }
        fn verify_tls12_signature(
            &self,
            _: &[u8],
            _: &CertificateDer<'_>,
            _: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            Err(rustls::Error::General("TLS 1.3 only".into()))
        }
        fn verify_tls13_signature(
            &self,
            _: &[u8],
            _: &CertificateDer<'_>,
            _: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            Ok(HandshakeSignatureValid::assertion())
        }
        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            vec![SignatureScheme::ED25519]
        }
        fn requires_raw_public_keys(&self) -> bool {
            true
        }
    }

    /// A DoT server on loopback and a client connected to it. The server
    /// presents a fresh raw public key (RFC 7250), so no certificate or
    /// private key has to be checked in.
    async fn connect() -> (TlsStream<TcpStream>, std::net::UdpSocket) {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let pair = aws_lc_rs::signature::Ed25519KeyPair::generate().unwrap();
        let pkcs8 = pair.to_pkcs8().unwrap();
        let key = rustls::crypto::aws_lc_rs::sign::any_eddsa_type(&pkcs8.as_ref().into()).unwrap();
        let public = key.public_key().unwrap();
        let certified = CertifiedKey::new(vec![CertificateDer::from(public.to_vec())], key);
        let server = ServerConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(AlwaysResolvesServerRawPublicKeys::new(Arc::new(
                certified,
            ))));
        let (ctx, blackhole) = context(RecursionAcl::allow_all());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(serve_listener(
            listener,
            TlsAcceptor::from(Arc::new(server)),
            ctx,
        ));

        let client = ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AnyServerKey))
            .with_no_client_auth();
        let tcp = TcpStream::connect(addr).await.unwrap();
        let tls = TlsConnector::from(Arc::new(client))
            .connect(ServerName::try_from("localhost").unwrap(), tcp)
            .await
            .unwrap();
        (tls, blackhole)
    }

    /// #119 and #121 over DoT: NOTIMP keeps the connection, a response
    /// message ends it without a reply.
    #[tokio::test]
    async fn only_queries_are_answered() {
        let (mut tls, _blackhole) = connect().await;
        let mut notify = frame(1, "fast.test");
        notify[4] |= 4 << 3;
        let mut response = frame(3, "fast.test");
        response[4] |= 0x80; // QR
        for (msg, rcode, answers) in [
            (notify, Rcode::NotImp, 0),
            (frame(2, "fast.test"), Rcode::NoError, 1),
        ] {
            tls.write_all(&msg).await.unwrap();
            let m = tokio::time::timeout(Duration::from_secs(2), async {
                let mut buf = vec![0u8; tls.read_u16().await.unwrap().into()];
                tls.read_exact(&mut buf).await.unwrap();
                Message::decode(&buf).unwrap()
            })
            .await
            .unwrap();
            assert_eq!((m.header.rcode, m.answers.len()), (rcode, answers));
        }
        tls.write_all(&response).await.unwrap();
        let mut rest = Vec::new();
        tokio::time::timeout(Duration::from_secs(2), tls.read_to_end(&mut rest))
            .await
            .expect("closed promptly")
            .expect("closed with close_notify");
        assert!(rest.is_empty());
    }
}

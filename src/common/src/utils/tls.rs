//! TLS listeners share one configured server identity and never request client certificates.

use std::future::Future;

use anyhow::Context as _;
use axum::Router;
use axum_server::{tls_rustls::RustlsConfig, Handle};
use tokio::net::TcpListener;
use tonic::transport::{Identity, ServerTlsConfig};

use crate::config::TlsProperties;

pub struct TlsServer;

impl TlsServer {
    /// Selects one process-wide provider when Web3 enables both rustls backends.
    pub fn init_crypto() {
        let _ = rustls::crypto::ring::default_provider().install_default();
    }

    /// Serves HTTP over TLS and drains connections on shutdown.
    ///
    /// # Errors
    /// Returns an error for unreadable identities, invalid keys, or listener failures.
    pub async fn serve(
        listener: TcpListener,
        router: Router,
        config: &TlsProperties,
        shutdown: impl Future<Output = ()> + Send,
    ) -> anyhow::Result<()> {
        let identity =
            RustlsConfig::from_pem_file(&config.certificate_file, &config.private_key_file)
                .await
                .context("load HTTPS server identity")?;
        let handle = Handle::new();
        let server = axum_server::from_tcp_rustls(listener.into_std()?, identity)?
            .handle(handle.clone())
            .serve(router.into_make_service());
        tokio::pin!(server);
        tokio::select! {
            result = &mut server => result.context("serve HTTPS"),
            () = shutdown => {
                handle.graceful_shutdown(None);
                server.await.context("drain HTTPS connections")
            }
        }
    }

    /// Loads the same server identity for a TLS-protected gRPC listener.
    ///
    /// # Errors
    /// Returns an error when the certificate chain or private key cannot be read.
    pub fn grpc(config: &TlsProperties) -> anyhow::Result<ServerTlsConfig> {
        let certificate =
            std::fs::read(&config.certificate_file).context("read gRPC certificate")?;
        let key = std::fs::read(&config.private_key_file).context("read gRPC private key")?;
        Ok(ServerTlsConfig::new().identity(Identity::from_pem(certificate, key)))
    }
}

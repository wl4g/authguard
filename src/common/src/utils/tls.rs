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
        let certificate = super::key_material::material_bytes(
            &config.certificate_base64,
            &config.certificate_file,
        )?
        .context("HTTPS certificate is required")?;
        let key = super::key_material::material_bytes(
            &config.private_key_base64,
            &config.private_key_file,
        )?
        .context("HTTPS private key is required")?;
        let identity =
            RustlsConfig::from_pem(certificate, key).await.context("load HTTPS server identity")?;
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
        let certificate = super::key_material::material_bytes(
            &config.certificate_base64,
            &config.certificate_file,
        )?
        .context("gRPC certificate is required")?;
        let key = super::key_material::material_bytes(
            &config.private_key_base64,
            &config.private_key_file,
        )?
        .context("gRPC private key is required")?;
        Ok(ServerTlsConfig::new().identity(Identity::from_pem(certificate, key)))
    }
}

/// Adds an optional provider CA bundle while retaining public/system roots.
///
/// # Errors
/// Rejects unreadable or invalid certificate material.
pub fn client_trust(
    mut builder: reqwest::ClientBuilder,
    tls: Option<&crate::config::ClientTlsProperties>,
) -> anyhow::Result<reqwest::ClientBuilder> {
    if let Some(bytes) =
        tls.map(crate::config::ClientTlsProperties::cert_bytes).transpose()?.flatten()
    {
        let certificates = reqwest::Certificate::from_pem_bundle(&bytes)?;
        anyhow::ensure!(!certificates.is_empty(), "TLS trust bundle contains no certificates");
        for certificate in certificates {
            builder = builder.add_root_certificate(certificate);
        }
    }
    Ok(builder)
}

/// Builds explicit trust for TLS transports that supply their own connector.
///
/// # Errors
/// Rejects invalid or empty PEM trust bundles.
pub fn client_config(
    tls: Option<&crate::config::ClientTlsProperties>,
) -> anyhow::Result<Option<std::sync::Arc<rustls::ClientConfig>>> {
    use rustls::pki_types::pem::PemObject as _;
    let Some(bytes) =
        tls.map(crate::config::ClientTlsProperties::cert_bytes).transpose()?.flatten()
    else {
        return Ok(None);
    };
    let mut roots = rustls::RootCertStore::empty();
    for certificate in rustls::pki_types::CertificateDer::pem_slice_iter(&bytes) {
        roots.add(certificate?)?;
    }
    anyhow::ensure!(!roots.is_empty(), "TLS trust bundle contains no certificates");
    Ok(Some(std::sync::Arc::new(
        rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth(),
    )))
}

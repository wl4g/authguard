//! Process signals and graceful shutdown shared by both services.

use anyhow::anyhow;
use std::{future::Future, time::Duration};

/// Owns listeners and coordinates bounded graceful shutdown.
pub struct ServerSupervisor {
    servers: tokio::task::JoinSet<anyhow::Result<()>>,
    shutdown_tx: tokio::sync::watch::Sender<bool>,
    shutdown_timeout: Duration,
}

/// A shutdown subscription for one listener.
pub struct ServiceShutdown {
    receiver: tokio::sync::watch::Receiver<bool>,
}

struct ProcessShutdownSignal;

impl ServerSupervisor {
    /// Creates a supervisor with a deadline for draining listeners.
    #[must_use]
    pub fn new(shutdown_timeout: Duration) -> Self {
        let (shutdown_tx, _shutdown_rx) = tokio::sync::watch::channel(false);
        Self { servers: tokio::task::JoinSet::new(), shutdown_tx, shutdown_timeout }
    }

    /// Starts a listener task.
    pub fn spawn<F>(&mut self, server: F)
    where
        F: Future<Output = anyhow::Result<()>> + Send + 'static,
    {
        self.servers.spawn(server);
    }

    /// Subscribes one listener to the process shutdown signal.
    #[must_use]
    pub fn shutdown_signal(&self) -> ServiceShutdown {
        ServiceShutdown { receiver: self.shutdown_tx.subscribe() }
    }

    /// Waits for a process signal or a listener exit and drains all remaining listeners.
    ///
    /// # Errors
    ///
    /// Returns a listener error, an unexpected exit or a shutdown timeout.
    pub async fn run(mut self) -> anyhow::Result<()> {
        let first_error = tokio::select! {
            () = ProcessShutdownSignal::wait() => {
                tracing::info!("shutdown signal received");
                None
            },
            result = self.servers.join_next() => {
                Some(match result {
                    Some(Ok(Ok(()))) => anyhow!("server exited before shutdown signal"),
                    Some(Ok(Err(error))) => error,
                    Some(Err(error)) => anyhow!("server task failed: {error}"),
                    None => anyhow!("no server task was started"),
                })
            },
        };
        tracing::info!(
            server.graceful_shutdown_timeout_ms = self.shutdown_timeout.as_millis(),
            "coordinating Authguard service shutdown"
        );
        let _ = self.shutdown_tx.send(true);
        let graceful_shutdown = async {
            let mut error = first_error;
            while let Some(result) = self.servers.join_next().await {
                let result =
                    result.unwrap_or_else(|error| Err(anyhow!("server task failed: {error}")));
                if error.is_none() {
                    error = result.err();
                }
            }
            error
        };
        let Ok(server_error) = tokio::time::timeout(self.shutdown_timeout, graceful_shutdown).await
        else {
            self.servers.abort_all();
            tracing::error!(
                server.graceful_shutdown_timeout_ms = self.shutdown_timeout.as_millis(),
                "Authguard graceful shutdown timed out; remaining tasks were aborted"
            );
            return Err(anyhow!(
                "graceful shutdown exceeded {} seconds",
                self.shutdown_timeout.as_secs_f64()
            ));
        };
        server_error.map_or(Ok(()), Err)
    }
}

impl ServiceShutdown {
    /// Waits until shutdown begins.
    pub async fn wait(mut self) {
        let _ = self.receiver.wait_for(|requested| *requested).await;
    }
}

impl ProcessShutdownSignal {
    async fn wait() {
        let ctrl_c = async {
            if let Err(error) = tokio::signal::ctrl_c().await {
                tracing::error!(%error, "failed to install Ctrl+C handler");
            }
        };
        #[cfg(unix)]
        let terminate = async {
            match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
                Ok(mut signal) => {
                    let _ = signal.recv().await;
                }
                Err(error) => tracing::error!(%error, "failed to install SIGTERM handler"),
            }
        };
        #[cfg(not(unix))]
        let terminate = std::future::pending::<()>();

        tokio::select! {
            () = ctrl_c => {},
            () = terminate => {},
        }
    }
}

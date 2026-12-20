//! Unified `AuthGuard` executable.

mod console;

use std::path::PathBuf;

use anyhow::Context as _;
use authguard_common::config::{AppConfig, DEFAULT_CONFIG};
use clap::{Parser, Subcommand};

use crate::console::ConsoleOptions;

#[derive(Debug, Parser)]
#[command(
    name = "authguard",
    version,
    about = "Unified authentication, identity normalization, and authorization"
)]
struct Cli {
    #[arg(
        short,
        long,
        global = true,
        default_value = DEFAULT_CONFIG,
        value_name = "FILE"
    )]
    config: PathBuf,

    /// Read a literal KEY=VALUE credential bundle before loading the configuration.
    #[arg(short = 'E', long, global = true, value_name = "FILE")]
    env_file: Option<PathBuf>,

    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Run the OIDC server, credential verification, and identity federation.
    Authn,
    /// Run the Envoy `ext_authz`, workload scope, product API, and management listeners.
    Authz,
    /// Open the administrative console or execute one console command.
    Console(ConsoleOptions),
}

fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    if let Some(path) = cli.env_file {
        AppConfig::set_env_file(path)?;
    }

    match cli.command {
        Command::Authn => run_authn(&cli.config),
        Command::Authz => run_authz(&cli.config),
        Command::Console(options) => {
            let config = AppConfig::load(&cli.config)?;
            runtime(config.server.performance.worker_threads)?.block_on(options.run(&config))
        }
    }
}

fn run_authn(config_file: &std::path::Path) -> anyhow::Result<()> {
    let config = AppConfig::load_authn(config_file)?;
    runtime(config.server.performance.worker_threads)?
        .block_on(authguard_authn::server::AuthnServer::run())
}

fn run_authz(config_file: &std::path::Path) -> anyhow::Result<()> {
    let config = AppConfig::load(config_file)?;
    runtime(config.server.performance.worker_threads)?
        .block_on(authguard_authz::server::AuthzServer::run())
}

fn runtime(worker_threads: usize) -> anyhow::Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(worker_threads.max(1))
        .enable_all()
        .build()
        .context("build AuthGuard Tokio runtime")
}

#[cfg(test)]
#[path = "../tests/main/mod.rs"]
mod tests;

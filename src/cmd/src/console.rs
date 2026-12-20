//! In-process `AuthGuard` administrative console.

use std::io::{self, BufRead as _, IsTerminal as _, Write as _};
use std::path::{Path, PathBuf};

use anyhow::{bail, Context as _};
use axum::{
    body::{to_bytes, Body},
    http::{Method, Request},
    response::Response,
    Router,
};
use clap::{Args, CommandFactory as _, Parser, Subcommand, ValueEnum};
use serde_json::Value;
use tower::ServiceExt as _;

#[derive(Debug, Args)]
pub struct ConsoleOptions {
    #[command(subcommand)]
    operation: Option<ConsoleOperation>,
}

#[derive(Debug, Subcommand)]
enum ConsoleOperation {
    /// List a resource collection.
    List {
        #[arg(value_enum)]
        resource: ListResource,
        #[arg(long, default_value = "")]
        query: String,
        #[arg(long)]
        after_id: Option<String>,
        #[arg(long, default_value_t = 20)]
        limit: u32,
    },
    /// Get one resource by identifier.
    Get {
        #[arg(value_enum)]
        resource: ItemResource,
        id: String,
    },
    /// Create an authorization resource from a JSON document.
    Create {
        #[arg(value_enum)]
        resource: MutableResource,
        #[arg(short, long)]
        file: PathBuf,
    },
    /// Replace an authorization resource from a JSON document.
    Update {
        #[arg(value_enum)]
        resource: MutableResource,
        id: String,
        #[arg(short, long)]
        file: PathBuf,
    },
    /// Delete one resource.
    Delete {
        #[arg(value_enum)]
        resource: DeleteResource,
        id: String,
    },
    /// Activate or disable a canonical Principal.
    PrincipalStatus {
        principal_id: String,
        #[arg(value_enum)]
        status: PrincipalState,
    },
    /// Search configured enterprise Principal-discovery connectors.
    Discover {
        #[arg(short, long)]
        file: PathBuf,
    },
    /// Materialize a discovered external Principal reference.
    Materialize {
        #[arg(short, long)]
        file: PathBuf,
    },
    /// Get, replace, or reset the complete authorization catalog.
    Policy {
        #[command(subcommand)]
        operation: PolicyOperation,
    },
    /// Evaluate one authorization request from a JSON document.
    Authorize {
        #[arg(short, long)]
        file: PathBuf,
    },
    /// Show authorization runtime status and current policy revision.
    Status,
}

#[derive(Debug, Subcommand)]
enum PolicyOperation {
    Get,
    Replace {
        #[arg(short, long)]
        file: PathBuf,
    },
    Reset {
        #[arg(long)]
        service: String,
    },
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum ListResource {
    Principals,
    Actions,
    Roles,
    RoleBindings,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum ItemResource {
    Principal,
    Action,
    Role,
    RoleBinding,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum MutableResource {
    Action,
    Role,
    RoleBinding,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum DeleteResource {
    Principal,
    Action,
    Role,
    RoleBinding,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum PrincipalState {
    Active,
    Disabled,
}

struct ConsoleClient {
    routes: Router,
}

#[derive(Debug, Parser)]
#[command(no_binary_name = true)]
struct InteractiveCommand {
    #[command(subcommand)]
    operation: ConsoleOperation,
}

impl ConsoleOptions {
    pub async fn run(
        self,
        config: &authguard_common::config::AppConfigProperties,
    ) -> anyhow::Result<()> {
        let routes = authguard_authz::server::AuthzServer::console_router(config).await?;
        let client = ConsoleClient { routes };
        match self.operation {
            Some(operation) => client.execute(operation).await,
            None if io::stdin().is_terminal() => client.repl().await,
            None => bail!("an API operation is required when stdin is not a terminal"),
        }
    }
}

impl ConsoleClient {
    async fn repl(&self) -> anyhow::Result<()> {
        println!("AuthGuard administrative console. Type 'help' or 'quit'.");
        let stdin = io::stdin();
        let mut lines = stdin.lock().lines();
        loop {
            print!("authguard> ");
            io::stdout().flush()?;
            let Some(line) = lines.next() else { break };
            let line = line?;
            let words: Vec<_> = line.split_whitespace().collect();
            if words.is_empty() {
                continue;
            }
            if matches!(words[0], "exit" | "quit") {
                break;
            }
            if words[0] == "help" {
                InteractiveCommand::command().print_help()?;
                println!();
                continue;
            }
            match InteractiveCommand::try_parse_from(words) {
                Ok(command) => {
                    if let Err(error) = self.execute(command.operation).await {
                        eprintln!("error: {error:#}");
                    }
                }
                Err(error) => error.print()?,
            }
        }
        Ok(())
    }

    async fn execute(&self, operation: ConsoleOperation) -> anyhow::Result<()> {
        let response = match operation {
            ConsoleOperation::List { resource, query, after_id, limit } => {
                let path = match resource {
                    ListResource::Principals => "/api/v1/principals",
                    ListResource::Actions => "/api/v1/actions",
                    ListResource::Roles => "/api/v1/roles",
                    ListResource::RoleBindings => "/api/v1/role-bindings",
                };
                let mut path = path.to_string();
                if matches!(resource, ListResource::Principals) {
                    let mut query_params = url::form_urlencoded::Serializer::new(String::new());
                    query_params.append_pair("query", &query);
                    if let Some(after_id) = after_id.as_deref() {
                        query_params.append_pair("after_id", after_id);
                    }
                    query_params.append_pair("limit", &limit.to_string());
                    path.push('?');
                    path.push_str(&query_params.finish());
                }
                self.request(Method::GET, &path, None).await?
            }
            ConsoleOperation::Get { resource, id } => {
                self.request(Method::GET, &item_path(resource, &id), None).await?
            }
            ConsoleOperation::Create { resource, file } => {
                self.json_request(Method::POST, collection_path(resource), &file).await?
            }
            ConsoleOperation::Update { resource, id, file } => {
                self.json_request(Method::PUT, &mutable_item_path(resource, &id), &file).await?
            }
            ConsoleOperation::Delete { resource, id } => {
                self.request(Method::DELETE, &delete_item_path(resource, &id), None).await?
            }
            ConsoleOperation::PrincipalStatus { principal_id, status } => {
                let status = match status {
                    PrincipalState::Active => "ACTIVE",
                    PrincipalState::Disabled => "DISABLED",
                };
                self.request(
                    Method::PATCH,
                    &format!("/api/v1/principals/{principal_id}"),
                    Some(serde_json::json!({ "status": status })),
                )
                .await?
            }
            ConsoleOperation::Discover { file } => {
                self.json_request(Method::POST, "/api/v1/principal-discovery/search", &file).await?
            }
            ConsoleOperation::Materialize { file } => {
                self.json_request(Method::POST, "/api/v1/principal-discovery/materialize", &file)
                    .await?
            }
            ConsoleOperation::Policy { operation: PolicyOperation::Get } => {
                self.request(Method::GET, "/api/v1/policy", None).await?
            }
            ConsoleOperation::Policy { operation: PolicyOperation::Replace { file } } => {
                self.json_request(Method::PUT, "/api/v1/policy", &file).await?
            }
            ConsoleOperation::Policy { operation: PolicyOperation::Reset { service } } => {
                let query = url::form_urlencoded::Serializer::new(String::new())
                    .append_pair("service", &service)
                    .finish();
                self.request(Method::DELETE, &format!("/api/v1/policy?{query}"), None).await?
            }
            ConsoleOperation::Authorize { file } => {
                self.json_request(Method::POST, "/api/v1/authorize", &file).await?
            }
            ConsoleOperation::Status => self.request(Method::GET, "/api/v1/status", None).await?,
        };
        print_response(response).await
    }

    async fn json_request(
        &self,
        method: Method,
        path: &str,
        file: &Path,
    ) -> anyhow::Result<Response> {
        self.request(method, path, Some(read_json(file)?)).await
    }

    async fn request(
        &self,
        method: Method,
        path: &str,
        json: Option<Value>,
    ) -> anyhow::Result<Response> {
        let mut request = Request::builder().method(method).uri(path);
        let body = if let Some(json) = json {
            request = request.header("content-type", "application/json");
            Body::from(serde_json::to_vec(&json)?)
        } else {
            Body::empty()
        };
        Ok(self.routes.clone().oneshot(request.body(body)?).await?)
    }
}

fn collection_path(resource: MutableResource) -> &'static str {
    match resource {
        MutableResource::Action => "/api/v1/actions",
        MutableResource::Role => "/api/v1/roles",
        MutableResource::RoleBinding => "/api/v1/role-bindings",
    }
}

fn mutable_item_path(resource: MutableResource, id: &str) -> String {
    format!("{}/{id}", collection_path(resource))
}

fn item_path(resource: ItemResource, id: &str) -> String {
    match resource {
        ItemResource::Principal => format!("/api/v1/principals/{id}"),
        ItemResource::Action => format!("/api/v1/actions/{id}"),
        ItemResource::Role => format!("/api/v1/roles/{id}"),
        ItemResource::RoleBinding => format!("/api/v1/role-bindings/{id}"),
    }
}

fn delete_item_path(resource: DeleteResource, id: &str) -> String {
    match resource {
        DeleteResource::Principal => format!("/api/v1/principals/{id}"),
        DeleteResource::Action => format!("/api/v1/actions/{id}"),
        DeleteResource::Role => format!("/api/v1/roles/{id}"),
        DeleteResource::RoleBinding => format!("/api/v1/role-bindings/{id}"),
    }
}

fn read_json(path: &Path) -> anyhow::Result<Value> {
    let content = std::fs::read_to_string(path)
        .with_context(|| format!("read JSON document {}", path.display()))?;
    serde_json::from_str(&content)
        .with_context(|| format!("decode JSON document {}", path.display()))
}

async fn print_response(response: Response) -> anyhow::Result<()> {
    let status = response.status();
    let body = to_bytes(response.into_body(), usize::MAX).await?;
    let body = std::str::from_utf8(&body)?;
    if !status.is_success() {
        bail!("AuthZ API returned {status}: {body}");
    }
    if body.trim().is_empty() {
        println!("{status}");
    } else if let Ok(json) = serde_json::from_str::<Value>(body) {
        println!("{}", serde_json::to_string_pretty(&json)?);
    } else {
        println!("{body}");
    }
    Ok(())
}

#[cfg(test)]
#[path = "../tests/console/mod.rs"]
mod tests;

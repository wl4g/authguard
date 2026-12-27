//! `AuthGuard` authorization catalog API handlers.
use std::str::FromStr;
use std::sync::Arc;
use std::time::Instant;

use anyhow::Context as _;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::model::{
    AuthorizationDecision, AuthorizationRequest, EvaluationContext, PrincipalStatus, ResourceUrn,
};
use crate::storage::{PolicyRepository, PrincipalRepository};
use authguard_common::apm::metrics::AuthzMetrics;

#[derive(Clone)]
pub struct PolicyHandler {
    repository: Arc<dyn PolicyRepository>,
    principals: Arc<dyn PrincipalRepository>,
    metrics: AuthzMetrics,
    policy_access: Option<Arc<super::super::policy_access::PolicyAccess>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthorizeRequest {
    pub principal_id: String,
    #[serde(default)]
    pub group_principal_ids: Vec<String>,
    pub action: String,
    pub resource_urn: String,
    #[serde(default)]
    pub parent_urns: Vec<String>,
    #[serde(default)]
    pub context: EvaluationContext,
}

#[derive(Debug, Clone, Serialize)]
pub struct AuthorizeResponse {
    pub allowed: bool,
    pub reason: String,
    pub role_binding_id: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct AuthorizationStatus {
    pub status: &'static str,
    pub policy_revision: u64,
    pub actions: usize,
    pub roles: usize,
    pub role_bindings: usize,
}

#[derive(Debug, Error)]
pub enum PolicyHandlerError {
    #[error("{resource} `{id}` already exists")]
    AlreadyExists { resource: &'static str, id: String },
    #[error("{resource} `{id}` was not found")]
    NotFound { resource: &'static str, id: String },
    #[error("path {resource} id `{path_id}` does not match body id `{body_id}`")]
    IdMismatch { resource: &'static str, path_id: String, body_id: String },
    #[error("principal `{0}` is disabled")]
    PrincipalDisabled(String),
    #[error("{resource} `{id}` is still referenced by {referenced_by}")]
    Referenced { resource: &'static str, id: String, referenced_by: &'static str },
    #[error("policy revision conflict: expected {expected}, persisted revision is {actual}")]
    RevisionConflict { expected: u64, actual: u64 },
    #[error("invalid authorization request: {0}")]
    InvalidRequest(String),
    #[error("principal `{0}` is not active")]
    AuthorizationPrincipalInactive(String),
    #[error("authorization storage unavailable: {0}")]
    Storage(#[source] anyhow::Error),
}

impl PolicyHandler {
    /// Loads the trusted system manifest and reconciles it before serving requests.
    ///
    /// # Errors
    /// Rejects unreadable or invalid manifests and failed database reconciliation.
    pub async fn reconcile_system_manifest(
        manifest_path: Option<&str>,
        repository: &dyn authguard_common::storage::PolicyAccessRepository,
    ) -> anyhow::Result<()> {
        let contents = match manifest_path {
            Some(path) => std::borrow::Cow::Owned(std::fs::read_to_string(path)?),
            None => std::borrow::Cow::Borrowed(include_str!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../etc/authz/manifests/authguard-authz.v1.policy.yaml"
            ))),
        };
        anyhow::ensure!(contents.len() <= 1_048_576, "system policy manifest exceeds 1 MiB");
        let resource: serde_json::Value = serde_yaml::from_str(&contents)?;
        anyhow::ensure!(
            resource["metadata"]["name"].as_str() == Some("authguard-authz-policy-v1"),
            "system policy manifest must be named authguard-authz-policy-v1"
        );
        let manifest = Self::parse_policy_resource(resource, true)?;
        repository.reconcile_system(&manifest).await
    }

    /// Validates the shared System Manifest and business import contract.
    ///
    /// # Errors
    /// Reports invalid policy fields using their JSON paths.
    pub fn parse_manifest(
        body: serde_json::Value,
    ) -> anyhow::Result<authguard_common::model::policy::PolicyManifest> {
        Self::parse_policy_resource(body, false)
    }

    fn parse_policy_resource(
        mut body: serde_json::Value,
        versioned: bool,
    ) -> anyhow::Result<authguard_common::model::policy::PolicyManifest> {
        static SCHEMA: std::sync::LazyLock<jsonschema::Validator> =
            std::sync::LazyLock::new(|| {
                let schema: serde_json::Value = serde_json::from_str(include_str!(concat!(
                    env!("CARGO_MANIFEST_DIR"),
                    "/../../etc/authz/schema/policy.v1.schema.json"
                )))
                .expect("embedded policy schema is valid JSON");
                jsonschema::validator_for(&schema).expect("embedded policy schema is valid")
            });
        if let Err(error) = SCHEMA.validate(&body) {
            anyhow::bail!("{}: {}", error.instance_path, error);
        }
        let version: u32 = body["policyVersion"]
            .as_str()
            .and_then(|version| version.strip_prefix('v'))
            .context("invalid policyVersion")?
            .parse()
            .context("invalid policyVersion")?;
        i32::try_from(version).context("policyVersion exceeds the supported range")?;
        let mut data = body["data"].take();
        let policies = data["policies"].as_array_mut().context("missing policy records")?;
        for policy in policies {
            let revision = policy
                .as_object_mut()
                .context("invalid policy record")?
                .entry("version")
                .or_insert(serde_json::Value::from(version));
            anyhow::ensure!(
                !versioned || revision.as_u64() == Some(u64::from(version)),
                "policy revision must match policyVersion within a manifest"
            );
        }
        Ok(serde_json::from_value(data)?)
    }

    /// Connects the management handler to its repositories.
    ///
    /// # Errors
    /// Returns an error if the policy repository is unavailable.
    pub async fn init(
        repository: Arc<dyn PolicyRepository>,
        principals: Arc<dyn PrincipalRepository>,
        metrics: AuthzMetrics,
    ) -> Result<Self, PolicyHandlerError> {
        repository.ping().await.map_err(PolicyHandlerError::Storage)?;
        Ok(Self { repository, principals, metrics, policy_access: None })
    }

    #[must_use]
    pub fn with_policy_access(
        mut self,
        policy_access: Arc<super::super::policy_access::PolicyAccess>,
    ) -> Self {
        self.policy_access = Some(policy_access);
        self
    }

    pub(crate) fn policy_access(&self) -> Option<&super::super::policy_access::PolicyAccess> {
        self.policy_access.as_deref()
    }

    /// Returns the latest catalog change timestamp in UTC milliseconds.
    ///
    /// # Errors
    /// Returns an error if the change timestamp cannot be read.
    pub async fn revision(&self) -> Result<u64, PolicyHandlerError> {
        self.repository.revision().await.map_err(PolicyHandlerError::Storage)
    }

    /// Reads the published policy revisions for the administration API.
    ///
    /// # Errors
    /// Reports storage failures.
    pub async fn published_definitions(
        &self,
    ) -> Result<Vec<authguard_common::model::policy::PublishedPolicy>, PolicyHandlerError> {
        self.repository.published_definitions().await.map_err(PolicyHandlerError::Storage)
    }

    /// Publishes a new immutable role revision or disables an existing revision.
    ///
    /// # Errors
    /// Rejects invalid role targets, changed revisions and conflicting versions.
    pub async fn publish_role(
        &self,
        role: &authguard_common::model::role::RoleDefinition,
    ) -> Result<authguard_common::model::role::PublishedRole, PolicyHandlerError> {
        self.repository
            .publish_role(role)
            .await
            .map_err(|error| PolicyHandlerError::InvalidRequest(error.to_string()))
    }

    /// # Errors
    /// Reports storage failures while listing role revisions.
    pub async fn published_roles(
        &self,
    ) -> Result<Vec<authguard_common::model::role::PublishedRole>, PolicyHandlerError> {
        self.repository.published_roles().await.map_err(PolicyHandlerError::Storage)
    }

    /// Creates a version-pinned role binding for an active principal.
    ///
    /// # Errors
    /// Rejects invalid grants and reports persistence failures.
    pub async fn grant_role(
        &self,
        grant: authguard_common::model::role::RoleGrantInput,
    ) -> Result<authguard_common::model::role::PublishedRoleBinding, PolicyHandlerError> {
        let grant = self.role_binding(grant).await?;
        if !self
            .repository
            .grant_role(&grant)
            .await
            .map_err(|error| PolicyHandlerError::InvalidRequest(error.to_string()))?
        {
            return Err(PolicyHandlerError::AlreadyExists {
                resource: "role binding",
                id: grant.grant.role_id,
            });
        }
        tracing::info!(event = "authguard.audit.role_granted", binding_id = %grant.id, actor = %grant.granted_by);
        Ok(grant)
    }

    /// Revokes the old direct role binding and grants its replacement in one transaction.
    ///
    /// # Errors
    /// Rejects missing or approval-backed bindings and invalid or conflicting replacements.
    pub async fn replace_binding(
        &self,
        id: &str,
        input: authguard_common::model::role::RoleGrantInput,
    ) -> Result<authguard_common::model::role::PublishedRoleBinding, PolicyHandlerError> {
        let binding = self.role_binding(input).await?;
        if !self
            .repository
            .replace_role_binding(id, &binding)
            .await
            .map_err(|error| PolicyHandlerError::InvalidRequest(error.to_string()))?
        {
            return Err(PolicyHandlerError::NotFound {
                resource: "mutable role binding",
                id: id.into(),
            });
        }
        tracing::info!(event = "authguard.audit.role_replaced", old_binding_id = id, binding_id = %binding.id, actor = %binding.granted_by);
        Ok(binding)
    }

    async fn role_binding(
        &self,
        grant: authguard_common::model::role::RoleGrantInput,
    ) -> Result<authguard_common::model::role::PublishedRoleBinding, PolicyHandlerError> {
        let actor = super::super::policy_access::management_principal(self.principals.as_ref())
            .await
            .map_err(|error| PolicyHandlerError::InvalidRequest(error.to_string()))?;
        Ok(authguard_common::model::role::PublishedRoleBinding {
            id: authguard_common::utils::new_id(),
            grant,
            granted_by: actor.id,
            granted_at: chrono::Utc::now().timestamp_millis(),
        })
    }

    /// # Errors
    /// Reports storage failures while listing version-pinned role bindings.
    pub async fn published_role_bindings(
        &self,
    ) -> Result<Vec<authguard_common::model::role::PublishedRoleBinding>, PolicyHandlerError> {
        self.repository.published_role_bindings().await.map_err(PolicyHandlerError::Storage)
    }

    /// # Errors
    /// Reports missing bindings and persistence failures.
    pub async fn revoke_role(&self, id: &str) -> Result<(), PolicyHandlerError> {
        authguard_common::utils::parse_id(id)
            .map_err(|error| PolicyHandlerError::InvalidRequest(error.to_string()))?;
        let actor = super::super::policy_access::management_principal(self.principals.as_ref())
            .await
            .map_err(|error| PolicyHandlerError::InvalidRequest(error.to_string()))?;
        if !self
            .repository
            .revoke_role(id, &actor.id, chrono::Utc::now().timestamp_millis())
            .await
            .map_err(PolicyHandlerError::Storage)?
        {
            return Err(PolicyHandlerError::NotFound { resource: "role binding", id: id.into() });
        }
        tracing::info!(event = "authguard.audit.role_revoked", binding_id = id, actor = %actor.id);
        Ok(())
    }

    /// Imports business policies into the service policy catalog.
    ///
    /// # Errors
    /// Rejects invalid declarations, unauthorized boundaries and conflicting versions.
    pub async fn import_policies(
        &self,
        manifest: &authguard_common::model::policy::PolicyManifest,
    ) -> Result<(), PolicyHandlerError> {
        let result = self.repository.import_policies(manifest).await;
        self.metrics.record_policy_reload(result.is_ok());
        if result.is_ok() {
            if let Ok(revision) = self.revision().await {
                self.metrics.set_policy_revision(revision);
            }
        }
        result.map_err(|error| PolicyHandlerError::InvalidRequest(error.to_string()))
    }

    /// Loads an explicitly configured set of `AuthGuard` service-account bindings.
    ///
    /// # Errors
    /// Rejects unreadable manifests or bindings to missing principals or policies.
    pub async fn import_system_bindings(&self, path: &str) -> anyhow::Result<()> {
        let contents = std::fs::read_to_string(path)?;
        anyhow::ensure!(contents.len() <= 1_048_576, "system binding manifest exceeds 1 MiB");
        let resource: serde_json::Value = serde_yaml::from_str(&contents)?;
        anyhow::ensure!(
            resource["metadata"]["name"].as_str() == Some("authguard-authz-binding-v1"),
            "system binding manifest must be named authguard-authz-binding-v1"
        );
        self.import_bindings_inner("authguard", resource, true).await
    }

    /// Imports bindings for a business service using canonical member references.
    ///
    /// # Errors
    /// Rejects reserved services, invalid schemas, and unresolved members or policies.
    pub async fn import_bindings(
        &self,
        service: &str,
        resource: serde_json::Value,
    ) -> Result<(), PolicyHandlerError> {
        self.import_bindings_inner(service, resource, false)
            .await
            .map_err(|error| PolicyHandlerError::InvalidRequest(error.to_string()))
    }

    async fn import_bindings_inner(
        &self,
        service: &str,
        mut resource: serde_json::Value,
        system: bool,
    ) -> anyhow::Result<()> {
        static SCHEMA: std::sync::LazyLock<jsonschema::Validator> =
            std::sync::LazyLock::new(|| {
                let schema: serde_json::Value = serde_json::from_str(include_str!(concat!(
                    env!("CARGO_MANIFEST_DIR"),
                    "/../../etc/authz/schema/binding.v1.schema.json"
                )))
                .expect("embedded binding schema is valid JSON");
                jsonschema::validator_for(&schema).expect("embedded binding schema is valid")
            });
        anyhow::ensure!(
            !service.is_empty() && (system || service != "authguard"),
            "invalid binding service"
        );
        if let Err(error) = SCHEMA.validate(&resource) {
            anyhow::bail!("{}: {}", error.instance_path, error);
        }
        let manifest: authguard_common::model::policy::BindingManifest =
            serde_json::from_value(resource["data"].take())?;
        if system {
            anyhow::ensure!(
                manifest.bindings.iter().all(|binding| binding
                    .members
                    .iter()
                    .all(|member| member.starts_with("account:"))),
                "system bindings require service accounts"
            );
        }
        let access = self.policy_access().context("binding storage is unavailable")?;
        let actor = access.management_principal().await?;
        access.repository.import_bindings(service, &manifest, &actor.id).await
    }

    /// Returns counts of the published catalog records.
    ///
    /// # Errors
    /// Returns an error if the repository cannot supply the catalog.
    pub async fn status(&self) -> Result<AuthorizationStatus, PolicyHandlerError> {
        let actions = self.published_definitions().await?.len();
        Ok(AuthorizationStatus {
            status: "ok",
            policy_revision: self.revision().await?,
            actions,
            roles: self.published_roles().await?.len(),
            role_bindings: self.published_role_bindings().await?.len(),
        })
    }

    /// Validates and evaluates one explicit API authorization request.
    ///
    /// # Errors
    ///
    /// Returns a validation, inactive-principal, or storage error.
    pub async fn authorize_request(
        &self,
        request: AuthorizeRequest,
    ) -> Result<AuthorizeResponse, PolicyHandlerError> {
        let started = Instant::now();
        if request.principal_id.trim().is_empty()
            || request.action.trim().is_empty()
            || request.resource_urn.trim().is_empty()
        {
            return Err(PolicyHandlerError::InvalidRequest(
                "principal_id, action, and resource_urn are required".to_string(),
            ));
        }
        let resource_urn = ResourceUrn::from_str(&request.resource_urn)
            .map_err(|error| PolicyHandlerError::InvalidRequest(error.to_string()))?;
        let parent_urns = request
            .parent_urns
            .iter()
            .map(|urn| ResourceUrn::from_str(urn))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|error| PolicyHandlerError::InvalidRequest(error.to_string()))?;
        let principal = self
            .principals
            .get(&request.principal_id)
            .await
            .map_err(PolicyHandlerError::Storage)?;
        if !principal.is_some_and(|principal| principal.status == PrincipalStatus::Active) {
            return Err(PolicyHandlerError::AuthorizationPrincipalInactive(request.principal_id));
        }
        let request = AuthorizationRequest {
            principal_id: request.principal_id,
            group_principal_ids: request.group_principal_ids,
            action: request.action,
            resource_urn,
            parent_urns,
            context: request.context,
        };
        let decision = self.authorize_simulation(&request).await;
        self.metrics.record_authorization(
            decision.allowed,
            &decision.reason,
            started.elapsed().as_secs_f64(),
        );
        tracing::info!(
            authguard.decision = if decision.allowed { "allow" } else { "deny" },
            authguard.reason = %decision.reason,
            authguard.principal_id = %request.principal_id,
            authguard.principal_group_count = request.group_principal_ids.len(),
            authguard.action = %request.action,
            authguard.resource_service = %request.resource_urn.service,
            authguard.role_binding_id = decision.role_binding_id.as_deref().unwrap_or("none"),
            duration_seconds = started.elapsed().as_secs_f64(),
            "API authorization evaluation completed"
        );
        Ok(AuthorizeResponse {
            allowed: decision.allowed,
            reason: decision.reason,
            role_binding_id: decision.role_binding_id,
        })
    }

    async fn authorize_simulation(&self, request: &AuthorizationRequest) -> AuthorizationDecision {
        let denied = || AuthorizationDecision {
            allowed: false,
            reason: "no effective policy binding permits this operation".into(),
            role_binding_id: None,
        };
        let Some(policy_access) = &self.policy_access else { return denied() };
        let mut principals = request.group_principal_ids.clone();
        principals.push(request.principal_id.clone());
        let context = authguard_common::model::PolicyRequestContext {
            method: request.context.request_method.clone().unwrap_or_default(),
            query: None,
            headers: &axum::http::HeaderMap::new(),
            http_context_verified: false,
            subject: None,
            source_ip: None,
            secure_transport: None,
            environment: policy_access.config.environment.clone(),
            now: chrono::Utc::now(),
        };
        match policy_access.authorize_policy(&request.resource_urn, &context, &principals).await {
            Ok(Some((scope, _, _))) if scope == request.action => AuthorizationDecision {
                allowed: true,
                reason: "matched policy binding".into(),
                role_binding_id: None,
            },
            _ => denied(),
        }
    }

    /// Verifies that the policy repository can be reached.
    ///
    /// # Errors
    /// Returns a storage connectivity error.
    pub async fn readiness(&self) -> anyhow::Result<()> {
        self.repository.ping().await
    }
}

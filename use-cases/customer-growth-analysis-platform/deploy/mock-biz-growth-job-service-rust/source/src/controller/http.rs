use authguard_sdk_rust::sdk::authz::{HttpHeaderAccessFilter, RequestAccess};
use axum::{
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    middleware,
    response::{IntoResponse, Response},
    routing::get,
    Json, Router,
};

use crate::{
    dto::{
        CreateCustomerGrowthJobRequest, CustomerGrowthJobDto, CustomerGrowthJobSearchRequest,
        UpdateCustomerGrowthJobRequest,
    },
    job::CustomerGrowthAnalysisJob,
    repository::CustomerGrowthJobRepository,
    telemetry::propagate_http_trace_context,
};

use super::CustomerGrowthJobController;

#[derive(Clone)]
struct HttpState {
    controller: CustomerGrowthJobController,
    analysis: CustomerGrowthAnalysisJob,
    repository: CustomerGrowthJobRepository,
    access_filter: HttpHeaderAccessFilter,
}

#[derive(Debug)]
struct ApiError {
    status: StatusCode,
    message: String,
}

pub fn routes(
    controller: CustomerGrowthJobController,
    repository: CustomerGrowthJobRepository,
    access_filter: HttpHeaderAccessFilter,
    analysis: CustomerGrowthAnalysisJob,
) -> Router {
    let state = HttpState { controller, analysis, repository, access_filter };
    Router::new()
        .route("/healthz", get(health))
        .route("/customer-growth/jobs/analysis/execute", axum::routing::post(execute_analysis))
        .route(
            "/customer-growth/workspace/{workspace}/project/{project}/jobs",
            get(list_jobs).post(create_job),
        )
        .route("/customer-growth/jobs/{id}", get(get_job))
        .route(
            "/customer-growth/workspace/{workspace}/project/{project}/jobs/{job}",
            get(get_scoped_job).put(update_job).delete(delete_job),
        )
        .layer(middleware::from_fn(propagate_http_trace_context))
        .with_state(state)
}

async fn health(State(state): State<HttpState>) -> Result<&'static str, ApiError> {
    state.repository.ping().await.map_err(|error| ApiError::internal(&error))?;
    Ok("ok")
}

async fn execute_analysis(
    State(state): State<HttpState>,
    headers: HeaderMap,
    Json(request): Json<serde_json::Value>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let _access = resolve_access(&state.access_filter, &headers).await?;
    let job_run_id = request
        .get("jobRunId")
        .and_then(serde_json::Value::as_str)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| ApiError::new(StatusCode::BAD_REQUEST, "jobRunId is required"))?;
    state
        .analysis
        .execute(job_run_id)
        .await
        .map(Json)
        .map_err(|_| ApiError::new(StatusCode::BAD_GATEWAY, "notification failed"))
}

async fn list_jobs(
    State(state): State<HttpState>,
    headers: HeaderMap,
    Path((workspace, project)): Path<(String, String)>,
    Query(mut query): Query<CustomerGrowthJobSearchRequest>,
) -> Result<Json<Vec<CustomerGrowthJobDto>>, ApiError> {
    let access = resolve_access(&state.access_filter, &headers).await?;
    if query.workspace_id.as_ref().is_some_and(|value| *value != workspace)
        || query.project_id.as_ref().is_some_and(|value| *value != project)
    {
        return Ok(Json(Vec::new()));
    }
    query.workspace_id = Some(workspace);
    query.project_id = Some(project);
    state
        .controller
        .list_visible_jobs(&access, &query)
        .await
        .map(Json)
        .map_err(|error| ApiError::service(&error))
}

async fn get_job(
    State(state): State<HttpState>,
    headers: HeaderMap,
    Path(id): Path<i64>,
) -> Result<Json<CustomerGrowthJobDto>, ApiError> {
    let access = resolve_access(&state.access_filter, &headers).await?;
    state
        .controller
        .get_job(&access, id)
        .await
        .map_err(|error| ApiError::service(&error))?
        .map(Json)
        .ok_or_else(|| ApiError::not_found("customer growth job not found or not authorized"))
}

async fn create_job(
    State(state): State<HttpState>,
    headers: HeaderMap,
    Path((workspace, project)): Path<(String, String)>,
    Json(request): Json<CreateCustomerGrowthJobRequest>,
) -> Result<Json<CustomerGrowthJobDto>, ApiError> {
    let access = resolve_access(&state.access_filter, &headers).await?;
    if request.workspace_id != workspace || request.project_id != project {
        return Err(ApiError::new(StatusCode::FORBIDDEN, "job scope must match the request path"));
    }
    let key = request.job_id.as_bytes();
    let key_start = |byte: &u8| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-');
    if key.len() > 128
        || !key.first().is_some_and(key_start)
        || !key.iter().all(|byte| key_start(byte) || *byte == b'.')
    {
        return Err(ApiError::new(StatusCode::BAD_REQUEST, "job_id must be a valid path key"));
    }
    state
        .controller
        .create_job(&access, request)
        .await
        .map(Json)
        .map_err(|error| ApiError::service(&error))
}

async fn find_scoped_job(
    state: &HttpState,
    access: &RequestAccess,
    action: &str,
    key: (String, String, String),
) -> Result<CustomerGrowthJobDto, ApiError> {
    state
        .controller
        .scoped_job(access, action, key)
        .await
        .map_err(|error| ApiError::service(&error))?
        .ok_or_else(|| ApiError::not_found("customer growth job not found or not authorized"))
}

async fn get_scoped_job(
    State(state): State<HttpState>,
    headers: HeaderMap,
    Path(key): Path<(String, String, String)>,
) -> Result<Json<CustomerGrowthJobDto>, ApiError> {
    let access = resolve_access(&state.access_filter, &headers).await?;
    find_scoped_job(&state, &access, crate::authorization::ACTION_LIST, key).await.map(Json)
}

async fn update_job(
    State(state): State<HttpState>,
    headers: HeaderMap,
    Path(key): Path<(String, String, String)>,
    Json(request): Json<UpdateCustomerGrowthJobRequest>,
) -> Result<Json<CustomerGrowthJobDto>, ApiError> {
    let access = resolve_access(&state.access_filter, &headers).await?;
    let id = find_scoped_job(&state, &access, crate::authorization::ACTION_UPDATE, key).await?.id;
    state
        .controller
        .update_job(&access, id, request)
        .await
        .map(Json)
        .map_err(|error| ApiError::service(&error))
}

async fn delete_job(
    State(state): State<HttpState>,
    headers: HeaderMap,
    Path(key): Path<(String, String, String)>,
) -> Result<StatusCode, ApiError> {
    let access = resolve_access(&state.access_filter, &headers).await?;
    let id = find_scoped_job(&state, &access, crate::authorization::ACTION_DELETE, key).await?.id;
    state.controller.delete_job(&access, id).await.map_err(|error| ApiError::service(&error))?;
    Ok(StatusCode::NO_CONTENT)
}

async fn resolve_access(
    filter: &HttpHeaderAccessFilter,
    headers: &HeaderMap,
) -> Result<RequestAccess, ApiError> {
    let scope = filter.enter_headers(headers).await.map_err(|error| {
        ApiError::new(StatusCode::UNAUTHORIZED, format!("invalid access context: {error}"))
    })?;
    scope
        .request_access()
        .cloned()
        .ok_or_else(|| ApiError::new(StatusCode::UNAUTHORIZED, "access context is required"))
}

impl ApiError {
    fn new(status: StatusCode, message: impl Into<String>) -> Self {
        Self { status, message: message.into() }
    }

    fn not_found(message: impl Into<String>) -> Self {
        Self::new(StatusCode::NOT_FOUND, message)
    }

    fn internal(error: &anyhow::Error) -> Self {
        Self::new(StatusCode::INTERNAL_SERVER_ERROR, error.to_string())
    }

    fn service(error: &anyhow::Error) -> Self {
        let message = error.to_string();
        if message.contains("not found") || message.contains("not authorized") {
            Self::new(StatusCode::NOT_FOUND, message)
        } else if message.contains("action mismatch") || message.contains("access context") {
            Self::new(StatusCode::FORBIDDEN, message)
        } else {
            Self::new(StatusCode::INTERNAL_SERVER_ERROR, message)
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.status, self.message).into_response()
    }
}

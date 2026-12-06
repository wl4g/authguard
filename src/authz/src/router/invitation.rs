//! Invitation routes share the existing administration API authentication boundary.

use axum::{
    extract::{Path, State},
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::{delete, post},
    Json, Router,
};

use crate::handler::invitation::{InvitationError, InvitationHandler, InvitationRequest};

pub(super) struct InvitationRoutes;

impl InvitationRoutes {
    pub(super) fn router(handler: InvitationHandler) -> Router {
        Router::new()
            .route("/api/v1/principal-invitations", post(Self::issue))
            .route("/api/v1/principal-invitations/{challenge_id}", delete(Self::revoke))
            .with_state(handler)
    }

    async fn issue(
        State(handler): State<InvitationHandler>,
        Json(request): Json<InvitationRequest>,
    ) -> Response {
        match handler.issue(request).await {
            Ok(invitation) => {
                (StatusCode::CREATED, [("cache-control", "no-store")], Json(invitation))
                    .into_response()
            }
            Err(error) => Self::error(error),
        }
    }

    async fn revoke(
        State(handler): State<InvitationHandler>,
        Path(challenge): Path<String>,
    ) -> Response {
        match handler.revoke(&challenge).await {
            Ok(()) => StatusCode::NO_CONTENT.into_response(),
            Err(error) => Self::error(error),
        }
    }

    fn error(error: InvitationError) -> Response {
        let (status, code, message) = match error {
            InvitationError::Principal(error) => return super::principal_error(&error),
            InvitationError::Invalid(message) => {
                (StatusCode::BAD_REQUEST, "invalid_invitation", message)
            }
            InvitationError::Unavailable => (
                StatusCode::SERVICE_UNAVAILABLE,
                "invitation_unavailable",
                "invitation issuance requires a shared Redis store",
            ),
        };
        (status, Json(serde_json::json!({"code":code,"message":message}))).into_response()
    }
}

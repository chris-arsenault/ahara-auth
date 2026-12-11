use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use tracing::error;

/// API failure. Messages are safe to show; internal details are logged.
#[derive(Debug)]
pub enum ApiError {
    /// The presented credential is missing or invalid. One message for every
    /// cause, so the token endpoint does not reveal which check failed.
    Unauthorized,
    Forbidden(&'static str),
    NotFound,
    BadRequest(String),
    Internal(String),
}

impl ApiError {
    pub fn internal(err: impl std::fmt::Display) -> Self {
        ApiError::Internal(err.to_string())
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let (status, code, message) = match self {
            ApiError::Unauthorized => (
                StatusCode::UNAUTHORIZED,
                "unauthorized",
                "invalid credentials".to_string(),
            ),
            ApiError::Forbidden(code) => (StatusCode::FORBIDDEN, code, code.replace('_', " ")),
            ApiError::NotFound => (StatusCode::NOT_FOUND, "not_found", "not found".to_string()),
            ApiError::BadRequest(message) => (StatusCode::BAD_REQUEST, "bad_request", message),
            ApiError::Internal(detail) => {
                error!(detail, "request failed");
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "internal",
                    "internal error".to_string(),
                )
            }
        };
        (
            status,
            Json(serde_json::json!({"error": code, "message": message})),
        )
            .into_response()
    }
}

pub type ApiResult<T> = Result<T, ApiError>;

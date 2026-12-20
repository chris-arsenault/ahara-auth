//! The signed-in account behind a request.
//!
//! The ALB `jwt-validation` rule has already checked the token's signature,
//! issuer, expiry and client before the request arrives, so this reads the
//! claims without verifying them again.

use crate::error::{ApiError, ApiResult};
use axum::http::{header, HeaderMap};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use serde::Deserialize;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Caller {
    pub sub: String,
    pub username: String,
    pub groups: Vec<String>,
}

#[derive(Deserialize)]
struct Claims {
    sub: String,
    username: Option<String>,
    #[serde(rename = "cognito:username")]
    cognito_username: Option<String>,
    #[serde(default, rename = "cognito:groups")]
    groups: Vec<String>,
}

impl Caller {
    pub fn from_headers(headers: &HeaderMap) -> ApiResult<Self> {
        let token = headers
            .get(header::AUTHORIZATION)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.strip_prefix("Bearer "))
            .ok_or(ApiError::Unauthorized)?;
        Self::from_token(token)
    }

    fn from_token(token: &str) -> ApiResult<Self> {
        let payload = token.split('.').nth(1).ok_or(ApiError::Unauthorized)?;
        let bytes = URL_SAFE_NO_PAD
            .decode(payload)
            .map_err(|_| ApiError::Unauthorized)?;
        let claims: Claims = serde_json::from_slice(&bytes).map_err(|_| ApiError::Unauthorized)?;
        let username = claims
            .username
            .or(claims.cognito_username)
            .ok_or(ApiError::Unauthorized)?;
        Ok(Caller {
            sub: claims.sub,
            username,
            groups: claims.groups,
        })
    }

    /// The operator manages grants for every account.
    pub fn is_operator(&self) -> bool {
        self.groups.iter().any(|g| g == "admin")
    }

    /// Operator check that also recognizes the pool's published owner subject
    /// UUID (needed on email-as-username pools where `username` is a UUID).
    pub fn is_operator_with_owner(&self, owner_subject: Option<&str>) -> bool {
        self.is_operator()
            || owner_subject
                .is_some_and(|sub| !sub.is_empty() && (self.sub == sub || self.username == sub))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn token(claims: serde_json::Value) -> String {
        format!("e30.{}.sig", URL_SAFE_NO_PAD.encode(claims.to_string()))
    }

    #[test]
    fn reads_an_access_token() {
        let caller = Caller::from_token(&token(serde_json::json!({
            "sub": "s", "username": "user", "cognito:groups": ["admin"]
        })))
        .unwrap();
        assert_eq!(caller.username, "user");
        assert!(caller.is_operator());
    }

    #[test]
    fn reads_an_id_token_username() {
        let caller = Caller::from_token(&token(
            serde_json::json!({"sub": "s", "cognito:username": "user"}),
        ))
        .unwrap();
        assert_eq!(caller.username, "user");
        assert!(!caller.is_operator());
    }

    #[test]
    fn owner_is_operator() {
        let legacy_named =
            Caller::from_token(&token(serde_json::json!({"sub": "s", "username": "chris"})))
                .unwrap();
        assert!(!legacy_named.is_operator());
        assert!(!legacy_named.is_operator_with_owner(Some("uuid-owner")));

        let email_pool_owner = Caller::from_token(&token(
            serde_json::json!({"sub": "uuid-owner", "username": "uuid-owner"}),
        ))
        .unwrap();
        assert!(!email_pool_owner.is_operator());
        assert!(email_pool_owner.is_operator_with_owner(Some("uuid-owner")));
        assert!(!email_pool_owner.is_operator_with_owner(Some("other-uuid")));
    }

    #[test]
    fn rejects_malformed_tokens() {
        for bad in [
            "",
            "abc",
            "a.!!!.c",
            &token(serde_json::json!({"sub": "s"})),
        ] {
            assert!(Caller::from_token(bad).is_err(), "{bad}");
        }
    }
}

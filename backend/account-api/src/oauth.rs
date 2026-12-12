//! OAuth Authorization Server discovery for Ahara MCP clients.
//!
//! Amazon Cognito's OIDC discovery document advertises
//! `client_id_metadata_document_supported: true` while omitting `"none"` from
//! `token_endpoint_auth_methods_supported`. Strict RFC 8414 / MCP clients
//! (including Claude.ai) therefore reject CIMD and fall back to Dynamic Client
//! Registration. Serving this document on `api.account.ahara.io` advertises
//! `"none"` while pointing every authorization, token, revocation and JWKS call
//! directly at the shared Cognito pool.

use crate::State;
use axum::extract::State as Extract;
use axum::http::header;
use axum::response::IntoResponse;
use axum::Json;
use serde_json::{json, Value};
use std::sync::Arc;

pub fn metadata(issuer: &str, cognito_domain: &str, cognito_issuer: &str) -> Value {
    let issuer = issuer.trim_end_matches('/');
    let domain = cognito_domain.trim_end_matches('/');
    let pool_issuer = cognito_issuer.trim_end_matches('/');
    json!({
        "issuer": issuer,
        "authorization_endpoint": format!("{domain}/oauth2/authorize"),
        "token_endpoint": format!("{domain}/oauth2/token"),
        "revocation_endpoint": format!("{domain}/oauth2/revoke"),
        "userinfo_endpoint": format!("{domain}/oauth2/userInfo"),
        "end_session_endpoint": format!("{domain}/logout"),
        "jwks_uri": format!("{pool_issuer}/.well-known/jwks.json"),
        "client_id_metadata_document_supported": true,
        "code_challenge_methods_supported": ["S256"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "response_types_supported": ["code"],
        "scopes_supported": ["openid", "email", "profile"],
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": ["RS256"],
        "token_endpoint_auth_methods_supported": [
            "none",
            "client_secret_basic",
            "client_secret_post",
        ],
    })
}

pub async fn discovery(Extract(state): Extract<Arc<State>>) -> impl IntoResponse {
    let body = metadata(
        &state.config.issuer,
        &state.config.cognito_domain,
        &state.config.cognito_issuer,
    );
    ([(header::CACHE_CONTROL, "public, max-age=300")], Json(body))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn advertises_public_cimd_and_points_to_cognito() {
        let doc = metadata(
            "https://api.account.ahara.io/",
            "https://auth.services.ahara.io/",
            "https://cognito-idp.us-east-1.amazonaws.com/us-east-1_POOL/",
        );
        assert_eq!(doc["issuer"], "https://api.account.ahara.io");
        assert_eq!(
            doc["authorization_endpoint"],
            "https://auth.services.ahara.io/oauth2/authorize"
        );
        assert_eq!(
            doc["token_endpoint"],
            "https://auth.services.ahara.io/oauth2/token"
        );
        assert_eq!(
            doc["jwks_uri"],
            "https://cognito-idp.us-east-1.amazonaws.com/us-east-1_POOL/.well-known/jwks.json"
        );
        assert_eq!(doc["client_id_metadata_document_supported"], true);
        assert_eq!(doc["code_challenge_methods_supported"], json!(["S256"]));
        assert_eq!(
            doc["token_endpoint_auth_methods_supported"],
            json!(["none", "client_secret_basic", "client_secret_post"])
        );
        assert_eq!(
            doc["scopes_supported"],
            json!(["openid", "email", "profile"])
        );
    }
}

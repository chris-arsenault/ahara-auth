//! OAuth Authorization Server discovery and ChatGPT CIMD bridge for Ahara MCP.
//!
//! Amazon Cognito's OIDC discovery omits `"none"` from
//! `token_endpoint_auth_methods_supported` (breaking Claude.ai CIMD), and
//! Cognito's CIMD parser rejects ChatGPT's metadata documents because they
//! declare `token_endpoint_auth_method: "private_key_jwt"` even though they
//! also support `"none"` in `token_endpoint_auth_methods_supported`.
//!
//! `api.account.ahara.io` serves the shared RFC 8414 discovery document with
//! `"none"` advertised. Interactive CIMD requests choose a sign-in method
//! before going to Cognito. Across authorization, token exchange and
//! revocation, only ChatGPT's `client_id` is
//! mapped to a normalized public-client (`"none"`) mirror under
//! `/oauth/clients/chatgpt/*` whose `redirect_uris` stay strictly on
//! `https://chatgpt.com/`. Cognito still owns sign-in, MFA, authorization
//! codes, and token signing.

use crate::State;
use axum::body::Bytes;
use axum::extract::{Path, RawQuery, State as Extract};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{Html, IntoResponse, Response};
use axum::Json;
use serde_json::{json, Value};
use std::sync::Arc;
use tracing::warn;
use url::form_urlencoded;

const CHATGPT_STABLE_CLIENT_ID: &str = "https://chatgpt.com/oauth/client.json";
const CHATGPT_OAUTH_PREFIX: &str = "https://chatgpt.com/oauth/";
const CHATGPT_OAUTH_SUFFIX: &str = "/client.json";

pub fn metadata(issuer: &str, cognito_domain: &str, cognito_issuer: &str) -> Value {
    let issuer = issuer.trim_end_matches('/');
    let domain = cognito_domain.trim_end_matches('/');
    let pool_issuer = cognito_issuer.trim_end_matches('/');
    json!({
        "issuer": issuer,
        "authorization_endpoint": format!("{issuer}/oauth/authorize"),
        "token_endpoint": format!("{issuer}/oauth/token"),
        "revocation_endpoint": format!("{issuer}/oauth/revoke"),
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

pub fn valid_chatgpt_callback_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

pub fn rewrite_client_id(issuer: &str, client_id: &str) -> Option<String> {
    let issuer = issuer.trim_end_matches('/');
    if client_id == CHATGPT_STABLE_CLIENT_ID {
        return Some(format!("{issuer}/oauth/clients/chatgpt/client.json"));
    }
    let id = client_id
        .strip_prefix(CHATGPT_OAUTH_PREFIX)?
        .strip_suffix(CHATGPT_OAUTH_SUFFIX)?;
    valid_chatgpt_callback_id(id)
        .then(|| format!("{issuer}/oauth/clients/chatgpt/{id}/client.json"))
}

pub fn chatgpt_client_metadata(issuer: &str, callback_id: Option<&str>) -> Option<Value> {
    let issuer = issuer.trim_end_matches('/');
    let (client_id, redirect_uri) = match callback_id {
        None => (
            format!("{issuer}/oauth/clients/chatgpt/client.json"),
            "https://chatgpt.com/connector_platform_oauth_redirect".to_owned(),
        ),
        Some(id) if valid_chatgpt_callback_id(id) => (
            format!("{issuer}/oauth/clients/chatgpt/{id}/client.json"),
            format!("https://chatgpt.com/connector/oauth/{id}"),
        ),
        Some(_) => return None,
    };
    Some(json!({
        "client_id": client_id,
        "client_name": "ChatGPT",
        "client_uri": "https://chatgpt.com/",
        "redirect_uris": [redirect_uri],
        "grant_types": ["authorization_code", "refresh_token"],
        "response_types": ["code"],
        "token_endpoint_auth_method": "none",
    }))
}

pub fn rewrite_form_pairs(issuer: &str, raw: &str) -> (String, bool) {
    let pairs: Vec<(String, String)> = form_urlencoded::parse(raw.as_bytes())
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();
    let rewritten = pairs
        .iter()
        .any(|(k, v)| k == "client_id" && rewrite_client_id(issuer, v).is_some());
    if !rewritten {
        return (raw.to_owned(), false);
    }
    let mut serializer = form_urlencoded::Serializer::new(String::new());
    for (key, value) in pairs {
        if key == "client_assertion" || key == "client_assertion_type" {
            continue;
        }
        if key == "client_id" {
            if let Some(mapped) = rewrite_client_id(issuer, &value) {
                serializer.append_pair(&key, &mapped);
                continue;
            }
        }
        serializer.append_pair(&key, &value);
    }
    (serializer.finish(), true)
}

pub async fn discovery(Extract(state): Extract<Arc<State>>) -> impl IntoResponse {
    let body = metadata(
        &state.config.issuer,
        &state.config.cognito_domain,
        &state.config.cognito_issuer,
    );
    ([(header::CACHE_CONTROL, "public, max-age=300")], Json(body))
}

pub async fn chatgpt_stable_client(Extract(state): Extract<Arc<State>>) -> impl IntoResponse {
    let doc = chatgpt_client_metadata(&state.config.issuer, None)
        .expect("stable ChatGPT metadata is always valid");
    ([(header::CACHE_CONTROL, "public, max-age=300")], Json(doc))
}

pub async fn chatgpt_callback_client(
    Extract(state): Extract<Arc<State>>,
    Path(id): Path<String>,
) -> Response {
    match chatgpt_client_metadata(&state.config.issuer, Some(&id)) {
        Some(doc) => ([(header::CACHE_CONTROL, "public, max-age=300")], Json(doc)).into_response(),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

pub async fn authorize(Extract(state): Extract<Arc<State>>, RawQuery(query): RawQuery) -> Response {
    authorize_response(
        &state.config.issuer,
        &state.config.cognito_domain,
        query.as_deref().unwrap_or_default(),
    )
}

// Managed login's social buttons replace a CIMD URL with the backing app
// client ID. Its static callbacks cannot match the connector's redirect_uri.
// Select the provider on the original authorization request instead.
fn choose_provider(query: &str) -> bool {
    let mut cimd = false;
    for (key, value) in form_urlencoded::parse(query.as_bytes()) {
        match key.as_ref() {
            "client_id" => cimd = access::is_metadata_client(&value),
            "identity_provider" | "idp_identifier" => return false,
            "prompt" if value.split_whitespace().any(|p| p == "none") => return false,
            _ => {}
        }
    }
    cimd
}

fn authorize_response(issuer: &str, domain: &str, raw: &str) -> Response {
    let mut location = format!("{}/oauth2/authorize", domain.trim_end_matches('/'));
    if !raw.is_empty() {
        let (query, _) = rewrite_form_pairs(issuer, raw);
        location.push('?');
        location.push_str(&query);
        if choose_provider(&query) {
            // Only interpolate into double-quoted hrefs on the configured Cognito origin.
            let href = location
                .replace('&', "&amp;")
                .replace('"', "&quot;")
                .replace('<', "&lt;")
                .replace('>', "&gt;");
            return (
                [
                    (header::CACHE_CONTROL, "no-store"),
                    (header::REFERRER_POLICY, "no-referrer"),
                    (header::CONTENT_SECURITY_POLICY, "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"),
                ],
                Html(include_str!("sign-in.html").replace("AUTH_URL", &href)),
            ).into_response();
        }
    }
    match HeaderValue::from_str(&location) {
        Ok(value) => (
            StatusCode::FOUND,
            [
                (header::LOCATION, value),
                (header::CACHE_CONTROL, HeaderValue::from_static("no-store")),
            ],
        )
            .into_response(),
        Err(_) => StatusCode::BAD_REQUEST.into_response(),
    }
}

pub async fn token(
    Extract(state): Extract<Arc<State>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    proxy_form_post(&state, "/oauth2/token", &headers, &body).await
}

pub async fn revoke(
    Extract(state): Extract<Arc<State>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    proxy_form_post(&state, "/oauth2/revoke", &headers, &body).await
}

async fn proxy_form_post(
    state: &State,
    upstream_path: &str,
    headers: &HeaderMap,
    body: &Bytes,
) -> Response {
    let Ok(raw) = std::str::from_utf8(body) else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": "invalid_request"})),
        )
            .into_response();
    };
    let (outbound_body, rewritten) = rewrite_form_pairs(&state.config.issuer, raw);
    let url = format!(
        "{}{upstream_path}",
        state.config.cognito_domain.trim_end_matches('/')
    );
    let mut req = state
        .http
        .post(&url)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(outbound_body);
    if !rewritten {
        if let Some(auth) = headers.get(header::AUTHORIZATION) {
            req = req.header(header::AUTHORIZATION, auth);
        }
    }
    let upstream = match req.send().await {
        Ok(resp) => resp,
        Err(error) => {
            warn!(%error, upstream_path, "cognito oauth proxy failed");
            return (
                StatusCode::BAD_GATEWAY,
                Json(json!({"error": "server_error"})),
            )
                .into_response();
        }
    };
    let status =
        StatusCode::from_u16(upstream.status().as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
    let content_type = upstream
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| HeaderValue::from_str(v).ok())
        .unwrap_or_else(|| HeaderValue::from_static("application/json"));
    let resp_body = match upstream.bytes().await {
        Ok(bytes) => bytes,
        Err(error) => {
            warn!(%error, upstream_path, "cognito oauth response read failed");
            return (
                StatusCode::BAD_GATEWAY,
                Json(json!({"error": "server_error"})),
            )
                .into_response();
        }
    };
    (
        status,
        [
            (header::CONTENT_TYPE, content_type),
            (header::CACHE_CONTROL, HeaderValue::from_static("no-store")),
        ],
        resp_body,
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn advertises_public_cimd_and_oauth_endpoints() {
        let doc = metadata(
            "https://api.account.ahara.io/",
            "https://auth.services.ahara.io/",
            "https://cognito-idp.us-east-1.amazonaws.com/us-east-1_POOL/",
        );
        assert_eq!(doc["issuer"], "https://api.account.ahara.io");
        assert_eq!(
            doc["authorization_endpoint"],
            "https://api.account.ahara.io/oauth/authorize"
        );
        assert_eq!(
            doc["token_endpoint"],
            "https://api.account.ahara.io/oauth/token"
        );
        assert_eq!(
            doc["revocation_endpoint"],
            "https://api.account.ahara.io/oauth/revoke"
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

    #[test]
    fn rewrites_only_valid_chatgpt_client_ids() {
        let issuer = "https://api.account.ahara.io";
        assert_eq!(
            rewrite_client_id(issuer, "https://chatgpt.com/oauth/client.json").as_deref(),
            Some("https://api.account.ahara.io/oauth/clients/chatgpt/client.json")
        );
        assert_eq!(
            rewrite_client_id(issuer, "https://chatgpt.com/oauth/abc_123-XYZ/client.json")
                .as_deref(),
            Some("https://api.account.ahara.io/oauth/clients/chatgpt/abc_123-XYZ/client.json")
        );
        assert_eq!(
            rewrite_client_id(issuer, "https://claude.ai/oauth/mcp-oauth-client-metadata"),
            None
        );
        assert_eq!(
            rewrite_client_id(issuer, "https://chatgpt.com/oauth/../evil/client.json"),
            None
        );
    }

    #[test]
    fn rewrites_chatgpt_form_and_preserves_other_clients_unchanged() {
        let issuer = "https://api.account.ahara.io";
        let claude = "grant_type=authorization_code&client_id=https%3A%2F%2Fclaude.ai%2Foauth%2Fmcp-oauth-client-metadata&code=abc";
        let (out, changed) = rewrite_form_pairs(issuer, claude);
        assert!(!changed);
        assert_eq!(out, claude);

        let chatgpt = "grant_type=authorization_code&client_id=https%3A%2F%2Fchatgpt.com%2Foauth%2Fcb42%2Fclient.json&client_assertion=ignored&client_assertion_type=urn%3Aietf&code=xyz&resource=https%3A%2F%2Frelay.arconis.ahara.io%2Fmcp";
        let (out, changed) = rewrite_form_pairs(issuer, chatgpt);
        assert!(changed);
        let parsed: Vec<(String, String)> = form_urlencoded::parse(out.as_bytes())
            .map(|(k, v)| (k.into_owned(), v.into_owned()))
            .collect();
        assert_eq!(
            parsed,
            vec![
                ("grant_type".into(), "authorization_code".into()),
                (
                    "client_id".into(),
                    "https://api.account.ahara.io/oauth/clients/chatgpt/cb42/client.json".into()
                ),
                ("code".into(), "xyz".into()),
                (
                    "resource".into(),
                    "https://relay.arconis.ahara.io/mcp".into()
                ),
            ]
        );
    }

    const ISSUER: &str = "https://api.account.ahara.io";
    const DOMAIN: &str = "https://auth.services.ahara.io";

    async fn sign_in_page(query: &str) -> String {
        let response = authorize_response(ISSUER, DOMAIN, query);
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
        assert_eq!(response.headers()[header::REFERRER_POLICY], "no-referrer");
        let body = axum::body::to_bytes(response.into_body(), 65536)
            .await
            .unwrap();
        String::from_utf8(body.to_vec()).unwrap()
    }

    #[tokio::test]
    async fn provider_links_keep_the_connector_client_callback_and_pkce() {
        let query = concat!(
            "client_id=https%3A%2F%2Fchatgpt.com%2Foauth%2Fcb42%2Fclient.json",
            "&redirect_uri=https%3A%2F%2Fchatgpt.com%2Fconnector%2Foauth%2Fcb42",
            "&resource=https%3A%2F%2Fapi.voltaflora.ahara.io%2Fmcp",
            "&response_type=code&state=a%2Bb%26c&code_challenge_method=S256&code_challenge=abc"
        );
        let page = sign_in_page(query).await;
        let expected = query.replace(
            "chatgpt.com%2Foauth",
            "api.account.ahara.io%2Foauth%2Fclients%2Fchatgpt",
        );
        for suffix in ["&identity_provider=Google", "&identity_provider=GitHub", ""] {
            let target =
                format!("{DOMAIN}/oauth2/authorize?{expected}{suffix}").replace('&', "&amp;");
            assert!(page.contains(&format!(r#"href="{target}""#)));
        }
    }

    #[tokio::test]
    async fn unmodified_metadata_client_is_escaped_in_links() {
        let page = sign_in_page(
            r#"client_id=https://claude.ai/oauth/mcp-oauth-client-metadata&state="><b>"#,
        )
        .await;
        assert!(page.contains("client_id=https://claude.ai/oauth/mcp-oauth-client-metadata&amp;state=&quot;&gt;&lt;b&gt;"));
        assert!(!page.contains("<b>"));
    }

    #[test]
    fn preselected_providers_silent_requests_and_static_clients_still_redirect() {
        for query in [
            "client_id=https://claude.ai/client.json&identity_provider=Google",
            "client_id=https://claude.ai/client.json&idp_identifier=company",
            "client_id=https://claude.ai/client.json&prompt=none",
            "client_id=web&response_type=code",
        ] {
            let response = authorize_response(ISSUER, DOMAIN, query);
            assert_eq!(response.status(), StatusCode::FOUND);
            assert_eq!(
                response.headers()[header::LOCATION],
                format!("{DOMAIN}/oauth2/authorize?{query}")
            );
        }
    }

    #[test]
    fn builds_chatgpt_public_client_metadata_with_strict_callbacks() {
        let stable = chatgpt_client_metadata("https://api.account.ahara.io", None).unwrap();
        assert_eq!(
            stable["client_id"],
            "https://api.account.ahara.io/oauth/clients/chatgpt/client.json"
        );
        assert_eq!(
            stable["redirect_uris"],
            json!(["https://chatgpt.com/connector_platform_oauth_redirect"])
        );
        assert_eq!(stable["token_endpoint_auth_method"], "none");

        let cb = chatgpt_client_metadata("https://api.account.ahara.io", Some("cb_1-2")).unwrap();
        assert_eq!(
            cb["client_id"],
            "https://api.account.ahara.io/oauth/clients/chatgpt/cb_1-2/client.json"
        );
        assert_eq!(
            cb["redirect_uris"],
            json!(["https://chatgpt.com/connector/oauth/cb_1-2"])
        );
        assert!(chatgpt_client_metadata("https://api.account.ahara.io", Some("../bad")).is_none());
    }
}

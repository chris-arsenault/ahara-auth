//! Stateless OpenID Connect shim for GitHub OAuth 2.0.
//!
//! Amazon Cognito accepts generic OIDC identity providers, whereas GitHub
//! implements OAuth 2.0 without OIDC discovery, `id_token` JWTs, or standard
//! `/userinfo` claims. This module exposes OIDC endpoints under
//! `/oauth/github/*`, translates requests to GitHub's OAuth and REST APIs, and
//! signs `id_token` JWTs with the existing KMS signing key published at
//! `/.well-known/jwks.json`.

use crate::{now, token, State};
use axum::body::Bytes;
use axum::extract::{RawQuery, State as Extract};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::Arc;
use tracing::warn;
use url::form_urlencoded;

const GITHUB_AUTHORIZE_URL: &str = "https://github.com/login/oauth/authorize";
const GITHUB_TOKEN_URL: &str = "https://github.com/login/oauth/access_token";
const GITHUB_API_BASE: &str = "https://api.github.com";
const USER_AGENT: &str = "ahara-auth";
const ID_TOKEN_LIFETIME_SECS: u64 = 3600;

pub fn discovery_document(issuer: &str) -> Value {
    let base = issuer.trim_end_matches('/');
    let github_issuer = format!("{base}/oauth/github");
    json!({
        "issuer": github_issuer,
        "authorization_endpoint": format!("{base}/oauth/github/authorize"),
        "token_endpoint": format!("{base}/oauth/github/token"),
        "userinfo_endpoint": format!("{base}/oauth/github/userinfo"),
        "jwks_uri": format!("{base}/.well-known/jwks.json"),
        "response_types_supported": ["code"],
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": ["RS256"],
        "scopes_supported": ["openid", "read:user", "user:email"],
        "token_endpoint_auth_methods_supported": [
            "client_secret_basic",
            "client_secret_post",
        ],
        "claims_supported": [
            "sub",
            "aud",
            "iss",
            "exp",
            "iat",
            "email",
            "email_verified",
            "name",
            "preferred_username",
            "picture",
        ],
    })
}

pub async fn discovery(Extract(state): Extract<Arc<State>>) -> Json<Value> {
    Json(discovery_document(&state.config.issuer))
}

/// Translates Cognito's OIDC authorize query into a GitHub OAuth authorize URL.
pub fn authorize_redirect(raw_query: Option<&str>) -> String {
    let mut serializer = form_urlencoded::Serializer::new(String::new());
    let mut saw_scope = false;
    if let Some(query) = raw_query {
        for (key, value) in form_urlencoded::parse(query.as_bytes()) {
            if key == "scope" {
                saw_scope = true;
                serializer.append_pair("scope", &github_scopes(&value));
            } else {
                serializer.append_pair(&key, &value);
            }
        }
    }
    if !saw_scope {
        serializer.append_pair("scope", "read:user user:email");
    }
    format!("{GITHUB_AUTHORIZE_URL}?{}", serializer.finish())
}

fn github_scopes(raw: &str) -> String {
    let mut scopes: Vec<&str> = raw
        .split_whitespace()
        .filter(|s| !matches!(*s, "openid" | "email" | "profile"))
        .collect();
    for required in ["read:user", "user:email"] {
        if !scopes.contains(&required) {
            scopes.push(required);
        }
    }
    scopes.join(" ")
}

pub async fn authorize(RawQuery(raw_query): RawQuery) -> Response {
    let location = authorize_redirect(raw_query.as_deref());
    match HeaderValue::from_str(&location) {
        Ok(value) => (StatusCode::FOUND, [(header::LOCATION, value)]).into_response(),
        Err(_) => StatusCode::BAD_REQUEST.into_response(),
    }
}

#[derive(Debug, PartialEq, Eq)]
struct TokenParams {
    client_id: String,
    client_secret: String,
    code: String,
    redirect_uri: Option<String>,
}

fn parse_basic_auth(headers: &HeaderMap) -> Option<(String, String)> {
    let raw = headers
        .get(header::AUTHORIZATION)?
        .to_str()
        .ok()?
        .strip_prefix("Basic ")?;
    let decoded = STANDARD.decode(raw.trim()).ok()?;
    let text = String::from_utf8(decoded).ok()?;
    let (id, secret) = text.split_once(':')?;
    // RFC 6749 §2.3.1 percent-encodes Basic credentials; decode if encoded.
    let decode = |s: &str| {
        form_urlencoded::parse(format!("v={s}").as_bytes())
            .next()
            .map(|(_, v)| v.into_owned())
            .unwrap_or_else(|| s.to_owned())
    };
    Some((decode(id), decode(secret)))
}

fn extract_token_params(headers: &HeaderMap, body: &str) -> Option<TokenParams> {
    let form: HashMap<String, String> = form_urlencoded::parse(body.as_bytes())
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();
    let basic = parse_basic_auth(headers);
    let client_id = basic
        .as_ref()
        .map(|(id, _)| id.clone())
        .or_else(|| form.get("client_id").cloned())?;
    let client_secret = basic
        .map(|(_, secret)| secret)
        .or_else(|| form.get("client_secret").cloned())?;
    let code = form.get("code").cloned()?;
    if client_id.is_empty() || client_secret.is_empty() || code.is_empty() {
        return None;
    }
    Some(TokenParams {
        client_id,
        client_secret,
        code,
        redirect_uri: form.get("redirect_uri").cloned(),
    })
}

#[derive(Deserialize)]
struct GitHubAccessToken {
    access_token: Option<String>,
    error: Option<String>,
    error_description: Option<String>,
}

#[derive(Deserialize)]
struct GitHubUser {
    id: u64,
    login: String,
    name: Option<String>,
    avatar_url: Option<String>,
}

#[derive(Deserialize)]
struct GitHubEmail {
    email: String,
    primary: bool,
    verified: bool,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
struct UserInfo {
    sub: String,
    preferred_username: String,
    name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    email: Option<String>,
    email_verified: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    picture: Option<String>,
}

#[derive(Debug, Serialize)]
struct IdTokenClaims {
    iss: String,
    sub: String,
    aud: String,
    iat: u64,
    exp: u64,
    preferred_username: String,
    name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    email: Option<String>,
    email_verified: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    picture: Option<String>,
}

/// Selects the user's primary verified email, falling back to any verified
/// email. Unverified emails are never returned so downstream account linking
/// only ever trusts GitHub-verified addresses.
fn select_verified_email(emails: &[GitHubEmail]) -> Option<String> {
    emails
        .iter()
        .find(|e| e.primary && e.verified)
        .or_else(|| emails.iter().find(|e| e.verified))
        .map(|e| e.email.clone())
}

fn build_user_info(user: GitHubUser, emails: &[GitHubEmail]) -> UserInfo {
    let email = select_verified_email(emails);
    let email_verified = email.is_some();
    let name = user
        .name
        .filter(|n| !n.trim().is_empty())
        .unwrap_or_else(|| user.login.clone());
    UserInfo {
        sub: user.id.to_string(),
        preferred_username: user.login,
        name,
        email,
        email_verified,
        picture: user.avatar_url,
    }
}

async fn fetch_github_user(
    http: &reqwest::Client,
    access_token: &str,
) -> Result<UserInfo, StatusCode> {
    let user_resp = http
        .get(format!("{GITHUB_API_BASE}/user"))
        .header(header::AUTHORIZATION, format!("Bearer {access_token}"))
        .header(header::USER_AGENT, USER_AGENT)
        .header(header::ACCEPT, "application/vnd.github+json")
        .send()
        .await
        .map_err(|error| {
            warn!(%error, "github /user request failed");
            StatusCode::BAD_GATEWAY
        })?;
    if !user_resp.status().is_success() {
        warn!(status = %user_resp.status(), "github /user returned non-2xx");
        return Err(StatusCode::UNAUTHORIZED);
    }
    let user_bytes = user_resp.bytes().await.map_err(|error| {
        warn!(%error, "github /user read failed");
        StatusCode::BAD_GATEWAY
    })?;
    let user: GitHubUser = serde_json::from_slice(&user_bytes).map_err(|error| {
        warn!(%error, "github /user json decode failed");
        StatusCode::BAD_GATEWAY
    })?;

    let emails = fetch_github_emails(http, access_token).await;
    Ok(build_user_info(user, &emails))
}

async fn fetch_github_emails(http: &reqwest::Client, access_token: &str) -> Vec<GitHubEmail> {
    let resp = match http
        .get(format!("{GITHUB_API_BASE}/user/emails"))
        .header(header::AUTHORIZATION, format!("Bearer {access_token}"))
        .header(header::USER_AGENT, USER_AGENT)
        .header(header::ACCEPT, "application/vnd.github+json")
        .send()
        .await
    {
        Ok(resp) if resp.status().is_success() => resp,
        Ok(resp) => {
            warn!(status = %resp.status(), "github /user/emails returned non-2xx");
            return Vec::new();
        }
        Err(error) => {
            warn!(%error, "github /user/emails request failed");
            return Vec::new();
        }
    };
    let bytes = match resp.bytes().await {
        Ok(bytes) => bytes,
        Err(error) => {
            warn!(%error, "github /user/emails read failed");
            return Vec::new();
        }
    };
    serde_json::from_slice::<Vec<GitHubEmail>>(&bytes).unwrap_or_else(|error| {
        warn!(%error, "github /user/emails json decode failed");
        Vec::new()
    })
}

pub async fn token_exchange(
    Extract(state): Extract<Arc<State>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let raw_body = String::from_utf8_lossy(&body);
    let Some(params) = extract_token_params(&headers, &raw_body) else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": "invalid_request"})),
        )
            .into_response();
    };

    let mut form = vec![
        ("client_id", params.client_id.as_str()),
        ("client_secret", params.client_secret.as_str()),
        ("code", params.code.as_str()),
    ];
    if let Some(uri) = params.redirect_uri.as_deref() {
        form.push(("redirect_uri", uri));
    }

    let gh_resp = match state
        .http
        .post(GITHUB_TOKEN_URL)
        .header(header::ACCEPT, "application/json")
        .header(header::USER_AGENT, USER_AGENT)
        .form(&form)
        .send()
        .await
    {
        Ok(resp) => resp,
        Err(error) => {
            warn!(%error, "github token exchange failed");
            return StatusCode::BAD_GATEWAY.into_response();
        }
    };
    let gh_bytes = match gh_resp.bytes().await {
        Ok(bytes) => bytes,
        Err(error) => {
            warn!(%error, "github token response read failed");
            return StatusCode::BAD_GATEWAY.into_response();
        }
    };
    let gh_token: GitHubAccessToken = match serde_json::from_slice(&gh_bytes) {
        Ok(parsed) => parsed,
        Err(error) => {
            warn!(%error, "github token response decode failed");
            return StatusCode::BAD_GATEWAY.into_response();
        }
    };
    let Some(access_token) = gh_token.access_token else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({
                "error": gh_token.error.unwrap_or_else(|| "invalid_grant".into()),
                "error_description": gh_token.error_description.unwrap_or_default(),
            })),
        )
            .into_response();
    };

    let info = match fetch_github_user(&state.http, &access_token).await {
        Ok(info) => info,
        Err(status) => return status.into_response(),
    };
    let issued_at = now();
    let claims = IdTokenClaims {
        iss: format!("{}/oauth/github", state.config.issuer.trim_end_matches('/')),
        sub: info.sub,
        aud: params.client_id,
        iat: issued_at,
        exp: issued_at + ID_TOKEN_LIFETIME_SECS,
        preferred_username: info.preferred_username,
        name: info.name,
        email: info.email,
        email_verified: info.email_verified,
        picture: info.picture,
    };
    let id_token = match token::sign_jwt(&state, &claims).await {
        Ok(jwt) => jwt,
        Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    };
    Json(json!({
        "access_token": access_token,
        "token_type": "Bearer",
        "scope": "openid read:user user:email",
        "id_token": id_token,
    }))
    .into_response()
}

fn bearer_or_form_token(headers: &HeaderMap, body: &Bytes) -> Option<String> {
    if let Some(token) = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .filter(|s| !s.is_empty())
    {
        return Some(token.to_owned());
    }
    let raw = String::from_utf8_lossy(body);
    form_urlencoded::parse(raw.as_bytes())
        .find(|(k, _)| k == "access_token")
        .map(|(_, v)| v.into_owned())
        .filter(|s| !s.is_empty())
}

pub async fn userinfo(
    Extract(state): Extract<Arc<State>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let Some(access_token) = bearer_or_form_token(&headers, &body) else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    match fetch_github_user(&state.http, &access_token).await {
        Ok(info) => Json(info).into_response(),
        Err(status) => status.into_response(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn discovery_points_at_github_bridge_and_shared_jwks() {
        let doc = discovery_document("https://api.account.ahara.io/");
        assert_eq!(doc["issuer"], "https://api.account.ahara.io/oauth/github");
        assert_eq!(
            doc["authorization_endpoint"],
            "https://api.account.ahara.io/oauth/github/authorize"
        );
        assert_eq!(
            doc["token_endpoint"],
            "https://api.account.ahara.io/oauth/github/token"
        );
        assert_eq!(
            doc["userinfo_endpoint"],
            "https://api.account.ahara.io/oauth/github/userinfo"
        );
        assert_eq!(
            doc["jwks_uri"],
            "https://api.account.ahara.io/.well-known/jwks.json"
        );
    }

    #[test]
    fn authorize_redirect_strips_oidc_scopes_and_preserves_state() {
        let url = authorize_redirect(Some(
            "client_id=gh123&redirect_uri=https%3A%2F%2Fauth.services.ahara.io%2Foauth2%2Fidpresponse&scope=openid+email+profile&state=abc",
        ));
        assert!(url.starts_with("https://github.com/login/oauth/authorize?"));
        let parsed = url::Url::parse(&url).unwrap();
        let params: HashMap<String, String> = parsed.query_pairs().into_owned().collect();
        assert_eq!(params.get("client_id").map(String::as_str), Some("gh123"));
        assert_eq!(
            params.get("redirect_uri").map(String::as_str),
            Some("https://auth.services.ahara.io/oauth2/idpresponse")
        );
        assert_eq!(
            params.get("scope").map(String::as_str),
            Some("read:user user:email")
        );
        assert_eq!(params.get("state").map(String::as_str), Some("abc"));
    }

    #[test]
    fn token_params_accept_basic_auth_or_form_body() {
        let mut headers = HeaderMap::new();
        headers.insert(
            header::AUTHORIZATION,
            HeaderValue::from_str(&format!("Basic {}", STANDARD.encode("cid:sec"))).unwrap(),
        );
        let from_basic =
            extract_token_params(&headers, "grant_type=authorization_code&code=xyz").unwrap();
        assert_eq!(from_basic.client_id, "cid");
        assert_eq!(from_basic.client_secret, "sec");
        assert_eq!(from_basic.code, "xyz");

        let from_form = extract_token_params(
            &HeaderMap::new(),
            "client_id=cid2&client_secret=sec2&code=abc&redirect_uri=https%3A%2F%2Fauth.services.ahara.io%2Foauth2%2Fidpresponse",
        )
        .unwrap();
        assert_eq!(from_form.client_id, "cid2");
        assert_eq!(from_form.client_secret, "sec2");
        assert_eq!(from_form.code, "abc");
        assert_eq!(
            from_form.redirect_uri.as_deref(),
            Some("https://auth.services.ahara.io/oauth2/idpresponse")
        );
    }

    #[test]
    fn verified_email_selection_ignores_unverified_addresses() {
        let emails = vec![
            GitHubEmail {
                email: "unverified@example.com".into(),
                primary: true,
                verified: false,
            },
            GitHubEmail {
                email: "verified@example.com".into(),
                primary: false,
                verified: true,
            },
        ];
        assert_eq!(
            select_verified_email(&emails).as_deref(),
            Some("verified@example.com")
        );

        let none_verified = vec![GitHubEmail {
            email: "only@example.com".into(),
            primary: true,
            verified: false,
        }];
        assert_eq!(select_verified_email(&none_verified), None);
    }

    #[test]
    fn user_info_falls_back_to_login_when_name_blank() {
        let user = GitHubUser {
            id: 42,
            login: "octocat".into(),
            name: Some("   ".into()),
            avatar_url: Some("https://avatars.example/42".into()),
        };
        let info = build_user_info(
            user,
            &[GitHubEmail {
                email: "octo@example.com".into(),
                primary: true,
                verified: true,
            }],
        );
        assert_eq!(info.sub, "42");
        assert_eq!(info.name, "octocat");
        assert_eq!(info.email.as_deref(), Some("octo@example.com"));
        assert!(info.email_verified);
    }
}

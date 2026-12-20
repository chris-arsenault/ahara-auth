//! Key token endpoint: exchanges an API key for a 15-minute JWT.

use crate::error::{ApiError, ApiResult};
use crate::store::KeyRecord;
use crate::{now, State};
use aws_sdk_kms::primitives::Blob;
use aws_sdk_kms::types::{MessageType, SigningAlgorithmSpec};
use axum::extract::State as Extract;
use axum::http::{header, HeaderMap};
use axum::Json;
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use tracing::info;

#[derive(Deserialize)]
pub struct TokenRequest {
    /// Base URL of the product the token is for, as in the app registry.
    pub resource: String,
}

#[derive(Serialize)]
pub struct TokenResponse {
    pub access_token: String,
    pub token_type: &'static str,
    pub expires_in: u64,
}

/// Why a stored key may not be used now, if it may not.
pub fn unusable(key: &KeyRecord, app_key: &str, now: u64) -> Option<&'static str> {
    if key.revoked_at.is_some() {
        Some("revoked")
    } else if key.expires_at <= now {
        Some("expired")
    } else if !key.apps.iter().any(|a| a == app_key) {
        Some("app not on key")
    } else {
        None
    }
}

pub async fn exchange(
    Extract(state): Extract<Arc<State>>,
    headers: HeaderMap,
    Json(request): Json<TokenRequest>,
) -> ApiResult<Json<TokenResponse>> {
    let presented = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .ok_or(ApiError::Unauthorized)?;
    let registry = state.registry().await?;
    let app_key = registry
        .app_for_resource(&request.resource)
        .ok_or_else(|| ApiError::BadRequest("unknown resource".into()))?;
    let now = now();
    let key = verified_key(&state, presented, app_key, now).await?;
    let roles = owner_admitted(&state, &registry, &key, app_key).await?;

    let owner = keys::Owner {
        sub: &key.owner_sub,
        username: &key.owner_username,
        key_id: &key.id,
    };
    let claims = keys::Claims::new(
        &state.config.issuer,
        owner,
        &request.resource,
        &key.scopes,
        roles,
        now,
        format!("{}-{now}", key.id),
    );
    let access_token = sign_jwt(&state, &claims).await?;
    // Best effort: a failed stamp must not fail the exchange.
    let _ = state.stamp_key(&key.id, "lastUsedAt", now, None).await;
    info!(key_id = key.id, app = app_key, "token issued");
    Ok(Json(TokenResponse {
        access_token,
        token_type: "Bearer",
        expires_in: keys::TOKEN_LIFETIME_SECS,
    }))
}

/// The stored key behind a presented one, if the secret matches and the key
/// may be used for `app_key` now.
async fn verified_key(
    state: &State,
    presented: &str,
    app_key: &str,
    now: u64,
) -> ApiResult<KeyRecord> {
    let (id, secret) = keys::parse(presented).ok_or(ApiError::Unauthorized)?;
    let key = state.key(id).await?.ok_or(ApiError::Unauthorized)?;
    if !keys::secret_matches(secret, &key.secret_hash) {
        return Err(ApiError::Unauthorized);
    }
    if let Some(reason) = unusable(&key, app_key, now) {
        info!(key_id = id, reason, "key refused");
        return Err(ApiError::Unauthorized);
    }
    Ok(key)
}

/// Resolves the `ahara_roles` entries for a single app from the owner's access
/// record and platform-owner status.
fn app_roles_for_key(
    app_key: &str,
    record: Option<&crate::store::AccessRecord>,
    is_platform_owner: bool,
) -> Vec<String> {
    let mut roles = access::AppRoles::new();
    if is_platform_owner {
        roles.insert(app_key.to_string(), "admin".to_string());
    } else if let Some(role) = record.and_then(|r| r.apps.get(app_key)) {
        roles.insert(app_key.to_string(), role.clone());
    }
    access::format_roles(&roles)
}

fn is_platform_owner(key: &KeyRecord, owner_subject: Option<&str>) -> bool {
    key.owner_username == access::BREAK_GLASS_USERNAME
        || owner_subject.is_some_and(|sub| {
            !sub.is_empty() && (key.owner_sub == sub || key.owner_username == sub)
        })
}

/// Re-checks the owner's access on every exchange, so a revoked grant or a
/// policy change stops the key within one token lifetime. Returns the owner's
/// `ahara_roles` entries for `app_key`.
async fn owner_admitted(
    state: &State,
    registry: &access::Registry,
    key: &KeyRecord,
    app_key: &str,
) -> ApiResult<Vec<String>> {
    let owner_subject = state.owner_subject().await;
    let platform_owner = is_platform_owner(key, owner_subject.as_deref());
    let record = state.access(&key.owner_username).await?;
    if !platform_owner {
        let grants = record.as_ref().map(|r| r.grants()).unwrap_or_default();
        let admitted = access::admit_app(app_key, registry, &grants).map_err(|denial| {
            info!(key_id = key.id, %denial, "key owner refused");
            ApiError::Unauthorized
        })?;
        if admitted.needs_mfa && !state.mfa_enrolled(&key.owner_username).await? {
            info!(key_id = key.id, "key owner lacks required MFA");
            return Err(ApiError::Unauthorized);
        }
    }
    Ok(app_roles_for_key(app_key, record.as_ref(), platform_owner))
}

pub(crate) async fn sign_jwt<T: Serialize>(state: &State, claims: &T) -> ApiResult<String> {
    let input = keys::signing_input(&state.config.signing_kid, claims);
    let signed = state
        .kms
        .sign()
        .key_id(&state.config.signing_key_arn)
        .message(Blob::new(input.as_bytes()))
        .message_type(MessageType::Raw)
        .signing_algorithm(SigningAlgorithmSpec::RsassaPkcs1V15Sha256)
        .send()
        .await
        .map_err(ApiError::internal)?;
    let signature = signed
        .signature()
        .ok_or_else(|| ApiError::internal("KMS returned no signature"))?;
    Ok(keys::assemble(&input, signature.as_ref()))
}

/// JWKS for the key issuer, read once per container from KMS.
pub async fn jwks(Extract(state): Extract<Arc<State>>) -> ApiResult<Json<serde_json::Value>> {
    let document = state
        .jwks
        .get_or_try_init(|| async {
            let public = state
                .kms
                .get_public_key()
                .key_id(&state.config.signing_key_arn)
                .send()
                .await
                .map_err(ApiError::internal)?;
            let der = public
                .public_key()
                .ok_or_else(|| ApiError::internal("KMS returned no public key"))?;
            keys::jwks(&state.config.signing_kid, der.as_ref()).map_err(ApiError::internal)
        })
        .await?;
    Ok(Json(document.clone()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key() -> KeyRecord {
        KeyRecord {
            id: "abcdefghijklmnop".into(),
            owner_username: "user".into(),
            owner_sub: "sub".into(),
            name: "k".into(),
            apps: vec!["arconis".into()],
            scopes: vec![],
            created_at: 0,
            expires_at: 100,
            revoked_at: None,
            last_used_at: None,
            secret_hash: String::new(),
        }
    }

    #[test]
    fn usable_key_for_its_app() {
        assert_eq!(unusable(&key(), "arconis", 50), None);
    }

    #[test]
    fn refuses_revoked_expired_and_other_apps() {
        let revoked = KeyRecord {
            revoked_at: Some(10),
            ..key()
        };
        assert_eq!(unusable(&revoked, "arconis", 50), Some("revoked"));
        assert_eq!(unusable(&key(), "arconis", 100), Some("expired"));
        assert_eq!(unusable(&key(), "sulion", 50), Some("app not on key"));
    }

    #[test]
    fn resolves_app_roles_for_regular_and_platform_owner_keys() {
        let record = crate::store::AccessRecord {
            username: "user".into(),
            email: None,
            display_name: None,
            apps: std::collections::HashMap::from([
                ("voltaflora".into(), "admin".into()),
                ("sulion".into(), "member".into()),
            ]),
        };
        assert_eq!(
            app_roles_for_key("voltaflora", Some(&record), false),
            vec!["voltaflora:admin"]
        );
        assert_eq!(
            app_roles_for_key("arconis", Some(&record), false),
            Vec::<String>::new()
        );
        assert_eq!(
            app_roles_for_key("voltaflora", None, true),
            vec!["voltaflora:admin"]
        );

        let owner_key = KeyRecord {
            owner_sub: "owner-uuid".into(),
            owner_username: "owner-uuid".into(),
            ..key()
        };
        assert!(is_platform_owner(&owner_key, Some("owner-uuid")));
        assert!(!is_platform_owner(&owner_key, Some("other-uuid")));
    }
}

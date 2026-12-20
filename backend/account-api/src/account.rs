//! The signed-in account's own apps, MFA status and API keys.

use crate::caller::Caller;
use crate::error::{ApiError, ApiResult};
use crate::store::{AccessRecord, KeyRecord};
use crate::{now, State};
use access::{Policy, Registry};
use axum::extract::{Path, State as Extract};
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use serde::{Deserialize, Serialize};
use std::sync::Arc;

const MAX_KEY_DAYS: u64 = 365;
const SELF_SERVE_ROLE: &str = "member";

struct Account {
    caller: Caller,
    operator: bool,
    record: AccessRecord,
    registry: Registry,
    mfa_required: bool,
    mfa_enrolled: bool,
    federated: bool,
    email: Option<String>,
    display_name: Option<String>,
}

async fn load(state: &State, headers: &HeaderMap) -> ApiResult<Account> {
    let caller = Caller::from_headers(headers)?;
    let owner_subject = state.owner_subject().await;
    let operator = caller.is_operator_with_owner(owner_subject.as_deref());
    let registry = state.registry().await?;
    let record = state
        .access(&caller.username)
        .await?
        .unwrap_or_else(|| AccessRecord {
            username: caller.username.clone(),
            ..AccessRecord::default()
        });
    let mfa_required = access::needs_mfa(&registry, &record.grants()) || operator;
    let status = state.user_status(&caller.username).await?;
    let email = status.email.or_else(|| record.email.clone());
    let display_name = record
        .display_name
        .clone()
        .or(status.display_name)
        .or_else(|| email.clone());
    Ok(Account {
        caller,
        operator,
        record,
        registry,
        mfa_required,
        mfa_enrolled: status.mfa_enrolled,
        federated: status.federated,
        email,
        display_name,
    })
}

/// Loads the account and refuses it until required MFA is set up. The account
/// app is the one app such accounts may open without MFA, so everything but
/// enrollment is gated here.
async fn load_enrolled(state: &State, headers: &HeaderMap) -> ApiResult<Account> {
    let account = load(state, headers).await?;
    if account.mfa_required && !account.mfa_enrolled {
        return Err(ApiError::Forbidden("mfa_required"));
    }
    Ok(account)
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Me {
    username: String,
    email: Option<String>,
    display_name: Option<String>,
    operator: bool,
    mfa_required: bool,
    mfa_enrolled: bool,
    federated: bool,
}

pub async fn me(Extract(state): Extract<Arc<State>>, headers: HeaderMap) -> ApiResult<Json<Me>> {
    let account = load(&state, &headers).await?;
    Ok(Json(Me {
        operator: account.operator,
        username: account.caller.username,
        email: account.email,
        display_name: account.display_name,
        mfa_required: account.mfa_required,
        mfa_enrolled: account.mfa_enrolled,
        federated: account.federated,
    }))
}

#[derive(Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AppView {
    key: String,
    name: String,
    url: Option<String>,
    policy: Policy,
    granted: bool,
    /// The account may add or remove the app itself.
    self_serve: bool,
}

/// Apps the account sees: open and self-serve apps, plus any app it is
/// granted. Granted-only and hidden apps stay out of sight otherwise.
pub fn visible_apps(registry: &Registry, record: &AccessRecord) -> Vec<AppView> {
    let mut keys: Vec<&String> = registry.apps.keys().chain(record.apps.keys()).collect();
    keys.sort();
    keys.dedup();
    keys.into_iter()
        .filter_map(|key| {
            let entry = registry.entry(key);
            let granted = record.apps.contains_key(key);
            let listed = granted || matches!(entry.policy, Policy::Open | Policy::SelfServe);
            (listed && !entry.enrollment).then(|| AppView {
                key: key.clone(),
                name: entry.name.clone().unwrap_or_else(|| key.clone()),
                url: entry.resource.clone(),
                policy: entry.policy,
                granted: granted || entry.policy == Policy::Open,
                self_serve: entry.policy == Policy::SelfServe,
            })
        })
        .collect()
}

/// Every registry app but the account app, for the operator granting access.
pub fn registry_apps(registry: &Registry) -> Vec<AppView> {
    let mut views: Vec<AppView> = registry
        .apps
        .iter()
        .filter(|(_, entry)| !entry.enrollment)
        .map(|(key, entry)| AppView {
            key: key.clone(),
            name: entry.name.clone().unwrap_or_else(|| key.clone()),
            url: entry.resource.clone(),
            policy: entry.policy,
            granted: false,
            self_serve: entry.policy == Policy::SelfServe,
        })
        .collect();
    views.sort_by(|a, b| a.key.cmp(&b.key));
    views
}

pub async fn apps(
    Extract(state): Extract<Arc<State>>,
    headers: HeaderMap,
) -> ApiResult<Json<Vec<AppView>>> {
    let account = load(&state, &headers).await?;
    Ok(Json(visible_apps(&account.registry, &account.record)))
}

pub async fn add_app(
    Extract(state): Extract<Arc<State>>,
    headers: HeaderMap,
    Path(app): Path<String>,
) -> ApiResult<StatusCode> {
    let mut account = load_enrolled(&state, &headers).await?;
    if account.registry.apps.get(&app).map(|e| e.policy) != Some(Policy::SelfServe) {
        return Err(ApiError::Forbidden("not_self_serve"));
    }
    account.record.apps.insert(app, SELF_SERVE_ROLE.to_string());
    state.put_access(&account.record).await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn remove_app(
    Extract(state): Extract<Arc<State>>,
    headers: HeaderMap,
    Path(app): Path<String>,
) -> ApiResult<StatusCode> {
    let mut account = load_enrolled(&state, &headers).await?;
    if account.registry.apps.get(&app).map(|e| e.policy) != Some(Policy::SelfServe) {
        return Err(ApiError::Forbidden("not_self_serve"));
    }
    account.record.apps.remove(&app);
    state.put_access(&account.record).await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn list_keys(
    Extract(state): Extract<Arc<State>>,
    headers: HeaderMap,
) -> ApiResult<Json<Vec<KeyRecord>>> {
    let account = load_enrolled(&state, &headers).await?;
    Ok(Json(state.keys_of(&account.caller.username).await?))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateKey {
    pub name: String,
    pub apps: Vec<String>,
    #[serde(default)]
    pub scopes: Vec<String>,
    pub expires_in_days: u64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CreatedKey {
    /// Shown once; only its hash is stored.
    key: String,
    #[serde(flatten)]
    record: KeyRecord,
}

/// Checks a key request against what the account may use.
pub fn validate_key_request(
    request: &CreateKey,
    registry: &Registry,
    record: &AccessRecord,
) -> ApiResult<()> {
    let name = request.name.trim();
    if name.is_empty() || name.chars().count() > 64 {
        return Err(ApiError::BadRequest(
            "name must be 1 to 64 characters".into(),
        ));
    }
    if request.expires_in_days == 0 || request.expires_in_days > MAX_KEY_DAYS {
        return Err(ApiError::BadRequest(format!(
            "expiry must be 1 to {MAX_KEY_DAYS} days"
        )));
    }
    if request.apps.is_empty() {
        return Err(ApiError::BadRequest("choose at least one app".into()));
    }
    let grants = record.grants();
    for app in &request.apps {
        let entry = registry.entry(app);
        if entry.resource.is_none() || access::admit_app(app, registry, &grants).is_err() {
            return Err(ApiError::BadRequest(format!(
                "{app} cannot be used with keys"
            )));
        }
    }
    let allowed = |scope: &String| {
        request
            .apps
            .iter()
            .any(|app| registry.entry(app).scopes.contains(scope))
    };
    if let Some(scope) = request.scopes.iter().find(|s| !allowed(s)) {
        return Err(ApiError::BadRequest(format!(
            "scope {scope} is not offered by the chosen apps"
        )));
    }
    Ok(())
}

pub async fn create_key(
    Extract(state): Extract<Arc<State>>,
    headers: HeaderMap,
    Json(request): Json<CreateKey>,
) -> ApiResult<Json<CreatedKey>> {
    let account = load_enrolled(&state, &headers).await?;
    validate_key_request(&request, &account.registry, &account.record)?;
    let generated = keys::generate(&mut rand::thread_rng());
    let created_at = now();
    let mut apps = request.apps;
    apps.sort();
    apps.dedup();
    let record = KeyRecord {
        id: generated.id,
        owner_username: account.caller.username,
        owner_sub: account.caller.sub,
        name: request.name.trim().to_string(),
        apps,
        scopes: request.scopes,
        created_at,
        expires_at: created_at + request.expires_in_days * 86_400,
        revoked_at: None,
        last_used_at: None,
        secret_hash: generated.secret_hash,
    };
    state.put_key(&record).await?;
    Ok(Json(CreatedKey {
        key: generated.full,
        record,
    }))
}

pub async fn revoke_key(
    Extract(state): Extract<Arc<State>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> ApiResult<StatusCode> {
    let account = load_enrolled(&state, &headers).await?;
    state
        .stamp_key(&id, "revokedAt", now(), Some(&account.caller.username))
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests;

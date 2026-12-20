//! Operator administration of accounts and app grants. Ported from
//! ahara-business (app_authorization_routes.rs and shared/app_authorizations.rs)
//! with the same table shape and behavior.

use crate::caller::Caller;
use crate::error::{ApiError, ApiResult};
use crate::store::{access_from_item, AccessRecord};
use crate::State;
use aws_sdk_cognitoidentityprovider::types::{AttributeType, MessageActionType};
use axum::extract::{Path, State as Extract};
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use serde::Deserialize;
use std::collections::HashMap;
use std::sync::Arc;

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpsertUser {
    pub password: Option<String>,
    pub email: Option<String>,
    pub display_name: Option<String>,
    #[serde(default)]
    pub apps: HashMap<String, String>,
}

async fn require_operator(state: &State, headers: &HeaderMap) -> ApiResult<Caller> {
    let caller = Caller::from_headers(headers)?;
    let owner_subject = state.owner_subject().await;
    if !caller.is_operator_with_owner(owner_subject.as_deref()) {
        return Err(ApiError::Forbidden("operator_only"));
    }
    // Operators always need MFA, so an unenrolled operator session can only
    // enroll.
    if !state.mfa_enrolled(&caller.username).await? {
        return Err(ApiError::Forbidden("mfa_required"));
    }
    Ok(caller)
}

pub async fn list_users(
    Extract(state): Extract<Arc<State>>,
    headers: HeaderMap,
) -> ApiResult<Json<Vec<AccessRecord>>> {
    require_operator(&state, &headers).await?;
    let mut stored = Vec::new();
    let mut pages = state
        .ddb
        .scan()
        .table_name(&state.config.access_table)
        .into_paginator()
        .items()
        .send();
    while let Some(item) = pages.next().await {
        if let Some(record) = access_from_item(&item.map_err(ApiError::internal)?) {
            stored.push(record);
        }
    }
    let cognito_users = state.list_cognito_users().await?;
    Ok(Json(merge_users(cognito_users, stored)))
}

/// Combines live Cognito pool users with stored DynamoDB grant records so
/// every account in the pool is visible and editable by its canonical username
/// (UUID on email-first pools). Legacy grant rows whose email matches a live
/// Cognito user are folded onto that user and suppressed so they never show up
/// as duplicates even after a canonical row is written.
fn merge_users(cognito_users: Vec<AccessRecord>, stored: Vec<AccessRecord>) -> Vec<AccessRecord> {
    let mut by_username: HashMap<String, AccessRecord> = stored
        .into_iter()
        .map(|record| (record.username.clone(), record))
        .collect();
    let mut email_to_keys: HashMap<String, Vec<String>> = HashMap::new();
    for record in by_username.values() {
        if let Some(email) = &record.email {
            email_to_keys
                .entry(email.to_ascii_lowercase())
                .or_default()
                .push(record.username.clone());
        }
    }

    let mut merged = Vec::with_capacity(cognito_users.len() + by_username.len());
    for mut user in cognito_users {
        let canonical = by_username.remove(&user.username);
        let legacy = user
            .email
            .as_ref()
            .and_then(|email| email_to_keys.remove(&email.to_ascii_lowercase()))
            .into_iter()
            .flatten()
            .filter_map(|key| by_username.remove(&key))
            .next();
        if let Some(grants) = canonical.or(legacy) {
            user.apps = grants.apps;
            if grants.display_name.is_some() {
                user.display_name = grants.display_name;
            }
            if user.email.is_none() {
                user.email = grants.email;
            }
        }
        merged.push(user);
    }
    merged.extend(by_username.into_values());
    merged.sort_by_key(|u| {
        u.display_name
            .as_deref()
            .or(u.email.as_deref())
            .unwrap_or(&u.username)
            .to_ascii_lowercase()
    });
    merged
}

/// Every registry app the operator may grant, granted to the caller or not.
pub async fn list_apps(
    Extract(state): Extract<Arc<State>>,
    headers: HeaderMap,
) -> ApiResult<Json<Vec<crate::account::AppView>>> {
    require_operator(&state, &headers).await?;
    Ok(Json(crate::account::registry_apps(
        &state.registry().await?,
    )))
}

pub async fn upsert_user(
    Extract(state): Extract<Arc<State>>,
    headers: HeaderMap,
    Path(username): Path<String>,
    Json(request): Json<UpsertUser>,
) -> ApiResult<Json<AccessRecord>> {
    require_operator(&state, &headers).await?;
    let password = request.password.clone().and_then(optional_text);
    let mut record = record_from_request(&username, request)?;
    let requested = record.username.clone();
    let canonical = ensure_cognito_user(&state, &record, password.as_deref()).await?;
    if record.email.is_none() && record.username.contains('@') {
        record.email = Some(record.username.clone());
    }
    record.username = canonical.clone();
    state.put_access(&record).await?;
    delete_stale_rows(&state, &canonical, &requested, record.email.as_deref()).await;
    Ok(Json(record))
}

async fn delete_stale_rows(state: &State, canonical: &str, requested: &str, email: Option<&str>) {
    let mut stale_keys = Vec::new();
    if canonical != requested {
        stale_keys.push(requested.to_owned());
    }
    if let Some(target_email) = email {
        let mut pages = state
            .ddb
            .scan()
            .table_name(&state.config.access_table)
            .into_paginator()
            .items()
            .send();
        while let Some(Ok(item)) = pages.next().await {
            if let Some(existing) = access_from_item(&item) {
                if existing.username != canonical
                    && existing
                        .email
                        .as_deref()
                        .is_some_and(|e| e.eq_ignore_ascii_case(target_email))
                    && !stale_keys.contains(&existing.username)
                {
                    stale_keys.push(existing.username);
                }
            }
        }
    }
    for key in stale_keys {
        let _ = state
            .ddb
            .delete_item()
            .table_name(&state.config.access_table)
            .key("username", aws_sdk_dynamodb::types::AttributeValue::S(key))
            .send()
            .await;
    }
}

pub async fn delete_user(
    Extract(state): Extract<Arc<State>>,
    headers: HeaderMap,
    Path(username): Path<String>,
) -> ApiResult<StatusCode> {
    require_operator(&state, &headers).await?;
    let username = normalize_username(&username)?;
    state
        .ddb
        .delete_item()
        .table_name(&state.config.access_table)
        .key(
            "username",
            aws_sdk_dynamodb::types::AttributeValue::S(username.clone()),
        )
        .send()
        .await
        .map_err(ApiError::internal)?;
    let disabled = state
        .cognito
        .admin_disable_user()
        .user_pool_id(&state.config.user_pool_id)
        .username(&username)
        .send()
        .await;
    match disabled {
        Ok(_) => Ok(StatusCode::NO_CONTENT),
        Err(err)
            if err
                .as_service_error()
                .is_some_and(|e| e.is_user_not_found_exception()) =>
        {
            Ok(StatusCode::NO_CONTENT)
        }
        Err(err) => Err(ApiError::internal(err)),
    }
}

async fn find_cognito_user(state: &State, lookup: &str) -> ApiResult<Option<String>> {
    let pool = &state.config.user_pool_id;
    match state
        .cognito
        .admin_get_user()
        .user_pool_id(pool)
        .username(lookup)
        .send()
        .await
    {
        Ok(found) => Ok(Some(found.username().to_owned())),
        Err(err)
            if err
                .as_service_error()
                .is_some_and(|e| e.is_user_not_found_exception()) =>
        {
            Ok(None)
        }
        Err(err) => Err(ApiError::internal(err)),
    }
}

async fn ensure_cognito_user(
    state: &State,
    record: &AccessRecord,
    password: Option<&str>,
) -> ApiResult<String> {
    let pool = &state.config.user_pool_id;
    let found = match find_cognito_user(state, &record.username).await? {
        Some(username) => Some(username),
        None => match record.email.as_deref() {
            Some(email) if email != record.username => find_cognito_user(state, email).await?,
            _ => None,
        },
    };
    if let Some(canonical) = found {
        state
            .cognito
            .admin_enable_user()
            .user_pool_id(pool)
            .username(&canonical)
            .send()
            .await
            .map_err(ApiError::internal)?;
        return Ok(canonical);
    }
    create_cognito_user(state, record, password).await
}

async fn create_cognito_user(
    state: &State,
    record: &AccessRecord,
    password: Option<&str>,
) -> ApiResult<String> {
    let password = password
        .ok_or_else(|| ApiError::BadRequest("password is required for new users".into()))?;
    let pool = &state.config.user_pool_id;
    let email = record.email.as_deref().or_else(|| {
        record
            .username
            .contains('@')
            .then_some(record.username.as_str())
    });
    let login_name = email.unwrap_or(&record.username);
    let mut create = state
        .cognito
        .admin_create_user()
        .user_pool_id(pool)
        .username(login_name)
        .message_action(MessageActionType::Suppress);
    if let Some(email) = email {
        create = create
            .user_attributes(attribute("email", email))
            .user_attributes(attribute("email_verified", "true"));
    }
    if let Some(name) = &record.display_name {
        create = create.user_attributes(attribute("name", name));
    }
    let created = create.send().await.map_err(ApiError::internal)?;
    let canonical = created
        .user()
        .and_then(|u| u.username())
        .map(str::to_owned)
        .unwrap_or_else(|| login_name.to_owned());
    state
        .cognito
        .admin_set_user_password()
        .user_pool_id(pool)
        .username(&canonical)
        .password(password)
        .permanent(true)
        .send()
        .await
        .map_err(ApiError::internal)?;
    Ok(canonical)
}

pub fn record_from_request(username: &str, request: UpsertUser) -> ApiResult<AccessRecord> {
    let username = normalize_username(username)?;
    let mut apps = HashMap::new();
    for (key, role) in request.apps {
        let (key, role) = (key.trim().to_string(), role.trim().to_string());
        match (key.is_empty(), role.is_empty()) {
            (true, true) => continue,
            (false, false) => apps.insert(key, role),
            _ => {
                return Err(ApiError::BadRequest(
                    "app keys and roles must be non-empty".into(),
                ))
            }
        };
    }
    Ok(AccessRecord {
        email: request.email.and_then(optional_text),
        display_name: request
            .display_name
            .and_then(optional_text)
            .or(Some(username.clone())),
        username,
        apps,
    })
}

fn normalize_username(username: &str) -> ApiResult<String> {
    let trimmed = username.trim();
    if trimmed.is_empty() {
        return Err(ApiError::BadRequest("username is required".into()));
    }
    if trimmed.contains('"') {
        return Err(ApiError::BadRequest(
            "username contains invalid characters".into(),
        ));
    }
    Ok(trimmed.to_string())
}

fn optional_text(value: String) -> Option<String> {
    let trimmed = value.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_string())
}

fn attribute(name: &str, value: &str) -> AttributeType {
    AttributeType::builder()
        .name(name)
        .value(value)
        .build()
        .expect("static Cognito attribute names are valid")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(apps: &[(&str, &str)]) -> UpsertUser {
        UpsertUser {
            password: None,
            email: Some("  ".into()),
            display_name: None,
            apps: apps
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
        }
    }

    #[test]
    fn record_trims_and_defaults_like_the_original() {
        let record =
            record_from_request(" user ", request(&[(" sulion ", " admin "), ("", "")])).unwrap();
        assert_eq!(record.username, "user");
        assert_eq!(record.email, None);
        assert_eq!(record.display_name.as_deref(), Some("user"));
        assert_eq!(
            record.apps,
            HashMap::from([("sulion".into(), "admin".into())])
        );
    }

    #[test]
    fn record_rejects_half_empty_grants_and_bad_usernames() {
        assert!(record_from_request("user", request(&[("sulion", " ")])).is_err());
        assert!(record_from_request(" ", request(&[])).is_err());
        assert!(record_from_request("a\"b", request(&[])).is_err());
    }

    #[test]
    fn merge_users_folds_legacy_email_grants_onto_live_cognito_user() {
        let cognito = vec![
            AccessRecord {
                username: "04482438-uuid".into(),
                email: Some("chris@chris-arsenault.net".into()),
                display_name: Some("chris".into()),
                apps: HashMap::new(),
            },
            AccessRecord {
                username: "9999-uuid".into(),
                email: Some("alex@example.com".into()),
                display_name: Some("Alex".into()),
                apps: HashMap::new(),
            },
        ];
        let stored = vec![AccessRecord {
            username: "chris".into(),
            email: Some("chris@chris-arsenault.net".into()),
            display_name: Some("Chris".into()),
            apps: HashMap::from([("sulion".into(), "admin".into())]),
        }];
        let merged = merge_users(cognito, stored);
        assert_eq!(merged.len(), 2);
        assert_eq!(merged[0].username, "9999-uuid");
        assert_eq!(merged[1].username, "04482438-uuid");
        assert_eq!(merged[1].display_name.as_deref(), Some("Chris"));
        assert_eq!(
            merged[1].apps,
            HashMap::from([("sulion".into(), "admin".into())])
        );
    }

    #[test]
    fn merge_users_suppresses_legacy_row_when_canonical_row_already_exists() {
        let cognito = vec![AccessRecord {
            username: "04482438-uuid".into(),
            email: Some("chris@chris-arsenault.net".into()),
            display_name: Some("chris".into()),
            apps: HashMap::new(),
        }];
        let stored = vec![
            AccessRecord {
                username: "chris".into(),
                email: Some("chris@chris-arsenault.net".into()),
                display_name: Some("chris".into()),
                apps: HashMap::from([("sulion".into(), "admin".into())]),
            },
            AccessRecord {
                username: "04482438-uuid".into(),
                email: Some("chris@chris-arsenault.net".into()),
                display_name: Some("Chris".into()),
                apps: HashMap::from([("voltaflora".into(), "admin".into())]),
            },
        ];
        let merged = merge_users(cognito, stored);
        assert_eq!(merged.len(), 1);
        assert_eq!(merged[0].username, "04482438-uuid");
        assert_eq!(merged[0].display_name.as_deref(), Some("Chris"));
        assert_eq!(
            merged[0].apps,
            HashMap::from([("voltaflora".into(), "admin".into())])
        );
    }
}

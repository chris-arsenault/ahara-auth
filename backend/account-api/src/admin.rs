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
    let mut users = Vec::new();
    let mut pages = state
        .ddb
        .scan()
        .table_name(&state.config.access_table)
        .into_paginator()
        .items()
        .send();
    while let Some(item) = pages.next().await {
        if let Some(record) = access_from_item(&item.map_err(ApiError::internal)?) {
            users.push(record);
        }
    }
    users.sort_by(|a, b| a.username.cmp(&b.username));
    Ok(Json(users))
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
    let canonical = ensure_cognito_user(&state, &record, password.as_deref()).await?;
    if record.email.is_none() && record.username.contains('@') {
        record.email = Some(record.username.clone());
    }
    record.username = canonical;
    state.put_access(&record).await?;
    Ok(Json(record))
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

async fn ensure_cognito_user(
    state: &State,
    record: &AccessRecord,
    password: Option<&str>,
) -> ApiResult<String> {
    let pool = &state.config.user_pool_id;
    let existing = state
        .cognito
        .admin_get_user()
        .user_pool_id(pool)
        .username(&record.username)
        .send()
        .await;
    match existing {
        Ok(found) => {
            let canonical = found.username().to_owned();
            state
                .cognito
                .admin_enable_user()
                .user_pool_id(pool)
                .username(&canonical)
                .send()
                .await
                .map_err(ApiError::internal)?;
            Ok(canonical)
        }
        Err(err)
            if err
                .as_service_error()
                .is_some_and(|e| e.is_user_not_found_exception()) =>
        {
            create_cognito_user(state, record, password).await
        }
        Err(err) => Err(ApiError::internal(err)),
    }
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
    let mut create = state
        .cognito
        .admin_create_user()
        .user_pool_id(pool)
        .username(&record.username)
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
        .unwrap_or_else(|| record.username.clone());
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
}

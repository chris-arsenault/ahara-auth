//! DynamoDB, SSM and Cognito access for the account API.

use crate::error::{ApiError, ApiResult};
use crate::State;
use access::{Grants, Registry};
use aws_sdk_cognitoidentityprovider::types::UserStatusType;
use aws_sdk_dynamodb::types::AttributeValue;
use serde::Serialize;
use std::collections::HashMap;
use std::time::{Duration, Instant};

const OWNER_SUBJECT_CACHE_TTL: Duration = Duration::from_secs(300);

type Item = HashMap<String, AttributeValue>;

/// One account's app grants: app key to role.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AccessRecord {
    pub username: String,
    pub email: Option<String>,
    pub display_name: Option<String>,
    pub apps: HashMap<String, String>,
}

impl AccessRecord {
    pub fn grants(&self) -> Grants {
        self.apps.keys().cloned().collect()
    }
}

/// A stored API key. The secret itself is never stored.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct KeyRecord {
    pub id: String,
    #[serde(skip)]
    pub owner_username: String,
    #[serde(skip)]
    pub owner_sub: String,
    pub name: String,
    pub apps: Vec<String>,
    pub scopes: Vec<String>,
    pub created_at: u64,
    pub expires_at: u64,
    pub revoked_at: Option<u64>,
    pub last_used_at: Option<u64>,
    #[serde(skip)]
    pub secret_hash: String,
}

fn s(item: &Item, key: &str) -> Option<String> {
    item.get(key).and_then(|v| v.as_s().ok()).cloned()
}

fn n(item: &Item, key: &str) -> Option<u64> {
    item.get(key)
        .and_then(|v| v.as_n().ok())
        .and_then(|v| v.parse().ok())
}

fn list(item: &Item, key: &str) -> Vec<String> {
    item.get(key)
        .and_then(|v| v.as_l().ok())
        .map(|values| {
            values
                .iter()
                .filter_map(|v| v.as_s().ok().cloned())
                .collect()
        })
        .unwrap_or_default()
}

fn list_attr(values: &[String]) -> AttributeValue {
    AttributeValue::L(values.iter().cloned().map(AttributeValue::S).collect())
}

fn num(value: u64) -> AttributeValue {
    AttributeValue::N(value.to_string())
}

pub fn access_from_item(item: &Item) -> Option<AccessRecord> {
    let apps = item
        .get("apps")
        .and_then(|v| v.as_m().ok())
        .map(|apps| {
            apps.iter()
                .filter_map(|(k, v)| v.as_s().ok().map(|role| (k.clone(), role.clone())))
                .collect()
        })
        .unwrap_or_default();
    Some(AccessRecord {
        username: s(item, "username")?,
        email: s(item, "email"),
        display_name: s(item, "displayName"),
        apps,
    })
}

pub fn access_to_item(record: &AccessRecord) -> Item {
    let mut item = Item::from([(
        "username".into(),
        AttributeValue::S(record.username.clone()),
    )]);
    if let Some(email) = &record.email {
        item.insert("email".into(), AttributeValue::S(email.clone()));
    }
    if let Some(name) = &record.display_name {
        item.insert("displayName".into(), AttributeValue::S(name.clone()));
    }
    let apps = record
        .apps
        .iter()
        .map(|(k, v)| (k.clone(), AttributeValue::S(v.clone())))
        .collect();
    item.insert("apps".into(), AttributeValue::M(apps));
    item
}

pub fn key_from_item(item: &Item) -> Option<KeyRecord> {
    Some(KeyRecord {
        id: s(item, "id")?,
        owner_username: s(item, "ownerUsername")?,
        owner_sub: s(item, "ownerSub")?,
        name: s(item, "name").unwrap_or_default(),
        apps: list(item, "apps"),
        scopes: list(item, "scopes"),
        created_at: n(item, "createdAt")?,
        expires_at: n(item, "expiresAt")?,
        revoked_at: n(item, "revokedAt"),
        last_used_at: n(item, "lastUsedAt"),
        secret_hash: s(item, "secretHash")?,
    })
}

pub fn key_to_item(key: &KeyRecord) -> Item {
    Item::from([
        ("id".into(), AttributeValue::S(key.id.clone())),
        (
            "ownerUsername".into(),
            AttributeValue::S(key.owner_username.clone()),
        ),
        ("ownerSub".into(), AttributeValue::S(key.owner_sub.clone())),
        ("name".into(), AttributeValue::S(key.name.clone())),
        ("apps".into(), list_attr(&key.apps)),
        ("scopes".into(), list_attr(&key.scopes)),
        ("createdAt".into(), num(key.created_at)),
        ("expiresAt".into(), num(key.expires_at)),
        (
            "secretHash".into(),
            AttributeValue::S(key.secret_hash.clone()),
        ),
    ])
}

/// Cognito-side status for an account: whether MFA is enrolled, whether it
/// exists only as an unlinked external-provider user, and its profile fields.
pub struct CognitoUserStatus {
    pub mfa_enrolled: bool,
    pub federated: bool,
    pub email: Option<String>,
    pub display_name: Option<String>,
}

fn cognito_attr(
    attrs: &[aws_sdk_cognitoidentityprovider::types::AttributeType],
    name: &str,
) -> Option<String> {
    attrs
        .iter()
        .find(|a| a.name() == name)
        .and_then(|a| a.value())
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .map(str::to_owned)
}

impl State {
    pub async fn registry(&self) -> ApiResult<Registry> {
        let param = self
            .ssm
            .get_parameter()
            .name(&self.config.registry_param)
            .send()
            .await
            .map_err(ApiError::internal)?;
        let value = param
            .parameter()
            .and_then(|p| p.value())
            .unwrap_or_default();
        serde_json::from_str(value).map_err(ApiError::internal)
    }

    pub async fn owner_subject(&self) -> Option<String> {
        let param_name = self.config.owner_subject_param.as_deref()?;
        let mut guard = self.owner_subject.lock().await;
        if let Some((loaded, value)) = guard.as_ref() {
            if loaded.elapsed() < OWNER_SUBJECT_CACHE_TTL {
                return Some(value.clone());
            }
        }
        let value = self
            .ssm
            .get_parameter()
            .name(param_name)
            .send()
            .await
            .ok()?
            .parameter()
            .and_then(|p| p.value())
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())?;
        *guard = Some((Instant::now(), value.clone()));
        Some(value)
    }

    pub async fn access(&self, username: &str) -> ApiResult<Option<AccessRecord>> {
        let result = self
            .ddb
            .get_item()
            .table_name(&self.config.access_table)
            .consistent_read(true)
            .key("username", AttributeValue::S(username.to_string()))
            .send()
            .await
            .map_err(ApiError::internal)?;
        Ok(result.item().and_then(access_from_item))
    }

    pub async fn put_access(&self, record: &AccessRecord) -> ApiResult<()> {
        self.ddb
            .put_item()
            .table_name(&self.config.access_table)
            .set_item(Some(access_to_item(record)))
            .send()
            .await
            .map_err(ApiError::internal)?;
        Ok(())
    }

    pub async fn user_status(&self, username: &str) -> ApiResult<CognitoUserStatus> {
        let user = self
            .cognito
            .admin_get_user()
            .user_pool_id(&self.config.user_pool_id)
            .username(username)
            .send()
            .await
            .map_err(ApiError::internal)?;
        let attrs = user.user_attributes();
        Ok(CognitoUserStatus {
            mfa_enrolled: !user.user_mfa_setting_list().is_empty(),
            federated: user.user_status() == Some(&UserStatusType::ExternalProvider),
            email: cognito_attr(attrs, "email"),
            display_name: cognito_attr(attrs, "name"),
        })
    }

    pub async fn list_cognito_users(&self) -> ApiResult<Vec<AccessRecord>> {
        let mut users = Vec::new();
        let mut pagination_token: Option<String> = None;
        loop {
            let mut req = self
                .cognito
                .list_users()
                .user_pool_id(&self.config.user_pool_id);
            if let Some(token) = pagination_token.as_deref() {
                req = req.pagination_token(token);
            }
            let page = req.send().await.map_err(ApiError::internal)?;
            for user in page.users() {
                let Some(username) = user.username().map(str::to_owned) else {
                    continue;
                };
                let attrs = user.attributes();
                let email = cognito_attr(attrs, "email");
                let display_name = cognito_attr(attrs, "name").or_else(|| email.clone());
                users.push(AccessRecord {
                    username,
                    email,
                    display_name,
                    apps: HashMap::new(),
                });
            }
            pagination_token = page.pagination_token().map(str::to_owned);
            if pagination_token.is_none() {
                break;
            }
        }
        Ok(users)
    }

    pub async fn mfa_enrolled(&self, username: &str) -> ApiResult<bool> {
        Ok(self.user_status(username).await?.mfa_enrolled)
    }

    pub async fn key(&self, id: &str) -> ApiResult<Option<KeyRecord>> {
        let result = self
            .ddb
            .get_item()
            .table_name(&self.config.keys_table)
            .consistent_read(true)
            .key("id", AttributeValue::S(id.to_string()))
            .send()
            .await
            .map_err(ApiError::internal)?;
        Ok(result.item().and_then(key_from_item))
    }

    pub async fn put_key(&self, key: &KeyRecord) -> ApiResult<()> {
        self.ddb
            .put_item()
            .table_name(&self.config.keys_table)
            .set_item(Some(key_to_item(key)))
            .condition_expression("attribute_not_exists(id)")
            .send()
            .await
            .map_err(ApiError::internal)?;
        Ok(())
    }

    pub async fn keys_of(&self, username: &str) -> ApiResult<Vec<KeyRecord>> {
        let result = self
            .ddb
            .query()
            .table_name(&self.config.keys_table)
            .index_name("by-owner")
            .key_condition_expression("ownerUsername = :owner")
            .expression_attribute_values(":owner", AttributeValue::S(username.to_string()))
            .send()
            .await
            .map_err(ApiError::internal)?;
        let mut keys: Vec<_> = result.items().iter().filter_map(key_from_item).collect();
        keys.sort_by_key(|key| std::cmp::Reverse(key.created_at));
        Ok(keys)
    }

    /// Sets a timestamp attribute on a key. `owner` restricts the write to the
    /// key's owner.
    pub async fn stamp_key(
        &self,
        id: &str,
        attribute: &str,
        at: u64,
        owner: Option<&str>,
    ) -> ApiResult<()> {
        let mut update = self
            .ddb
            .update_item()
            .table_name(&self.config.keys_table)
            .key("id", AttributeValue::S(id.to_string()))
            .update_expression("SET #a = :at")
            .expression_attribute_names("#a", attribute)
            .expression_attribute_values(":at", num(at));
        update = match owner {
            Some(owner) => update
                .condition_expression("ownerUsername = :owner")
                .expression_attribute_values(":owner", AttributeValue::S(owner.to_string())),
            None => update.condition_expression("attribute_exists(id)"),
        };
        update.send().await.map_err(|err| {
            if err
                .as_service_error()
                .is_some_and(|e| e.is_conditional_check_failed_exception())
            {
                ApiError::NotFound
            } else {
                ApiError::internal(err)
            }
        })?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_round_trips_through_an_item() {
        let key = KeyRecord {
            id: "abcdefghijklmnop".into(),
            owner_username: "user".into(),
            owner_sub: "sub".into(),
            name: "laptop".into(),
            apps: vec!["arconis".into()],
            scopes: vec!["read".into()],
            created_at: 10,
            expires_at: 20,
            revoked_at: None,
            last_used_at: None,
            secret_hash: "hash".into(),
        };
        assert_eq!(key_from_item(&key_to_item(&key)), Some(key.clone()));
        let listed = serde_json::to_value(&key).unwrap();
        assert!(listed.get("secretHash").is_none());
        assert!(listed.get("ownerSub").is_none());
    }

    #[test]
    fn access_round_trips_in_the_existing_table_shape() {
        let record = AccessRecord {
            username: "user".into(),
            email: Some("u@example.com".into()),
            display_name: Some("User".into()),
            apps: HashMap::from([("sulion".into(), "member".into())]),
        };
        let item = access_to_item(&record);
        assert!(item.contains_key("displayName"));
        assert_eq!(access_from_item(&item), Some(record));
    }
}

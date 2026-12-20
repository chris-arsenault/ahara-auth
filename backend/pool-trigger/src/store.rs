//! Loads the client map, app registry, grants and MFA status.
//!
//! The client map and registry change only on deploys; they are cached per
//! container for a few minutes. Grants and MFA status are read on every event
//! so a revocation applies to the next token.

use access::{AppRoles, ClientMap, Registry};
use aws_sdk_cognitoidentityprovider::types::{
    ProviderUserIdentifierType, UserStatusType, UserType,
};
use aws_sdk_cognitoidentityprovider::Client as CognitoClient;
use aws_sdk_dynamodb::{types::AttributeValue, Client as DdbClient};
use aws_sdk_ssm::Client as SsmClient;
use lambda_runtime::Error;
use serde::de::DeserializeOwned;
use std::env;
use std::time::{Duration, Instant};
use tokio::sync::{Mutex, OnceCell};

const CACHE_TTL: Duration = Duration::from_secs(300);

pub struct Clients {
    ssm: SsmClient,
    ddb: DdbClient,
    cognito: CognitoClient,
}

static CLIENTS: OnceCell<Clients> = OnceCell::const_new();

pub async fn clients() -> &'static Clients {
    CLIENTS
        .get_or_init(|| async {
            let config = aws_config::load_defaults(aws_config::BehaviorVersion::latest()).await;
            Clients {
                ssm: SsmClient::new(&config),
                ddb: DdbClient::new(&config),
                cognito: CognitoClient::new(&config),
            }
        })
        .await
}

struct Cached<T> {
    value: Mutex<Option<(Instant, T)>>,
}

impl<T: Clone + DeserializeOwned> Cached<T> {
    const fn new() -> Self {
        Self {
            value: Mutex::const_new(None),
        }
    }

    async fn get(&self, ssm: &SsmClient, param_env: &str) -> Result<T, Error> {
        let mut guard = self.value.lock().await;
        if let Some((loaded, value)) = guard.as_ref() {
            if loaded.elapsed() < CACHE_TTL {
                return Ok(value.clone());
            }
        }
        let value: T = serde_json::from_str(&parameter(ssm, param_env).await?)?;
        *guard = Some((Instant::now(), value.clone()));
        Ok(value)
    }
}

static CLIENT_MAP: Cached<ClientMap> = Cached::new();
static REGISTRY: Cached<Registry> = Cached::new();
static OWNER_SUBJECT: Cached<String> = Cached::new();

impl Cached<String> {
    async fn get_raw(&self, ssm: &SsmClient, param_env: &str) -> Result<String, Error> {
        let mut guard = self.value.lock().await;
        if let Some((loaded, value)) = guard.as_ref() {
            if loaded.elapsed() < CACHE_TTL {
                return Ok(value.clone());
            }
        }
        let value = parameter(ssm, param_env).await?;
        *guard = Some((Instant::now(), value.clone()));
        Ok(value)
    }
}

async fn parameter(ssm: &SsmClient, param_env: &str) -> Result<String, Error> {
    let name = env::var(param_env)?;
    let result = ssm.get_parameter().name(&name).send().await?;
    result
        .parameter()
        .and_then(|p| p.value())
        .map(str::to_string)
        .ok_or_else(|| format!("{param_env} has no value").into())
}

pub async fn client_map(clients: &Clients) -> Result<ClientMap, Error> {
    let mut map = CLIENT_MAP.get(&clients.ssm, "CLIENT_MAP_PARAM").await?;
    if let Ok(web_id) = env::var("WEB_CLIENT_ID") {
        if !web_id.trim().is_empty() {
            map.insert(web_id, access::SHARED_WEB_APP_KEY.to_string());
        }
    }
    Ok(map)
}

pub async fn registry(clients: &Clients) -> Result<Registry, Error> {
    REGISTRY.get(&clients.ssm, "REGISTRY_PARAM").await
}

/// Owner's Cognito subject UUID (from `/ahara/cognito/owner-subject`), used
/// alongside `BREAK_GLASS_USERNAME` so break-glass works on email-as-username
/// pools where `userName` is a UUID.
pub async fn owner_subject(clients: &Clients) -> Option<String> {
    if env::var("OWNER_SUBJECT_PARAM").is_err() {
        return None;
    }
    OWNER_SUBJECT
        .get_raw(&clients.ssm, "OWNER_SUBJECT_PARAM")
        .await
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
}

/// The account's granted app roles (`app_key -> role`), or `None` when it has
/// no access record.
pub async fn app_roles(clients: &Clients, username: &str) -> Result<Option<AppRoles>, Error> {
    let table_name = env::var("TABLE_NAME")?;
    let result = clients
        .ddb
        .get_item()
        .table_name(&table_name)
        .consistent_read(true)
        .key("username", AttributeValue::S(username.to_string()))
        .send()
        .await?;

    Ok(result
        .item()
        .and_then(|item| item.get("apps"))
        .and_then(|apps| apps.as_m().ok())
        .map(|apps| {
            apps.iter()
                .filter_map(|(k, v)| v.as_s().ok().map(|role| (k.clone(), role.clone())))
                .collect()
        }))
}

/// Whether the account has an MFA factor enabled.
pub async fn mfa_enrolled(
    clients: &Clients,
    user_pool_id: &str,
    username: &str,
) -> Result<bool, Error> {
    let user = clients
        .cognito
        .admin_get_user()
        .user_pool_id(user_pool_id)
        .username(username)
        .send()
        .await?;
    Ok(!user.user_mfa_setting_list().is_empty())
}

fn escape_cognito_filter(value: &str) -> String {
    value.replace('\\', "\\\\").replace('"', "\\\"")
}

fn attr<'a>(user: &'a UserType, name: &str) -> Option<&'a str> {
    user.attributes()
        .iter()
        .find(|a| a.name() == name)
        .and_then(|a| a.value())
}

/// Finds a unique native Cognito user whose verified email matches `email`.
/// Returns `None` if zero or multiple native accounts match.
pub async fn find_native_user_by_verified_email(
    clients: &Clients,
    user_pool_id: &str,
    email: &str,
) -> Result<Option<String>, Error> {
    let filter = format!("email = \"{}\"", escape_cognito_filter(email));
    let response = clients
        .cognito
        .list_users()
        .user_pool_id(user_pool_id)
        .filter(filter)
        .send()
        .await?;
    let mut matches = response.users().iter().filter(|user| {
        user.user_status() != Some(&UserStatusType::ExternalProvider)
            && attr(user, "email").is_some_and(|e| e.eq_ignore_ascii_case(email))
            && attr(user, "email_verified") == Some("true")
    });
    let first = matches.next().and_then(|u| u.username()).map(str::to_owned);
    if matches.next().is_some() {
        return Ok(None);
    }
    Ok(first)
}

/// Links an external provider identity to an existing native Cognito user.
pub async fn link_provider(
    clients: &Clients,
    user_pool_id: &str,
    native_username: &str,
    provider_name: &str,
    provider_user_id: &str,
) -> Result<(), Error> {
    let destination = ProviderUserIdentifierType::builder()
        .provider_name("Cognito")
        .provider_attribute_value(native_username)
        .build();
    let source = ProviderUserIdentifierType::builder()
        .provider_name(provider_name)
        .provider_attribute_name("Cognito_Subject")
        .provider_attribute_value(provider_user_id)
        .build();
    clients
        .cognito
        .admin_link_provider_for_user()
        .user_pool_id(user_pool_id)
        .destination_user(destination)
        .source_user(source)
        .send()
        .await?;
    Ok(())
}

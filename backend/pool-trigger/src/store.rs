//! Loads the client map, app registry, grants and MFA status.
//!
//! The client map and registry change only on deploys; they are cached per
//! container for a few minutes. Grants and MFA status are read on every event
//! so a revocation applies to the next token.

use access::{ClientMap, Grants, Registry};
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

/// The account's granted app keys, or `None` when it has no access record.
pub async fn grants(clients: &Clients, username: &str) -> Result<Option<Grants>, Error> {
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
        .map(|apps| apps.keys().cloned().collect()))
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

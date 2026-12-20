//! Account API at api.account.ahara.io: the account's apps, MFA status and API
//! keys, the operator's grants admin, and the key token endpoint with its JWKS.
//!
//! Routes other than `/token`, `/.well-known/*` and `/health` sit
//! behind an ALB `jwt-validation` rule for the account app's client.

mod account;
mod admin;
pub mod caller;
mod error;
mod github;
mod oauth;
mod store;
mod token;

use axum::http::{header, HeaderValue, Method};
use axum::routing::{delete, get, post, put};
use axum::Router;
use lambda_http::Error;
use std::env;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::{Mutex, OnceCell};
use tower_http::cors::{Any, CorsLayer};

pub struct Config {
    pub access_table: String,
    pub keys_table: String,
    pub registry_param: String,
    pub owner_subject_param: Option<String>,
    pub user_pool_id: String,
    pub signing_key_arn: String,
    pub signing_kid: String,
    pub issuer: String,
    pub cognito_domain: String,
    pub cognito_issuer: String,
    pub allowed_origin: String,
}

impl Config {
    pub fn from_env() -> Result<Self, Error> {
        let var = |name: &str| env::var(name).map_err(|_| format!("{name} is not set"));
        Ok(Self {
            access_table: var("ACCESS_TABLE")?,
            keys_table: var("KEYS_TABLE")?,
            registry_param: var("REGISTRY_PARAM")?,
            owner_subject_param: env::var("OWNER_SUBJECT_PARAM")
                .ok()
                .filter(|v| !v.trim().is_empty()),
            user_pool_id: var("USER_POOL_ID")?,
            signing_key_arn: var("SIGNING_KEY_ARN")?,
            signing_kid: var("SIGNING_KID")?,
            issuer: var("ISSUER")?,
            cognito_domain: var("COGNITO_DOMAIN")?,
            cognito_issuer: var("COGNITO_ISSUER")?,
            allowed_origin: var("ALLOWED_ORIGIN")?,
        })
    }
}

pub struct State {
    pub config: Config,
    pub ddb: aws_sdk_dynamodb::Client,
    pub ssm: aws_sdk_ssm::Client,
    pub cognito: aws_sdk_cognitoidentityprovider::Client,
    pub kms: aws_sdk_kms::Client,
    pub http: reqwest::Client,
    pub jwks: OnceCell<serde_json::Value>,
    pub owner_subject: Mutex<Option<(Instant, String)>>,
}

pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock after 1970")
        .as_secs()
}

pub fn router(state: Arc<State>) -> Result<Router, Error> {
    let origin: HeaderValue = state.config.allowed_origin.parse()?;
    let cors = CorsLayer::new()
        .allow_origin(origin)
        .allow_methods([Method::GET, Method::POST, Method::PUT, Method::DELETE])
        .allow_headers([header::AUTHORIZATION, header::CONTENT_TYPE]);
    let discovery_cors = CorsLayer::new()
        .allow_origin(Any)
        .allow_methods([Method::GET, Method::POST])
        .allow_headers([header::AUTHORIZATION, header::CONTENT_TYPE]);
    let discovery_routes = Router::new()
        .route(
            "/.well-known/oauth-authorization-server",
            get(oauth::discovery),
        )
        .route("/.well-known/openid-configuration", get(oauth::discovery))
        .route("/oauth/authorize", get(oauth::authorize))
        .route("/oauth/token", post(oauth::token))
        .route("/oauth/revoke", post(oauth::revoke))
        .route(
            "/oauth/clients/chatgpt/client.json",
            get(oauth::chatgpt_stable_client),
        )
        .route(
            "/oauth/clients/chatgpt/{id}/client.json",
            get(oauth::chatgpt_callback_client),
        )
        .route(
            "/oauth/github/.well-known/openid-configuration",
            get(github::discovery),
        )
        .route("/oauth/github/authorize", get(github::authorize))
        .route("/oauth/github/token", post(github::token_exchange))
        .route(
            "/oauth/github/userinfo",
            get(github::userinfo).post(github::userinfo),
        )
        .layer(discovery_cors);
    let api_routes = Router::new()
        .route("/health", get(|| async { "ok" }))
        .route("/token", post(token::exchange))
        .route("/.well-known/jwks.json", get(token::jwks))
        .route("/me", get(account::me))
        .route("/apps", get(account::apps))
        .route(
            "/apps/{app}",
            put(account::add_app).delete(account::remove_app),
        )
        .route("/keys", get(account::list_keys).post(account::create_key))
        .route("/keys/{id}", delete(account::revoke_key))
        .route("/admin/apps", get(admin::list_apps))
        .route("/admin/users", get(admin::list_users))
        .route(
            "/admin/users/{username}",
            put(admin::upsert_user).delete(admin::delete_user),
        )
        .layer(cors);
    Ok(api_routes.merge(discovery_routes).with_state(state))
}

pub async fn run() -> Result<(), Error> {
    tracing_subscriber::fmt()
        .json()
        .with_env_filter(
            tracing_subscriber::EnvFilter::from_default_env().add_directive("info".parse()?),
        )
        .without_time()
        .init();
    let aws = aws_config::load_defaults(aws_config::BehaviorVersion::latest()).await;
    let http = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .redirect(reqwest::redirect::Policy::none())
        .build()?;
    let state = Arc::new(State {
        config: Config::from_env()?,
        ddb: aws_sdk_dynamodb::Client::new(&aws),
        ssm: aws_sdk_ssm::Client::new(&aws),
        cognito: aws_sdk_cognitoidentityprovider::Client::new(&aws),
        kms: aws_sdk_kms::Client::new(&aws),
        http,
        jwks: OnceCell::new(),
        owner_subject: Mutex::new(None),
    });
    lambda_http::run(router(state)?).await
}

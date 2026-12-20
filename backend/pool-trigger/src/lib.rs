//! Shared Cognito trigger for registration, sign-in and token issuance.

mod signup;
mod store;

use access::{Denial, Grants, APPS_CLAIM, BREAK_GLASS_USERNAME};
use lambda_runtime::{service_fn, Error, LambdaEvent};
use serde::Deserialize;
use std::env;
use tracing::{info, warn};

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CognitoEvent {
    caller_context: CallerContext,
    user_name: String,
    #[serde(default)]
    user_pool_id: String,
    #[serde(default)]
    version: String,
    #[serde(default)]
    trigger_source: String,
    #[serde(default)]
    request: EventRequest,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct EventRequest {
    #[serde(default)]
    user_attributes: std::collections::HashMap<String, String>,
}

impl CognitoEvent {
    /// Pre-token-generation V2 events can add access-token claims; V1 events
    /// and pre-authentication events cannot.
    fn takes_access_claims(&self) -> bool {
        self.version == "2" && self.trigger_source.starts_with("TokenGeneration")
    }

    fn sub(&self) -> Option<&str> {
        self.request
            .user_attributes
            .get("sub")
            .map(String::as_str)
            .filter(|s| !s.is_empty())
    }
}

fn is_owner(event: &CognitoEvent, owner_subject: Option<&str>) -> bool {
    event.user_name == BREAK_GLASS_USERNAME
        || owner_subject.is_some_and(|sub| {
            !sub.is_empty() && (event.user_name == sub || event.sub() == Some(sub))
        })
}

/// Adds the apps claim to a V2 pre-token-generation response.
fn with_apps(mut payload: serde_json::Value, apps: Vec<String>) -> serde_json::Value {
    payload["response"] = serde_json::json!({
        "claimsAndScopeOverrideDetails": {
            "accessTokenGeneration": {"claimsToAddOrOverride": {APPS_CLAIM: apps}}
        }
    });
    payload
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CallerContext {
    client_id: String,
}

/// Which access rule the trigger applies. `legacy` is the rule ported from
/// ahara-infra; `policies` adds app policies and per-account MFA.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Mode {
    Legacy,
    Policies,
}

impl Mode {
    fn from_env() -> Result<Self, Error> {
        match env::var("ACCESS_MODE").as_deref() {
            Err(_) | Ok("legacy") => Ok(Mode::Legacy),
            Ok("policies") => Ok(Mode::Policies),
            Ok(other) => Err(format!("Unsupported ACCESS_MODE: {other}").into()),
        }
    }
}

async fn handler(event: LambdaEvent<serde_json::Value>) -> Result<serde_json::Value, Error> {
    let (payload, _ctx) = event.into_parts();

    // Admin creation can lack an app client. Never run sign-in or owner
    // shortcuts for a registration event.
    match payload["triggerSource"].as_str() {
        Some("PreSignUp_SignUp") => return signup::local(payload).await,
        Some("PreSignUp_ExternalProvider") => return signup::external(payload).await,
        Some(source) if source.starts_with("PreSignUp_") => return Ok(payload),
        _ => {}
    }

    let cognito: CognitoEvent = serde_json::from_value(payload.clone())?;
    let client_id = &cognito.caller_context.client_id;
    let username = &cognito.user_name;

    info!(username, client_id, "Application entitlement check");

    let owner_subject = if username == BREAK_GLASS_USERNAME {
        None
    } else {
        store::owner_subject(store::clients().await).await
    };
    if is_owner(&cognito, owner_subject.as_deref()) {
        info!(username, "Seeded admin access granted");
        return Ok(owner_payload(&cognito, payload).await);
    }

    match Mode::from_env()? {
        Mode::Legacy => {
            check_legacy(&cognito).await?;
            Ok(payload)
        }
        Mode::Policies => {
            let apps = check_policies(&cognito).await?;
            Ok(if cognito.takes_access_claims() {
                with_apps(payload, apps)
            } else {
                payload
            })
        }
    }
}

/// The owner signs in even when the mode or a lookup is broken; only the apps
/// claim depends on them.
async fn owner_payload(event: &CognitoEvent, payload: serde_json::Value) -> serde_json::Value {
    if Mode::from_env().ok() != Some(Mode::Policies) || !event.takes_access_claims() {
        return payload;
    }
    match owner_apps(event).await {
        Ok(apps) => with_apps(payload, apps),
        Err(error) => {
            warn!(username = event.user_name, %error, "Owner apps claim omitted");
            payload
        }
    }
}

/// Every registered app plus the owner's grants.
async fn owner_apps(event: &CognitoEvent) -> Result<Vec<String>, Error> {
    let clients = store::clients().await;
    let registry = store::registry(clients).await?;
    let mut grants = store::grants(clients, &event.user_name)
        .await?
        .unwrap_or_else(Grants::new);
    grants.extend(registry.apps.keys().cloned());
    Ok(access::allowed_apps(&registry, &grants))
}

async fn check_legacy(event: &CognitoEvent) -> Result<(), Error> {
    let clients = store::clients().await;
    let client_map = store::client_map(clients).await?;
    let grants = store::grants(clients, &event.user_name)
        .await?
        .ok_or(Denial::NoGrant)?;
    let app_key = access::legacy(&event.caller_context.client_id, &client_map, Some(&grants))?;
    info!(username = event.user_name, app = app_key, "Access granted");
    Ok(())
}

/// Applies app policies and per-account MFA; returns the apps the account may
/// use, for the access-token claim.
async fn check_policies(event: &CognitoEvent) -> Result<Vec<String>, Error> {
    let clients = store::clients().await;
    let client_map = store::client_map(clients).await?;
    let grants = store::grants(clients, &event.user_name)
        .await?
        .unwrap_or_else(Grants::new);
    let registry = store::registry(clients).await?;
    let admitted = access::admit_client(
        &event.caller_context.client_id,
        &client_map,
        &registry,
        &grants,
    )?;
    let app = admitted.app_key.unwrap_or("(metadata client)");
    if admitted.needs_mfa
        && !store::mfa_enrolled(clients, &event.user_pool_id, &event.user_name).await?
    {
        info!(username = event.user_name, app, "MFA required");
        return Err(Denial::MfaRequired.into());
    }
    info!(
        username = event.user_name,
        app,
        needs_mfa = admitted.needs_mfa,
        "Access granted"
    );
    Ok(access::allowed_apps(&registry, &grants))
}

/// Runs the Lambda event loop.
pub async fn run() -> Result<(), Error> {
    tracing_subscriber::fmt()
        .json()
        .with_env_filter(
            tracing_subscriber::EnvFilter::from_default_env().add_directive("info".parse()?),
        )
        .without_time()
        .init();

    lambda_runtime::run(service_fn(handler)).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refresh_event_parses_the_principal_and_client() {
        let payload = serde_json::json!({
            "triggerSource":"TokenGeneration_RefreshTokens",
            "callerContext":{"clientId":"external-client-id"},
            "userName":"user", "userPoolId":"us-east-1_x",
            "request":{"userAttributes":{}}, "response":{}
        });
        let event: CognitoEvent = serde_json::from_value(payload).unwrap();
        assert_eq!(event.user_name, "user");
        assert_eq!(event.caller_context.client_id, "external-client-id");
        assert_eq!(event.user_pool_id, "us-east-1_x");
    }

    #[test]
    fn mode_defaults_to_legacy_and_rejects_unknown_values() {
        // Single test: the cases share one process environment.
        env::remove_var("ACCESS_MODE");
        assert_eq!(Mode::from_env().unwrap(), Mode::Legacy);
        env::set_var("ACCESS_MODE", "policies");
        assert_eq!(Mode::from_env().unwrap(), Mode::Policies);
        env::set_var("ACCESS_MODE", "open");
        assert!(Mode::from_env().is_err());
        env::remove_var("ACCESS_MODE");
    }

    #[test]
    fn only_v2_token_events_take_the_apps_claim() {
        let event = |version: &str, source: &str| -> CognitoEvent {
            serde_json::from_value(serde_json::json!({
                "version": version, "triggerSource": source,
                "callerContext": {"clientId": "c"}, "userName": "u"
            }))
            .unwrap()
        };
        assert!(event("2", "TokenGeneration_HostedAuth").takes_access_claims());
        assert!(event("2", "TokenGeneration_RefreshTokens").takes_access_claims());
        assert!(!event("1", "TokenGeneration_HostedAuth").takes_access_claims());
        assert!(!event("2", "PreAuthentication_Authentication").takes_access_claims());
    }

    #[test]
    fn apps_claim_lands_in_the_v2_access_token_response() {
        let payload = serde_json::json!({"version": "2", "response": {"claimsAndScopeOverrideDetails": null}});
        let out = with_apps(payload, vec!["arconis".into(), "sulion".into()]);
        assert_eq!(
            out["response"]["claimsAndScopeOverrideDetails"]["accessTokenGeneration"]
                ["claimsToAddOrOverride"]["ahara_apps"],
            serde_json::json!(["arconis", "sulion"])
        );
        assert_eq!(out["version"], "2");
    }

    #[tokio::test]
    async fn owner_event_is_returned_unchanged_without_lookups() {
        let payload = serde_json::json!({
            "triggerSource":"PreAuthentication_Authentication",
            "callerContext":{"clientId":"unknown-client"},
            "userName":"chris", "request":{"userAttributes":{}}, "response":{}
        });
        let event = LambdaEvent::new(payload.clone(), lambda_runtime::Context::default());
        assert_eq!(handler(event).await.unwrap(), payload);
    }

    #[test]
    fn owner_matches_break_glass_username_or_owner_subject() {
        let uuid_event: CognitoEvent = serde_json::from_value(serde_json::json!({
            "callerContext": {"clientId": "c"},
            "userName": "11111111-2222-3333-4444-555555555555",
            "request": {"userAttributes": {"sub": "11111111-2222-3333-4444-555555555555"}}
        }))
        .unwrap();
        assert!(is_owner(
            &uuid_event,
            Some("11111111-2222-3333-4444-555555555555")
        ));
        assert!(!is_owner(&uuid_event, Some("other-sub")));
        assert!(!is_owner(&uuid_event, None));
    }
}

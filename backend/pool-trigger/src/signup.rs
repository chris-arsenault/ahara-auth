//! The managed form collects username and password only. Confirm the account
//! without asserting ownership of any contact method or granting app access.
use super::{store, CognitoEvent};
use access::{ClientMap, Grants, Registry, BREAK_GLASS_USERNAME};
use lambda_runtime::Error;
use serde_json::{json, Value};
use tracing::info;

pub(super) async fn local(payload: Value) -> Result<Value, Error> {
    let event: CognitoEvent = serde_json::from_value(payload.clone())?;
    if event.user_name.eq_ignore_ascii_case(BREAK_GLASS_USERNAME) {
        return Err("Choose another username".into());
    }
    let clients = store::clients().await;
    let grants = store::app_roles(clients, &event.user_name)
        .await?
        .map(|roles| roles.into_keys().collect());
    let map = store::client_map(clients).await?;
    let registry = store::registry(clients).await?;
    confirm(
        payload,
        &event.caller_context.client_id,
        &map,
        &registry,
        grants,
    )
}

fn confirm(
    mut payload: Value,
    client_id: &str,
    map: &ClientMap,
    registry: &Registry,
    grants: Option<Grants>,
) -> Result<Value, Error> {
    // Grants are keyed by username. A new identity must never inherit a
    // pre-existing authorization record.
    if grants.is_some() {
        return Err("Choose another username".into());
    }
    let attributes = payload["request"]["userAttributes"]
        .as_object()
        .ok_or("Missing signup attributes")?;
    if attributes.contains_key("email") || attributes.contains_key("phone_number") {
        // Direct SignUp clients that supply contact details keep normal confirmation.
        return Ok(payload);
    }
    // Apply the sign-in rule for an account with no grants. A managed
    // connector login can carry a Cognito-approved metadata URL as client ID.
    access::admit_client(client_id, map, registry, &Grants::new())?;
    payload["response"] = json!({
        "autoConfirmUser": true,
        "autoVerifyEmail": false,
        "autoVerifyPhone": false
    });
    Ok(payload)
}

/// Canonicalizes the provider prefix from Cognito's `PreSignUp_ExternalProvider`
/// username (`<provider>_<subject>`), which Cognito lowercases, back to the
/// exact case-sensitive `ProviderName` expected by `AdminLinkProviderForUser`.
fn parse_external_identity(user_name: &str) -> Option<(String, String)> {
    let (prefix, subject) = user_name.split_once('_')?;
    if prefix.is_empty() || subject.is_empty() {
        return None;
    }
    let provider = match prefix.to_ascii_lowercase().as_str() {
        "google" => "Google".to_owned(),
        "github" => "GitHub".to_owned(),
        "signinwithapple" => "SignInWithApple".to_owned(),
        _ => prefix.to_owned(),
    };
    Some((provider, subject.to_owned()))
}

fn verified_email(payload: &Value) -> Option<String> {
    let attrs = payload["request"]["userAttributes"].as_object()?;
    let verified = attrs
        .get("email_verified")
        .and_then(Value::as_str)
        .is_some_and(|v| v.eq_ignore_ascii_case("true"));
    if !verified {
        return None;
    }
    attrs
        .get("email")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|e| !e.is_empty())
        .map(str::to_owned)
}

/// Auto-links a first-time federated sign-in (Google, GitHub) to an existing
/// native Ahara account when both sides have verified the same email address.
pub(super) async fn external(payload: Value) -> Result<Value, Error> {
    let Some(pool_id) = payload["userPoolId"].as_str().filter(|s| !s.is_empty()) else {
        return Ok(payload);
    };
    let Some(user_name) = payload["userName"].as_str() else {
        return Ok(payload);
    };
    let Some((provider_name, provider_user_id)) = parse_external_identity(user_name) else {
        return Ok(payload);
    };
    let Some(email) = verified_email(&payload) else {
        return Ok(payload);
    };
    let clients = store::clients().await;
    if let Some(native_username) =
        store::find_native_user_by_verified_email(clients, pool_id, &email).await?
    {
        store::link_provider(
            clients,
            pool_id,
            &native_username,
            &provider_name,
            &provider_user_id,
        )
        .await?;
        info!(
            native_username,
            provider = provider_name,
            "Linked external provider to existing native account"
        );
    }
    Ok(payload)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::handler;
    use lambda_runtime::{Context, LambdaEvent};

    fn signup(attributes: Value) -> Value {
        json!({
            "version": "1", "triggerSource": "PreSignUp_SignUp",
            "callerContext": {"clientId": "web"}, "userName": "new-user",
            "request": {"userAttributes": attributes},
            "response": {"autoConfirmUser": false, "autoVerifyEmail": false, "autoVerifyPhone": false}
        })
    }

    fn decision(payload: Value, client: &str, grants: Option<Grants>) -> Result<Value, Error> {
        let map = ClientMap::from([
            ("web".into(), "arconis".into()),
            ("restricted".into(), "sulion".into()),
        ]);
        let registry = serde_json::from_value(json!({
            "default":{"policy":"granted", "internal":true},
            "apps":{"arconis":{"policy":"open", "internal":false}}
        }))?;
        confirm(payload, client, &map, &registry, grants)
    }

    #[test]
    fn username_only_confirms_without_verifying_contact_or_issuing_claims() {
        let mut expected = signup(json!({}));
        expected["response"]["autoConfirmUser"] = json!(true);
        assert_eq!(decision(signup(json!({})), "web", None).unwrap(), expected);
    }

    #[test]
    fn managed_connector_signup_uses_the_same_rule_as_sign_in() {
        let client = "https://claude.ai/oauth/mcp-oauth-client-metadata";
        let mut input = signup(json!({}));
        input["callerContext"]["clientId"] = json!(client);
        let output = decision(input, client, None).unwrap();
        assert_eq!(output["response"]["autoConfirmUser"], true);
        assert_eq!(output["response"]["autoVerifyEmail"], false);
    }

    #[test]
    fn contact_confirmation_stays_with_cognito() {
        for attrs in [
            json!({"email":"user@example.org"}),
            json!({"phone_number":"+12025550123"}),
        ] {
            let input = signup(attrs);
            assert_eq!(decision(input.clone(), "web", None).unwrap(), input);
        }
    }

    #[test]
    fn no_automatic_confirmation_for_reserved_names_or_restricted_clients() {
        for client in ["unknown", "restricted"] {
            assert!(decision(signup(json!({})), client, None).is_err());
        }
        assert!(decision(
            signup(json!({})),
            "web",
            Some(Grants::from(["sulion".into()]))
        )
        .is_err());
        assert!(decision(signup(Value::Null), "web", None).is_err());
    }

    #[tokio::test]
    async fn dispatch_keeps_admin_and_federated_signup_separate_from_login() {
        for source in ["PreSignUp_AdminCreateUser", "PreSignUp_ExternalProvider"] {
            let payload = json!({"triggerSource":source, "userName":"new-user","response":{}});
            let event = LambdaEvent::new(payload.clone(), Context::default());
            assert_eq!(handler(event).await.unwrap(), payload);
        }
        let mut owner = signup(json!({}));
        owner["userName"] = json!("chris");
        assert!(handler(LambdaEvent::new(owner, Context::default()))
            .await
            .is_err());
    }

    #[test]
    fn parses_external_provider_names_with_cognito_casing() {
        assert_eq!(
            parse_external_identity("google_1092837465"),
            Some(("Google".into(), "1092837465".into()))
        );
        assert_eq!(
            parse_external_identity("github_42_extra"),
            Some(("GitHub".into(), "42_extra".into()))
        );
        assert_eq!(
            parse_external_identity("signinwithapple_001.abc"),
            Some(("SignInWithApple".into(), "001.abc".into()))
        );
        assert_eq!(parse_external_identity("no-underscore"), None);
        assert_eq!(parse_external_identity("google_"), None);
    }

    #[test]
    fn verified_email_requires_explicit_true_flag() {
        let verified = json!({
            "request": {"userAttributes": {"email": " user@example.com ", "email_verified": "true"}}
        });
        assert_eq!(
            verified_email(&verified).as_deref(),
            Some("user@example.com")
        );

        let unverified = json!({
            "request": {"userAttributes": {"email": "user@example.com", "email_verified": "false"}}
        });
        assert_eq!(verified_email(&unverified), None);

        let missing = json!({
            "request": {"userAttributes": {"email": "user@example.com"}}
        });
        assert_eq!(verified_email(&missing), None);
    }
}

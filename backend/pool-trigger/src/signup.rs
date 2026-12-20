//! Pre-signup checks for native registration and federated identity linking.
//!
//! Email-first signups stay confirmed by Cognito via verified email; this
//! trigger blocks inheriting pre-existing grant rows and links first-time
//! federated sign-ins (Google, GitHub) onto existing native accounts with the
//! same verified email address.
use super::{store, CognitoEvent};
use access::Grants;
use lambda_runtime::Error;
use serde_json::Value;
use tracing::info;

pub(super) async fn local(payload: Value) -> Result<Value, Error> {
    let event: CognitoEvent = serde_json::from_value(payload.clone())?;
    let clients = store::clients().await;
    let grants = store::app_roles(clients, &event.user_name)
        .await?
        .map(|roles| roles.into_keys().collect());
    check_local(payload, grants)
}

fn check_local(payload: Value, grants: Option<Grants>) -> Result<Value, Error> {
    // Grants are keyed by username. A new identity must never inherit a
    // pre-existing authorization record.
    if grants.is_some() {
        return Err("Choose another username".into());
    }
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
    use serde_json::json;

    fn signup(attributes: Value) -> Value {
        json!({
            "version": "1", "triggerSource": "PreSignUp_SignUp",
            "callerContext": {"clientId": "web"}, "userName": "new-user",
            "request": {"userAttributes": attributes},
            "response": {"autoConfirmUser": false, "autoVerifyEmail": false, "autoVerifyPhone": false}
        })
    }

    #[test]
    fn local_signup_leaves_email_confirmation_to_cognito() {
        let input = signup(json!({"email": "user@example.org"}));
        assert_eq!(check_local(input.clone(), None).unwrap(), input);
    }

    #[test]
    fn local_signup_refuses_preexisting_grant_record() {
        assert!(check_local(
            signup(json!({"email": "user@example.org"})),
            Some(Grants::from(["sulion".into()]))
        )
        .is_err());
    }

    #[tokio::test]
    async fn dispatch_keeps_admin_and_federated_signup_separate_from_login() {
        for source in ["PreSignUp_AdminCreateUser", "PreSignUp_ExternalProvider"] {
            let payload = json!({"triggerSource":source, "userName":"new-user","response":{}});
            let event = LambdaEvent::new(payload.clone(), Context::default());
            assert_eq!(handler(event).await.unwrap(), payload);
        }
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

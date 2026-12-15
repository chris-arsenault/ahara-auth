//! The managed form collects username and password only. Confirm the account
//! without asserting ownership of any contact method or granting app access.
use super::{store, CognitoEvent};
use access::{ClientMap, Grants, Registry, BREAK_GLASS_USERNAME};
use lambda_runtime::Error;
use serde_json::{json, Value};

pub(super) async fn local(payload: Value) -> Result<Value, Error> {
    let event: CognitoEvent = serde_json::from_value(payload.clone())?;
    if event.user_name.eq_ignore_ascii_case(BREAK_GLASS_USERNAME) {
        return Err("Choose another username".into());
    }
    let clients = store::clients().await;
    let grants = store::grants(clients, &event.user_name).await?;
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
}

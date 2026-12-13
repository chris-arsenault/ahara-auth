use super::*;
use access::AppEntry;
use std::collections::HashMap;

fn entry(policy: Policy, internal: bool) -> AppEntry {
    AppEntry {
        policy,
        internal,
        ..AppEntry::default()
    }
}

fn registry() -> Registry {
    Registry {
        default: entry(Policy::Granted, true),
        apps: HashMap::from([
            (
                "arconis".into(),
                AppEntry {
                    name: Some("Arconis".into()),
                    resource: Some("https://arconis.ahara.io".into()),
                    scopes: vec!["read".into()],
                    ..entry(Policy::Open, false)
                },
            ),
            ("library".into(), entry(Policy::SelfServe, false)),
            ("secret".into(), entry(Policy::Hidden, true)),
            (
                "sulion".into(),
                AppEntry {
                    resource: Some("https://sulion.ahara.io".into()),
                    ..entry(Policy::Granted, true)
                },
            ),
            (
                "account".into(),
                AppEntry {
                    enrollment: true,
                    ..entry(Policy::Open, false)
                },
            ),
        ]),
    }
}

fn record(apps: &[&str]) -> AccessRecord {
    AccessRecord {
        username: "user".into(),
        apps: apps
            .iter()
            .map(|a| (a.to_string(), "member".to_string()))
            .collect(),
        ..AccessRecord::default()
    }
}

fn keys_of(views: &[AppView]) -> Vec<&str> {
    views.iter().map(|v| v.key.as_str()).collect()
}

#[test]
fn public_account_sees_open_and_self_serve_apps_only() {
    let views = visible_apps(&registry(), &record(&[]));
    assert_eq!(keys_of(&views), ["arconis", "library"]);
    assert!(views[0].granted && !views[0].self_serve);
    assert!(!views[1].granted && views[1].self_serve);
}

#[test]
fn granted_and_hidden_apps_appear_once_granted() {
    let views = visible_apps(&registry(), &record(&["secret", "sulion", "legacy-app"]));
    assert_eq!(
        keys_of(&views),
        ["arconis", "legacy-app", "library", "secret", "sulion"]
    );
}

#[test]
fn operator_sees_every_registry_app_but_the_account_app() {
    let views = registry_apps(&registry());
    assert_eq!(keys_of(&views), ["arconis", "library", "secret", "sulion"]);
    assert!(views.iter().all(|view| !view.granted));
}

fn request(apps: &[&str], scopes: &[&str], days: u64) -> CreateKey {
    CreateKey {
        name: "laptop".into(),
        apps: apps.iter().map(|a| a.to_string()).collect(),
        scopes: scopes.iter().map(|s| s.to_string()).collect(),
        expires_in_days: days,
    }
}

#[test]
fn key_may_cover_apps_the_account_can_use() {
    assert!(validate_key_request(
        &request(&["arconis"], &["read"], 30),
        &registry(),
        &record(&[])
    )
    .is_ok());
    assert!(validate_key_request(
        &request(&["sulion"], &[], 30),
        &registry(),
        &record(&["sulion"])
    )
    .is_ok());
}

#[test]
fn key_refuses_ungranted_or_keyless_apps_and_unknown_scopes() {
    let registry = registry();
    assert!(validate_key_request(&request(&["sulion"], &[], 30), &registry, &record(&[])).is_err());
    assert!(validate_key_request(
        &request(&["library"], &[], 30),
        &registry,
        &record(&["library"])
    )
    .is_err());
    assert!(validate_key_request(
        &request(&["arconis"], &["admin"], 30),
        &registry,
        &record(&[])
    )
    .is_err());
    assert!(validate_key_request(&request(&[], &[], 30), &registry, &record(&[])).is_err());
}

#[test]
fn key_expiry_is_bounded() {
    let registry = registry();
    assert!(validate_key_request(&request(&["arconis"], &[], 0), &registry, &record(&[])).is_err());
    assert!(
        validate_key_request(&request(&["arconis"], &[], 366), &registry, &record(&[])).is_err()
    );
    assert!(
        validate_key_request(&request(&["arconis"], &[], 365), &registry, &record(&[])).is_ok()
    );
}

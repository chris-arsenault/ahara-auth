use super::*;

fn client_map() -> ClientMap {
    HashMap::from([
        ("sulion-client".to_string(), "sulion".to_string()),
        ("arconis-client".to_string(), "arconis".to_string()),
        ("library-client".to_string(), "library".to_string()),
        ("account-client".to_string(), "account".to_string()),
    ])
}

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
                "arconis".to_string(),
                AppEntry {
                    resource: Some("https://arconis.ahara.io".to_string()),
                    ..entry(Policy::Open, false)
                },
            ),
            ("library".to_string(), entry(Policy::SelfServe, false)),
            (
                "account".to_string(),
                AppEntry {
                    enrollment: true,
                    ..entry(Policy::Open, false)
                },
            ),
        ]),
    }
}

#[test]
fn resource_identifies_its_app() {
    let registry = registry();
    assert_eq!(
        registry.app_for_resource("https://arconis.ahara.io"),
        Some("arconis")
    );
    assert_eq!(registry.app_for_resource("https://other.ahara.io"), None);
}

#[test]
fn admit_app_applies_the_same_rule_as_admit() {
    let registry = registry();
    assert_eq!(
        admit_app("sulion", &registry, &grants(&[])),
        Err(Denial::NoGrant)
    );
    assert!(
        admit_app("arconis", &registry, &grants(&["sulion"]))
            .unwrap()
            .needs_mfa
    );
}

fn grants(apps: &[&str]) -> Grants {
    apps.iter().map(|a| a.to_string()).collect()
}

#[test]
fn legacy_refuses_unknown_client() {
    let denial = legacy("other", &client_map(), Some(&grants(&["sulion"]))).unwrap_err();
    assert_eq!(denial.to_string(), "Unknown application: other");
}

#[test]
fn legacy_requires_a_grant_for_every_app() {
    assert_eq!(
        legacy("arconis-client", &client_map(), Some(&grants(&[]))),
        Err(Denial::NoGrant)
    );
    assert_eq!(
        legacy("sulion-client", &client_map(), None),
        Err(Denial::NoGrant)
    );
    assert_eq!(
        legacy("sulion-client", &client_map(), Some(&grants(&["sulion"]))),
        Ok("sulion")
    );
}

#[test]
fn open_app_admits_an_account_without_grants_or_mfa() {
    let map = client_map();
    let admitted = admit("arconis-client", &map, &registry(), &grants(&[])).unwrap();
    assert_eq!(
        admitted,
        Admitted {
            app_key: "arconis",
            needs_mfa: false
        }
    );
}

#[test]
fn granted_and_self_serve_apps_need_a_grant() {
    let registry = registry();
    assert_eq!(
        admit(
            "sulion-client",
            &client_map(),
            &registry,
            &grants(&["arconis"])
        ),
        Err(Denial::NoGrant)
    );
    assert_eq!(
        admit("library-client", &client_map(), &registry, &grants(&[])),
        Err(Denial::NoGrant)
    );
    let map = client_map();
    let admitted = admit("library-client", &map, &registry, &grants(&["library"])).unwrap();
    assert!(!admitted.needs_mfa);
}

#[test]
fn internal_grant_requires_mfa_on_every_app() {
    let registry = registry();
    let account = grants(&["sulion"]);
    assert!(
        admit("sulion-client", &client_map(), &registry, &account)
            .unwrap()
            .needs_mfa
    );
    assert!(
        admit("arconis-client", &client_map(), &registry, &account)
            .unwrap()
            .needs_mfa
    );
}

#[test]
fn enrollment_app_admits_an_internal_account_without_mfa() {
    let map = client_map();
    let admitted = admit("account-client", &map, &registry(), &grants(&["sulion"])).unwrap();
    assert_eq!(
        admitted,
        Admitted {
            app_key: "account",
            needs_mfa: false
        }
    );
}

#[test]
fn unregistered_apps_use_the_default_entry() {
    let registry = Registry {
        default: entry(Policy::Granted, true),
        apps: HashMap::new(),
    };
    assert_eq!(
        admit("arconis-client", &client_map(), &registry, &grants(&[])),
        Err(Denial::NoGrant)
    );
    assert!(needs_mfa(&registry, &grants(&["anything"])));
}

#[test]
fn unknown_client_is_refused_under_policies() {
    assert_eq!(
        admit("other", &client_map(), &registry(), &grants(&["sulion"])),
        Err(Denial::UnknownClient("other".to_string()))
    );
}

#[test]
fn registry_parses_the_published_document() {
    let registry: Registry = serde_json::from_str(
        r#"{"default":{"policy":"granted","internal":true},
            "apps":{"arconis":{"policy":"open","internal":false},
                    "account":{"policy":"open","internal":false,"enrollment":true},
                    "library":{"policy":"self-serve","internal":false}}}"#,
    )
    .unwrap();
    assert_eq!(registry.entry("arconis").policy, Policy::Open);
    assert!(registry.entry("account").enrollment);
    assert_eq!(registry.entry("library").policy, Policy::SelfServe);
    assert_eq!(registry.entry("sulion"), &entry(Policy::Granted, true));
}

//! App access decisions for the shared pool.
//!
//! Pure decision logic shared by the pool trigger and the key token endpoint.
//! Callers load the client map, the app registry and the user's grants; this
//! crate decides whether a token may be issued for an app and whether the
//! account must have MFA.

use serde::Deserialize;
use std::collections::{HashMap, HashSet};

/// The owner's username. Every check passes for it before any lookup, so the
/// owner can sign in even when access data or the registry is wrong.
pub const BREAK_GLASS_USERNAME: &str = "chris";

/// Access-token claim listing the apps an account may use. Product ALB rules
/// check it with the `string-array` format (matches when the claim contains
/// the product's app key).
pub const APPS_CLAIM: &str = "ahara_apps";

/// Access-token claim listing per-app roles as `"<app>:<role>"` strings
/// (for example `"voltaflora:admin"`).
pub const ROLES_CLAIM: &str = "ahara_roles";

/// Client-map key for the shared public PKCE web client (`ahara-auth-web`).
/// One client and one managed-login branding serve every Ahara web SPA;
/// per-app authorization is enforced at each product's ALB via `ahara_apps`.
pub const SHARED_WEB_APP_KEY: &str = "web";

/// Who may use an app.
#[derive(Clone, Copy, Debug, Default, Deserialize, serde::Serialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum Policy {
    /// Anyone with an account.
    Open,
    /// Users who add the app to their own account.
    SelfServe,
    /// Users the operator grants.
    #[default]
    Granted,
    /// Users the operator grants; not listed to anyone else.
    Hidden,
}

impl Policy {
    /// Whether a token needs a grant for this app.
    pub fn needs_grant(self) -> bool {
        !matches!(self, Policy::Open)
    }
}

/// Registry entry for one app.
#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq)]
pub struct AppEntry {
    pub policy: Policy,
    /// Internal apps make MFA mandatory for every account granted them.
    pub internal: bool,
    /// The account app, where accounts set up MFA. It is admitted without MFA
    /// and limits an unenrolled session to enrollment.
    #[serde(default)]
    pub enrollment: bool,
    /// Display name in the account app.
    #[serde(default)]
    pub name: Option<String>,
    /// Base URL of the product. API-key tokens carry it as `aud`, and the
    /// product's ALB rule checks it.
    #[serde(default)]
    pub resource: Option<String>,
    /// Further base URLs API-key tokens may be bound to: hosts the edge
    /// fronts for keys apart from `resource`, such as an MCP host kept off a
    /// WebSocket host.
    #[serde(default)]
    pub key_resources: Vec<String>,
    /// Scopes an API key for this app may carry.
    #[serde(default)]
    pub scopes: Vec<String>,
}

/// App registry. Apps without an entry use `default`.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
pub struct Registry {
    pub default: AppEntry,
    #[serde(default)]
    pub apps: HashMap<String, AppEntry>,
}

impl Registry {
    pub fn entry(&self, app_key: &str) -> &AppEntry {
        self.apps.get(app_key).unwrap_or(&self.default)
    }

    /// The app whose product base URL, or one of whose key resources, is
    /// `resource`.
    pub fn app_for_resource(&self, resource: &str) -> Option<&str> {
        self.apps
            .iter()
            .find(|(_, entry)| {
                entry.resource.as_deref() == Some(resource)
                    || entry.key_resources.iter().any(|r| r == resource)
            })
            .map(|(key, _)| key.as_str())
    }
}

/// Map from Cognito client ID to app key.
pub type ClientMap = HashMap<String, String>;

/// App keys granted to one account.
pub type Grants = HashSet<String>;

/// Per-app role assignments for one account (`app_key -> role`).
pub type AppRoles = HashMap<String, String>;

/// Why a token is refused. The message is what Cognito shows the client.
#[derive(Debug, PartialEq, Eq)]
pub enum Denial {
    UnknownClient(String),
    NoGrant,
    MfaRequired,
}

impl std::fmt::Display for Denial {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Denial::UnknownClient(client_id) => write!(f, "Unknown application: {client_id}"),
            Denial::NoGrant => f.write_str("Access denied"),
            Denial::MfaRequired => {
                f.write_str("MFA required: set up an authenticator app at https://account.ahara.io")
            }
        }
    }
}

impl std::error::Error for Denial {}

/// An app access that passed the policy check.
#[derive(Debug, PartialEq, Eq)]
pub struct Admitted<'a> {
    pub app_key: &'a str,
    /// The account must have MFA enrolled before the token is issued.
    pub needs_mfa: bool,
}

/// Original rule: the client must be known and the account must hold a grant
/// for its app. `grants` is `None` when the account has no access record.
pub fn legacy<'a>(
    client_id: &str,
    client_map: &'a ClientMap,
    grants: Option<&Grants>,
) -> Result<&'a str, Denial> {
    let app_key = client_map
        .get(client_id)
        .ok_or_else(|| Denial::UnknownClient(client_id.to_string()))?;
    match grants {
        Some(grants) if grants.contains(app_key) => Ok(app_key),
        _ => Err(Denial::NoGrant),
    }
}

/// Policy rule: the client must be known; apps other than open ones need a
/// grant; an account granted any internal app needs MFA for every app.
pub fn admit<'a>(
    client_id: &str,
    client_map: &'a ClientMap,
    registry: &Registry,
    grants: &Grants,
) -> Result<Admitted<'a>, Denial> {
    let app_key = client_map
        .get(client_id)
        .ok_or_else(|| Denial::UnknownClient(client_id.to_string()))?;
    admit_app(app_key, registry, grants)
}

/// Whether a Cognito client ID is a client ID metadata document URL (CIMD).
/// Such clients are chat agents (claude.ai, ChatGPT, ...); Cognito has already
/// matched the URL against a CIMD policy. The client ID names the agent, not
/// the Ahara product, so the product is checked at the ALB from `aud` and the
/// `ahara_apps` claim.
pub fn is_metadata_client(client_id: &str) -> bool {
    client_id.starts_with("https://")
}

/// An account admitted at sign-in or token issue.
#[derive(Debug, PartialEq, Eq)]
pub struct Admission<'a> {
    /// The app of a registered client; `None` for a CIMD client.
    pub app_key: Option<&'a str>,
    /// The account must have MFA enrolled before the token is issued.
    pub needs_mfa: bool,
}

/// The policy rule for any client: registered clients go through [`admit`];
/// CIMD clients and the shared public web client (`web`) are admitted on
/// account-level checks alone (MFA), since each product's ALB checks `ahara_apps`.
pub fn admit_client<'a>(
    client_id: &str,
    client_map: &'a ClientMap,
    registry: &Registry,
    grants: &Grants,
) -> Result<Admission<'a>, Denial> {
    if is_metadata_client(client_id) && !client_map.contains_key(client_id) {
        return Ok(Admission {
            app_key: None,
            needs_mfa: needs_mfa(registry, grants),
        });
    }
    if client_map.get(client_id).map(String::as_str) == Some(SHARED_WEB_APP_KEY) {
        return Ok(Admission {
            app_key: Some(SHARED_WEB_APP_KEY),
            needs_mfa: needs_mfa(registry, grants),
        });
    }
    let admitted = admit(client_id, client_map, registry, grants)?;
    Ok(Admission {
        app_key: Some(admitted.app_key),
        needs_mfa: admitted.needs_mfa,
    })
}

/// Apps the account may use: every open app and every app it holds a grant
/// for (self-serve additions are grants). Sorted, for the `ahara_apps`
/// access-token claim that product ALB rules check.
pub fn allowed_apps(registry: &Registry, grants: &Grants) -> Vec<String> {
    let open = registry
        .apps
        .iter()
        .filter(|(_, entry)| !entry.policy.needs_grant())
        .map(|(key, _)| key.clone());
    let mut apps: Vec<String> = open
        .chain(grants.iter().cloned())
        .collect::<HashSet<_>>()
        .into_iter()
        .collect();
    apps.sort();
    apps
}

/// Formats per-app roles as sorted, unique `"<app>:<role>"` strings for the
/// `ahara_roles` access-token claim.
pub fn format_roles(roles: &AppRoles) -> Vec<String> {
    let mut entries: Vec<String> = roles
        .iter()
        .filter_map(|(app, role)| {
            let app = app.trim();
            let role = role.trim();
            (!app.is_empty() && !role.is_empty()).then(|| format!("{app}:{role}"))
        })
        .collect();
    entries.sort();
    entries.dedup();
    entries
}

/// Roles for the platform owner: `"admin"` for every registered app alongside
/// any explicit grants from the access table.
pub fn owner_roles(registry: &Registry, explicit: &AppRoles) -> Vec<String> {
    let mut merged = explicit.clone();
    for app in registry.apps.keys() {
        merged.insert(app.clone(), "admin".to_string());
    }
    format_roles(&merged)
}

/// The policy rule for an app already identified, as the key token endpoint
/// does from the requested resource.
pub fn admit_app<'a>(
    app_key: &'a str,
    registry: &Registry,
    grants: &Grants,
) -> Result<Admitted<'a>, Denial> {
    let entry = registry.entry(app_key);
    if entry.policy.needs_grant() && !grants.contains(app_key) {
        return Err(Denial::NoGrant);
    }
    Ok(Admitted {
        app_key,
        needs_mfa: !entry.enrollment && needs_mfa(registry, grants),
    })
}

/// Whether the account holds a grant to any internal app.
pub fn needs_mfa(registry: &Registry, grants: &Grants) -> bool {
    grants
        .iter()
        .any(|app_key| registry.entry(app_key).internal)
}

#[cfg(test)]
mod tests;

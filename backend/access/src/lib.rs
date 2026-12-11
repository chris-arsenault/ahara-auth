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

/// Who may use an app.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum Policy {
    /// Anyone with an account.
    Open,
    /// Users who add the app to their own account.
    SelfServe,
    /// Users the operator grants.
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
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
pub struct AppEntry {
    pub policy: Policy,
    /// Internal apps make MFA mandatory for every account granted them.
    pub internal: bool,
    /// The account app, where accounts set up MFA. It is admitted without MFA
    /// and limits an unenrolled session to enrollment.
    #[serde(default)]
    pub enrollment: bool,
}

/// App registry. Apps without an entry use `default`.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
pub struct Registry {
    pub default: AppEntry,
    #[serde(default)]
    pub apps: HashMap<String, AppEntry>,
}

impl Registry {
    pub fn entry(&self, app_key: &str) -> AppEntry {
        self.apps.get(app_key).copied().unwrap_or(self.default)
    }
}

/// Map from Cognito client ID to app key.
pub type ClientMap = HashMap<String, String>;

/// App keys granted to one account.
pub type Grants = HashSet<String>;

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

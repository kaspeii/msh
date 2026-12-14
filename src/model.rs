//! Canonical profile, ordered account identities and endpoint validation.
mod legacy;
use crate::{Result, access::Installation, keys::KeyKind};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::path::{Path, PathBuf};

const STATE_VERSION: u32 = 3;

/// Canonical profile. Bindings and authorizations reference full public key digests.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct State {
    pub(crate) format_version: u32,
    #[serde(default)]
    pub(crate) hosts: BTreeMap<String, Host>,
    /// Local pairs indexed by SHA-256 ID.
    #[serde(default)]
    pub(crate) keys: BTreeMap<String, KeyKind>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) installations: Vec<Installation>,
    /// Original directories used until a legacy profile is committed as v3.
    #[serde(skip)]
    pub(crate) legacy: BTreeMap<String, (String, u32)>,
}

impl Default for State {
    fn default() -> Self {
        Self {
            format_version: STATE_VERSION,
            hosts: BTreeMap::new(),
            keys: BTreeMap::new(),
            installations: Vec::new(),
            legacy: BTreeMap::new(),
        }
    }
}

impl State {
    /// Reads the current or legacy format and validates all references.
    pub(crate) fn parse(text: &str, root: &Path) -> Result<Self> {
        let document: toml::Table = toml::from_str(text)?;
        let state = match document
            .get("format_version")
            .and_then(toml::Value::as_integer)
        {
            Some(1 | 2) => legacy::convert(document, root)?,
            Some(version) if version == i64::from(STATE_VERSION) => document.try_into()?,
            _ => return Err("missing or unsupported state format version".into()),
        };
        state.validate()?;
        Ok(state)
    }

    /// Validates canonical names, local relationships, and installation records.
    pub(crate) fn validate(&self) -> Result<()> {
        if self.format_version != STATE_VERSION {
            return Err(format!("unsupported state format version {}", self.format_version).into());
        }
        for (name, host) in &self.hosts {
            if entity_name(name)? != *name {
                return Err(format!("non-canonical host name '{name}'").into());
            }
            host.validate()?;
            for binding in host.bindings.values().flatten() {
                self.kind(binding)?;
            }
        }
        for id in self.keys.keys() {
            if id.len() != 64
                || !id
                    .bytes()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
            {
                return Err("invalid key ID".into());
            }
        }
        let mut active = BTreeSet::new();
        let mut retired = BTreeSet::new();
        for entry in &self.installations {
            entry.validate()?;
            let id = (&entry.key, &entry.host, &entry.user);
            if let Some(target) = &entry.retired {
                if !retired.insert((id, &target.hostname, target.port, &entry.public_key)) {
                    return Err("duplicate retained installation".into());
                }
            } else {
                self.host(&entry.host)?.require_user(&entry.user)?;
                self.kind(&entry.key)?;
                if !active.insert(id) {
                    return Err("duplicate active installation".into());
                }
            }
        }
        Ok(())
    }

    pub(crate) fn host(&self, name: &str) -> Result<&Host> {
        self.hosts
            .get(name)
            .ok_or_else(|| format!("unknown host '{name}'").into())
    }

    pub(crate) fn host_mut(&mut self, name: &str) -> Result<&mut Host> {
        self.hosts
            .get_mut(name)
            .ok_or_else(|| format!("unknown host '{name}'").into())
    }

    /// Looks up a local pair using its complete canonical ID.
    pub(crate) fn kind(&self, id: &str) -> Result<KeyKind> {
        self.keys
            .get(id)
            .copied()
            .ok_or_else(|| format!("unknown key '{id}'").into())
    }

    /// Lists IDs, including retained public material for archival operations.
    pub(crate) fn ids(&self, retained: bool) -> BTreeSet<&str> {
        self.keys
            .keys()
            .map(String::as_str)
            .chain(
                self.installations
                    .iter()
                    .filter(|_| retained)
                    .map(|e| e.key.as_str()),
            )
            .collect()
    }

    /// Resolves an unambiguous prefix. Retained IDs also participate in ambiguity checks.
    pub(crate) fn resolve_id(&self, prefix: &str) -> Result<String> {
        let prefix = prefix.to_ascii_lowercase();
        if prefix.is_empty() {
            return Err("empty key ID".into());
        }
        let mut matches = self
            .ids(true)
            .into_iter()
            .filter(|id| id.starts_with(&prefix));
        let id = matches
            .next()
            .ok_or_else(|| format!("unknown key '{prefix}'"))?;
        if matches.next().is_some() {
            return Err(format!("ambiguous key ID '{prefix}', specify more digits").into());
        }
        Ok(id.to_owned())
    }

    /// Keeps redirected tables stable as new IDs enter the profile.
    pub(crate) fn display_id<'a>(&self, id: &'a str) -> &'a str {
        use std::io::IsTerminal;
        if std::io::stdout().is_terminal() {
            self.short(id)
        } else {
            id
        }
    }

    /// Smallest display prefix of at least eight digits unique in this profile.
    pub(crate) fn short<'a>(&self, id: &'a str) -> &'a str {
        let mut len = 8;
        for other in self.ids(true) {
            if other != id {
                len = len.max(
                    1 + other
                        .bytes()
                        .zip(id.bytes())
                        .take_while(|(a, b)| a == b)
                        .count(),
                );
            }
        }
        &id[..len.min(id.len())]
    }

    /// Resolves the actual path even during read-only access to legacy state.
    pub(crate) fn directory(&self, root: &Path, id: &str) -> PathBuf {
        self.legacy.get(id).map_or_else(
            || root.join(id),
            |(name, n)| crate::keys::directory(root, name, *n),
        )
    }

    /// Returns the account's primary key without inferring access from the registry.
    pub(crate) fn primary(&self, alias: &str, user: &str) -> Result<String> {
        self.host(alias)?
            .bindings
            .get(user)
            .and_then(|v| v.first())
            .cloned()
            .ok_or_else(|| format!("no key bound to {user}@{alias}").into())
    }

    /// Supplies the same ordered list to msh and generated OpenSSH configuration.
    pub(crate) fn identities<'a>(
        &'a self,
        alias: &str,
        user: &str,
    ) -> Result<Vec<(&'a str, KeyKind)>> {
        self.host(alias)?
            .bindings
            .get(user)
            .into_iter()
            .flatten()
            .map(|id| Ok((id.as_str(), self.kind(id)?)))
            .collect()
    }

    pub(crate) fn bound_accounts(&self, name: &str) -> Vec<String> {
        let mut result = Vec::new();
        for (host_name, host) in &self.hosts {
            for (user, keys) in &host.bindings {
                if keys.iter().any(|id| id == name) {
                    result.push(format!("{user}@{host_name}"));
                }
            }
        }
        result
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Host {
    pub(crate) hostname: String,
    pub(crate) port: u16,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) default_user: Option<String>,
    #[serde(default)]
    pub(crate) users: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    /// Primary first, then distinct fallback IDs in explicit SSH order.
    pub(crate) bindings: BTreeMap<String, Vec<String>>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum DefaultSource {
    Assigned,
    OnlyUser,
}

impl Host {
    pub(crate) fn new(hostname: String, port: u16, user: Option<String>) -> Self {
        Self {
            hostname,
            port,
            default_user: None,
            users: user.into_iter().collect(),
            bindings: BTreeMap::new(),
        }
    }

    fn validate(&self) -> Result<()> {
        if hostname(&self.hostname)? != self.hostname || self.port == 0 {
            return Err("invalid host endpoint in stored state".into());
        }
        for user in &self.users {
            login(user)?;
        }
        if let Some(user) = &self.default_user {
            self.require_user(user)?;
        }
        for (user, ids) in &self.bindings {
            if ids.iter().collect::<BTreeSet<_>>().len() != ids.len() {
                return Err("duplicate account key".into());
            }
            self.require_user(user)?;
        }
        Ok(())
    }

    pub(crate) fn effective_user(&self) -> Option<(&str, DefaultSource)> {
        if let Some(user) = &self.default_user {
            return Some((user, DefaultSource::Assigned));
        }
        if self.users.len() == 1 {
            return self
                .users
                .first()
                .map(|user| (user.as_str(), DefaultSource::OnlyUser));
        }
        None
    }

    pub(crate) fn require_user(&self, user: &str) -> Result<()> {
        if !self.users.contains(user) {
            return Err(format!("unknown user '{user}' for this host").into());
        }
        Ok(())
    }

    pub(crate) fn add_user(&mut self, user: String) -> Result<()> {
        if self.users.contains(&user) {
            return Err(format!("user '{user}' already exists for this host").into());
        }
        self.users.insert(user);
        Ok(())
    }

    pub(crate) fn remove_user(&mut self, user: &str) -> Result<()> {
        self.require_user(user)?;
        self.users.remove(user);
        self.bindings.remove(user);
        if self.default_user.as_deref() == Some(user) {
            self.default_user = None;
        }
        Ok(())
    }

    pub(crate) fn set_default(&mut self, user: Option<String>) -> Result<()> {
        if let Some(user) = &user {
            self.require_user(user)?;
        }
        self.default_user = user;
        Ok(())
    }

    /// Appends a fallback without changing the order of existing identities.
    pub(crate) fn bind(&mut self, user: &str, key: String) -> Result<()> {
        self.bind_ordered(user, key, false)
    }

    /// Promotes a new or existing key without duplicating or reordering fallbacks.
    pub(crate) fn bind_ordered(&mut self, user: &str, key: String, primary: bool) -> Result<()> {
        self.require_user(user)?;
        let ids = self.bindings.entry(user.to_owned()).or_default();
        if primary {
            ids.retain(|id| id != &key);
            ids.insert(0, key);
        } else if !ids.contains(&key) {
            ids.push(key)
        }
        Ok(())
    }

    /// Removes only the selected binding, promoting the next ID if necessary.
    pub(crate) fn unbind(&mut self, user: &str, key: &str) -> Result<()> {
        self.require_user(user)?;
        if let Some(keys) = self.bindings.get_mut(user) {
            keys.retain(|id| id != key);
            if keys.is_empty() {
                self.bindings.remove(user);
            }
        }
        Ok(())
    }
}

pub(crate) fn entity_name(value: &str) -> Result<String> {
    let name = value.to_ascii_lowercase();
    let mut bytes = name.bytes();
    let stem = name.split('.').next().unwrap_or_default();
    let reserved = matches!(stem, "con" | "prn" | "aux" | "nul")
        || ["com", "lpt"].into_iter().any(|prefix| {
            matches!(
                stem.strip_prefix(prefix),
                Some("1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9")
            )
        });
    if name.len() > 64
        || !bytes
            .next()
            .is_some_and(|byte| byte.is_ascii_alphanumeric())
        || !bytes.all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b'-'))
        || name.ends_with('.')
        || reserved
    {
        return Err(format!("invalid name '{value}'").into());
    }
    Ok(name)
}

pub(crate) fn login(value: &str) -> Result<String> {
    let mut bytes = value.bytes();
    if value.len() > 64
        || !bytes
            .next()
            .is_some_and(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
        || !bytes.all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b'-'))
    {
        return Err(format!("invalid SSH user '{value}'").into());
    }
    Ok(value.to_owned())
}

pub(crate) fn hostname(value: &str) -> Result<String> {
    let address = value
        .strip_prefix('[')
        .and_then(|inner| inner.strip_suffix(']'))
        .unwrap_or(value);
    if let Ok(ip) = address.parse::<IpAddr>() {
        return Ok(ip.to_string());
    }
    let labels = value.strip_suffix('.').unwrap_or(value);
    if labels.len() > 253
        || labels.split('.').any(|label| {
            label.is_empty()
                || label.len() > 63
                || label.starts_with('-')
                || label.ends_with('-')
                || !label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
    {
        return Err(format!("invalid hostname '{value}'").into());
    }
    Ok(value.to_owned())
}

/// Prefix collisions must never silently select the first matching key.
#[test]
fn ambiguous_key_prefixes_require_more_digits() {
    let mut state = State::default();
    let a = format!("abcdef120{}", "0".repeat(55));
    let b = format!("abcdef121{}", "0".repeat(55));
    state.keys.insert(a.clone(), KeyKind::Ed25519);
    state.keys.insert(b.clone(), KeyKind::Ed25519);
    assert!(state.resolve_id("abcdef12").is_err());
    assert_eq!(state.short(&a), "abcdef120");
    assert_eq!(state.resolve_id("ABCDEF121").unwrap(), b);
}

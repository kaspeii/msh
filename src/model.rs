use crate::{Result, keys::KeyKind};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

const STATE_VERSION: u32 = 1;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct State {
    pub(crate) format_version: u32,
    #[serde(default)]
    pub(crate) hosts: BTreeMap<String, Host>,
    #[serde(default)]
    pub(crate) keys: BTreeMap<String, KeyKind>,
}

impl Default for State {
    fn default() -> Self {
        Self {
            format_version: STATE_VERSION,
            hosts: BTreeMap::new(),
            keys: BTreeMap::new(),
        }
    }
}

impl State {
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
                self.require_key(binding)?;
            }
        }
        for name in self.keys.keys() {
            if entity_name(name)? != *name {
                return Err(format!("non-canonical key name '{name}'").into());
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

    pub(crate) fn require_key(&self, name: &str) -> Result<KeyKind> {
        self.keys
            .get(name)
            .copied()
            .ok_or_else(|| format!("unknown key '{name}'").into())
    }

    pub(crate) fn bound_accounts(&self, name: &str) -> Vec<String> {
        let mut result = Vec::new();
        for (host_name, host) in &self.hosts {
            for (user, keys) in &host.bindings {
                if keys.contains(name) {
                    result.push(format!("{host_name}/{user}"));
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
    pub(crate) bindings: BTreeMap<String, BTreeSet<String>>,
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
        for user in self.bindings.keys() {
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

    pub(crate) fn bind(&mut self, user: &str, key: String) -> Result<()> {
        self.require_user(user)?;
        self.bindings
            .entry(user.to_owned())
            .or_default()
            .insert(key);
        Ok(())
    }

    pub(crate) fn unbind(&mut self, user: &str, key: &str) -> Result<()> {
        self.require_user(user)?;
        if let Some(keys) = self.bindings.get_mut(user) {
            keys.remove(key);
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

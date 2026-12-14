//! Immutable SSH identities and records of remote authorization.

use crate::{Result, model};
use serde::{Deserialize, Serialize};
use ssh_key::PublicKey;
use std::time::{SystemTime, UNIX_EPOCH};

/// Full hexadecimal OpenSSH SHA-256 digest of the wire-format public key.
/// Comments and private-key encryption have no effect on the identifier.
pub(crate) fn key_id(public: &PublicKey) -> Result<String> {
    use sha2::{Digest, Sha256};
    Ok(format!("{:x}", Sha256::digest(public.to_bytes()?)))
}

/// Identifies how msh most recently confirmed or recorded a remote authorization.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Source {
    Installed,
    Observed,
    Manual,
}

impl Source {
    /// Returns a stable label for CLI output.
    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Installed => "installed",
            Self::Observed => "observed",
            Self::Manual => "manual",
        }
    }
}

/// A retained authorization after the local pair or saved account was removed.
/// The endpoint scope prevents using a retained key record on a different server.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RetiredTarget {
    pub(crate) hostname: String,
    pub(crate) port: u16,
}

/// A key's known authorization on one account. Active records refer to
/// saved entities. Retired records carry their own endpoint and public identity.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Installation {
    /// Full digest, including when only the archived public material survives.
    pub(crate) key: String,
    /// Saved alias at registration or archival time.
    pub(crate) host: String,
    /// Login at the recorded endpoint.
    pub(crate) user: String,
    pub(crate) source: Source,
    /// Canonical public identity, retained even if the private pair is lost.
    pub(crate) public_key: String,
    /// Last time a user explicitly registered the installation, as Unix seconds.
    pub(crate) recorded_at: Option<u64>,
    /// Last successful observation on the server, as Unix seconds.
    pub(crate) verified_at: Option<u64>,
    /// Frozen address after local removal, independent of subsequent alias reuse.
    pub(crate) retired: Option<RetiredTarget>,
}

impl Installation {
    /// Matches the local account and pair independently of the record's source.
    pub(crate) fn matches(&self, key: &str, host: &str, user: &str) -> bool {
        self.key == key && self.host == host && self.user == user
    }

    /// Checks record syntax and validates owned metadata in retained records.
    pub(crate) fn validate(&self) -> Result<()> {
        if model::entity_name(&self.key)? != self.key
            || model::entity_name(&self.host)? != self.host
        {
            return Err("invalid installation identifier".into());
        }
        model::login(&self.user)?;
        if key_id(&PublicKey::from_openssh(&self.public_key)?)? != self.key {
            return Err("installation ID does not match public key".into());
        }
        if (self.source == Source::Manual && self.recorded_at.is_none())
            || (self.source != Source::Manual && self.verified_at.is_none())
        {
            return Err("missing installation timestamp".into());
        }
        if let Some(retired) = &self.retired {
            model::hostname(&retired.hostname)?;
            if retired.port == 0 {
                return Err("invalid retained installation endpoint".into());
            }
        }
        Ok(())
    }
}

/// Timestamp for local registration and observations of remote state.
pub(crate) fn now() -> Result<u64> {
    Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())
}

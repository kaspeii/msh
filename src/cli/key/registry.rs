//! Reconciles local installation records with explicit remote key operations.

use super::{public, selected};
use crate::{
    Result,
    access::{self, Installation, RetiredTarget, Source},
    cli::{
        connect::{account_parts, resolve_account},
        prompt::Prompt,
        table,
    },
    model::State,
    remote,
    ssh::Target,
    store::Store,
};
use ssh_key::{HashAlg, PublicKey};
use std::collections::{BTreeMap, BTreeSet};

/// Remote edit requested by the caller.
pub(super) enum Edit {
    Install,
    Revoke { yes: bool },
}

/// Lists all known authorizations or those of one unique public identity.
pub(super) fn list(store: &Store, key: Option<String>) -> Result<()> {
    let state = store.read()?;
    let key = key.map(|prefix| state.resolve_id(&prefix)).transpose()?;
    let mut entries = state
        .installations
        .iter()
        .filter(|e| key.as_ref().is_none_or(|id| id == &e.key))
        .collect::<Vec<_>>();
    entries.sort_by_key(|entry| {
        (
            &entry.key,
            &entry.host,
            &entry.user,
            entry.retired.is_some(),
        )
    });
    table(
        [
            "ID", "HOST", "USER", "SOURCE", "VERIFIED", "RECORDED", "STATUS", "ENDPOINT",
        ],
        entries.into_iter().map(|entry| {
            [
                state.display_id(&entry.key).to_owned(),
                entry.host.clone(),
                entry.user.clone(),
                entry.source.label().to_owned(),
                date(entry.verified_at),
                date(entry.recorded_at),
                if entry.retired.is_some() {
                    "retained"
                } else {
                    "active"
                }
                .to_owned(),
                entry.retired.as_ref().map_or_else(
                    || "-".to_owned(),
                    |target| format!("[{}]:{}", target.hostname, target.port),
                ),
            ]
        }),
    )?;
    Ok(())
}

/// Formats an optional Unix timestamp as a UTC date, using the Gregorian 400-year cycle.
fn date(timestamp: Option<u64>) -> String {
    let Some(timestamp) = timestamp else {
        return "-".to_owned();
    };
    let days = (timestamp / 86_400) as i64 + 719_468;
    let era = days / 146_097;
    let day = days % 146_097;
    let year_in_era = (day - day / 1460 + day / 36_524 - day / 146_096) / 365;
    let day_of_year = day - (365 * year_in_era + year_in_era / 4 - year_in_era / 100);
    let month_index = (5 * day_of_year + 2) / 153;
    let month = if month_index < 10 {
        month_index + 3
    } else {
        month_index - 9
    };
    let year = year_in_era + era * 400 + i64::from(month <= 2);
    let date = day_of_year - (153 * month_index + 2) / 5 + 1;
    format!("{year:04}-{month:02}-{date:02}")
}

/// Creates or updates an active record, preserving manual and verification timestamps.
fn observe(
    state: &mut State,
    target: &Target,
    key: &str,
    public_key: String,
    source: Source,
    now: u64,
) {
    let entry = if let Some(position) = state.installations.iter().position(|entry| {
        entry.retired.is_none() && entry.matches(key, target.alias(), &target.user)
    }) {
        &mut state.installations[position]
    } else {
        state.installations.push(Installation {
            key: key.to_owned(),
            host: target.alias().to_owned(),
            user: target.user.clone(),
            source,
            public_key: public_key.clone(),
            recorded_at: None,
            verified_at: None,
            retired: None,
        });
        state
            .installations
            .last_mut()
            .expect("record just appended")
    };
    entry.public_key = public_key;
    if source == Source::Manual {
        entry.recorded_at = Some(now);
    } else {
        entry.verified_at = Some(now);
    }
    if source != Source::Observed || entry.source != Source::Installed {
        entry.source = source;
    }
}

/// Records the primary or explicit key. An endpoint selector addresses only
/// retained records, preventing a reused alias from erasing unrelated history.
pub(super) fn record(
    store: &Store,
    prompt: Prompt,
    key: Option<String>,
    host: Option<String>,
    user: Option<String>,
    forget: bool,
    endpoint: Option<String>,
) -> Result<()> {
    let raw = prompt.required(host, "host")?;
    let (host, user) = match account_parts(&raw, user.clone())? {
        (alias, Some(login)) if forget && key.is_some() => (alias, crate::model::login(&login)?),
        _ => resolve_account(&store.read()?, prompt, &raw, user)?,
    };
    store.update(|state| {
        let id = selected(state, &host, &user, key.as_deref())?;
        if forget {
            let mut found = state.installations.iter().enumerate().filter(|(_, e)| {
                e.matches(&id, &host, &user)
                    && endpoint.as_ref().is_none_or(|v| {
                        e.retired
                            .as_ref()
                            .is_some_and(|t| *v == format!("[{}]:{}", t.hostname, t.port))
                    })
            });
            let (index, _) = found.next().ok_or("no matching installation")?;
            if found.next().is_some() {
                return Err(
                    "ambiguous installation, select an archive with --endpoint '[hostname]:port'"
                        .into(),
                );
            }
            state.installations.remove(index);
        } else {
            let target = Target::new(store, state, host, user, !prompt.available)?;
            let identity = crate::keys::public_identity(&public(store, state, &id)?)?;
            observe(
                state,
                &target,
                &id,
                identity,
                Source::Manual,
                access::now()?,
            );
        }
        Ok(())
    })
}

/// Converts matching active records to self-contained records before local removal.
/// Each retained entry keeps public material only and remains scoped to its endpoint.
pub(in crate::cli) fn archive_installations(
    state: &mut State,
    force: bool,
    matches: impl Fn(&Installation) -> bool,
) -> Result<()> {
    let mut retained = BTreeSet::new();
    let mut replacements = BTreeMap::new();
    for (index, entry) in state.installations.iter().enumerate() {
        if let Some(target) = &entry.retired {
            retained.insert((
                entry.key.clone(),
                entry.host.clone(),
                entry.user.clone(),
                target.hostname.clone(),
                target.port,
                entry.public_key.clone(),
            ));
        } else if matches(entry) {
            if !force {
                return Err("registered installations exist; use 'msh k forget' or --force".into());
            }
            let host = state.host(&entry.host)?;
            replacements.insert(
                index,
                RetiredTarget {
                    hostname: host.hostname.clone(),
                    port: host.port,
                },
            );
        }
    }
    let mut index = 0;
    state.installations.retain_mut(|entry| {
        let replacement = replacements.remove(&index);
        index += 1;
        if let Some(target) = replacement {
            if !retained.insert((
                entry.key.clone(),
                entry.host.clone(),
                entry.user.clone(),
                target.hostname.clone(),
                target.port,
                entry.public_key.clone(),
            )) {
                return false;
            }
            entry.retired = Some(target);
        }
        true
    });
    Ok(())
}

/// Checks whether retained public material refers to the same reachable account.
fn same_endpoint(entry: &Installation, target: &Target) -> bool {
    entry.host == target.alias()
        && entry.user == target.user
        && entry
            .retired
            .as_ref()
            .is_none_or(|saved| saved.hostname == target.hostname && saved.port == target.port)
}

/// Retains a confirmed installation when its original local references disappeared.
/// Refreshes an existing archive in place, preserving any manual registration date.
fn retain_confirmed(state: &mut State, target: &Target, id: &str, identity: String, now: u64) {
    if let Some(record) = state
        .installations
        .iter_mut()
        .find(|e| e.retired.is_some() && e.key == id && same_endpoint(e, target))
    {
        record.source = Source::Installed;
        record.verified_at = Some(now);
        return;
    }
    state.installations.push(Installation {
        host: target.alias().to_owned(),
        user: target.user.clone(),
        key: id.to_owned(),
        source: Source::Installed,
        public_key: identity,
        verified_at: Some(now),
        recorded_at: None,
        retired: Some(RetiredTarget {
            hostname: target.hostname.clone(),
            port: target.port,
        }),
    });
}

/// Reviews interactive revocations before acquiring the remote file lock. Only
/// a confirmed remote edit and an unchanged account can update the registry.
pub(super) fn authorize(
    store: &Store,
    prompt: Prompt,
    key: Option<String>,
    host: Option<String>,
    user: Option<String>,
    edit: Edit,
) -> Result<()> {
    let (revoke, yes) = match edit {
        Edit::Install => (false, false),
        Edit::Revoke { yes } => (true, yes),
    };
    if revoke && !yes && !prompt.available {
        return Err("key revoke requires --yes outside an interactive terminal".into());
    }
    let state = store.read()?;
    let (host, user) = resolve_account(&state, prompt, &prompt.required(host, "host")?, user)?;
    let id = selected(&state, &host, &user, key.as_deref())?;
    let target = Target::new(store, &state, host, user, !prompt.available)?;
    let _endpoint = store.endpoint_lock(&target)?;
    let snapshot = store.read()?;
    target.ensure_current(&snapshot)?;
    let state = &snapshot;
    let pair = if revoke && !state.keys.contains_key(&id) {
        let retained = state
            .installations
            .iter()
            .find(|e| e.key == id && same_endpoint(e, &target))
            .ok_or("no retained key for this endpoint")?;
        PublicKey::from_openssh(&retained.public_key)?
    } else {
        public(store, state, &id)?
    };
    let identity = crate::keys::public_identity(&pair)?;
    // Prompt outside both the profile lock and the remote file lock.
    let reviewed = if revoke && !yes {
        let before = remote::authorized_keys(&target)?;
        if let Some(after) = remote::modified(&before, &pair, true)? {
            if remote::ordinary_keys(&after) == 0 {
                eprintln!(
                    "This would remove the last ordinary key in this account's authorized_keys."
                );
            }
            if !prompt.confirm(
                false,
                format!(
                    "Revoke '{}' from {}@{}:{}?",
                    id, target.user, target.hostname, target.port
                ),
            )? {
                return Err("cancelled".into());
            }
        }
        Some(before)
    } else {
        None
    };
    target.ensure_current(&store.read()?)?;
    let mut session = remote::KeySession::start(&target, true)?;
    let before = session.snapshot()?;
    if reviewed.is_some_and(|old| old != before) {
        return Err("authorized_keys changed during confirmation; retry".into());
    }
    let after = remote::modified(&before, &pair, revoke)?;
    if yes
        && revoke
        && after
            .as_deref()
            .is_some_and(|bytes| remote::ordinary_keys(bytes) == 0)
    {
        eprintln!("Revoking the last ordinary key in this account's authorized_keys.");
    }
    let recovery = format!(
        "{}@{}:{} (alias {}, key {id}); verify the endpoint and run msh k sync {}@{}",
        target.user,
        target.hostname,
        target.port,
        target.alias(),
        target.user,
        target.alias()
    );
    session
        .finish(Some(after.as_deref()))
        .map_err(|error| format!("remote result unconfirmed: {error}; {recovery}"))?;
    let archived = store
        .update(|state| {
            if !revoke && (target.ensure_current(state).is_err() || !state.keys.contains_key(&id)) {
                retain_confirmed(state, &target, &id, identity, access::now()?);
                return Ok(true);
            }
            ensure_snapshot(&snapshot, state, &target)?;
            if state.keys.get(&id) != snapshot.keys.get(&id) {
                return Err("local key changed during SSH operation".into());
            }
            let now = access::now()?;
            if revoke {
                state
                    .installations
                    .retain(|entry| !(same_endpoint(entry, &target) && entry.key == id));
            } else {
                observe(state, &target, &id, identity, Source::Installed, now);
            }
            Ok(false)
        })
        .map_err(|error| {
            format!(
                "remote change confirmed, but local registry update failed: {error}; {recovery}"
            )
        })?;
    // Report the conflict only after the archive has been durably committed.
    if archived {
        return Err(format!("remote change confirmed, but local key or account changed; retained installation of {id} for {}@{}:{} under alias {}; review with msh k installations {id}",target.user,target.hostname,target.port,target.alias()).into());
    }
    Ok(())
}

/// Rejects stale snapshots without invalidating unrelated edits to other accounts.
fn ensure_snapshot(before: &State, after: &State, target: &Target) -> Result<()> {
    target.ensure_current(after)?;
    if !before
        .installations
        .iter()
        .filter(|e| same_endpoint(e, target))
        .eq(after
            .installations
            .iter()
            .filter(|e| same_endpoint(e, target)))
    {
        return Err("registry changed during SSH operation; retry sync".into());
    }
    Ok(())
}

/// Compares ordinary authorized_keys entries to every local key, updating
/// the account atomically only after the full snapshot has been read.
fn sync_account(store: &Store, host: String, user: String, batch: bool) -> Result<()> {
    let target = Target::new(store, &store.read()?, host, user, batch)?;
    let _endpoint = store.endpoint_lock(&target)?;
    let snapshot = store.read()?;
    target.ensure_current(&snapshot)?;
    let state = &snapshot;
    let mut local = Vec::new();
    for id in state.keys.keys() {
        local.push((id.clone(), public(store, state, id)?));
    }
    let keys = remote::authorized_keys(&target)?;
    let observed = remote::fingerprints(&keys);
    let now = access::now()?;
    let mut found = BTreeMap::new();
    for (name, public) in local {
        if observed.contains(&public.fingerprint(HashAlg::Sha256).to_string()) {
            found.insert(name, crate::keys::public_identity(&public)?);
        }
    }
    store.update(|state| {
        ensure_snapshot(&snapshot, state, &target)?;
        if state.keys != snapshot.keys {
            return Err("key inventory changed; retry sync".into());
        }
        state.installations.retain_mut(|entry| {
            if !same_endpoint(entry, &target) {
                return true;
            }
            if entry.retired.is_some() {
                let still_present =
                    PublicKey::from_openssh(&entry.public_key).is_ok_and(|public| {
                        observed.contains(&public.fingerprint(HashAlg::Sha256).to_string())
                    });
                if still_present {
                    entry.verified_at = Some(now);
                }
                return still_present;
            }
            found.contains_key(&entry.key)
        });
        for (name, public) in found {
            observe(state, &target, &name, public, Source::Observed, now);
        }
        Ok(())
    })
}

/// Syncs one account or all saved accounts in batch mode, reporting failures independently.
pub(super) fn sync(
    store: &Store,
    prompt: Prompt,
    host: Option<String>,
    user: Option<String>,
    all: bool,
) -> Result<()> {
    let state = store.read()?;
    if !all {
        let host = prompt.required(host, "host")?;
        let (host, user) = resolve_account(&state, prompt, &host, user)?;
        sync_account(store, host, user, !prompt.available)?;
        return Ok(());
    }
    let mut failures = 0;
    for (host, entry) in state.hosts {
        for user in entry.users {
            match sync_account(store, host.clone(), user.clone(), true) {
                Ok(()) => crate::output::outln!("{user}@{host}: OK")?,
                Err(error) => {
                    failures += 1;
                    eprintln!("{user}@{host}: {}", error.to_string().escape_debug());
                }
            }
        }
    }
    if failures > 0 {
        return Err(format!("could not sync {failures} account(s)").into());
    }
    Ok(())
}

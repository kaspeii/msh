//! Convert named v1 keys and v2 generations without changing files on read.
use super::{BTreeMap, Host, KeyKind, Path, Result, State};
use crate::{
    access::{Installation, key_id},
    keys, model,
};
use serde::Deserialize;

/// Old profile fields, including superseded high-water marks.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Profile {
    format_version: u32,
    #[serde(default)]
    hosts: BTreeMap<String, Host>,
    #[serde(default)]
    keys: BTreeMap<String, toml::Value>,
    #[serde(default)]
    installations: Vec<toml::Table>,
    #[serde(default, rename = "key_history")]
    _history: BTreeMap<String, u32>,
}

/// Legacy ordered pairs for a single logical name.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Logical {
    generations: Vec<Pair>,
}

/// Directory suffix and algorithm used by the old store.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Pair {
    number: u32,
    kind: KeyKind,
}

/// Derives IDs from local public files and archived material. Reject inconsistent
/// references before staging any files. Keep every recorded fallback after primaries.
pub(super) fn convert(doc: toml::Table, root: &Path) -> Result<State> {
    let old: Profile = doc.try_into()?;
    let mut state = State {
        hosts: old.hosts,
        ..State::default()
    };
    let mut names = BTreeMap::new();
    for (name, value) in old.keys {
        if model::entity_name(&name)? != name {
            return Err("invalid legacy key name".into());
        }
        let pairs = if old.format_version == 1 {
            vec![Pair {
                number: 1,
                kind: value.try_into()?,
            }]
        } else {
            value.try_into::<Logical>()?.generations
        };
        let mut ids = BTreeMap::new();
        for pair in pairs {
            if pair.number <= ids.last_key_value().map_or(0, |(n, _)| *n) {
                return Err("invalid legacy generation order".into());
            }
            let dir = keys::directory(root, &name, pair.number);
            let public = if crate::store::metadata(&pair.kind.public_file(&dir))?.is_none() {
                pair.kind.derive_public(&dir)?
            } else {
                pair.kind.read_public(&dir)?
            };
            let id = key_id(&public)?;
            if state.keys.insert(id.clone(), pair.kind).is_some() {
                return Err(format!(
                    "duplicate legacy key {id}, resolve duplicate private copies before migration"
                )
                .into());
            }
            state.legacy.insert(id.clone(), (name.clone(), pair.number));
            ids.insert(pair.number, id);
        }
        if ids.is_empty() {
            return Err("empty legacy key".into());
        }
        names.insert(name, ids);
    }
    for mut row in old.installations {
        let number = row
            .remove("number")
            .ok_or("missing generation")?
            .try_into::<u32>()?;
        let name = row
            .remove("key")
            .ok_or("missing key")?
            .try_into::<String>()?;
        if number == 0 || model::entity_name(&name)? != name {
            return Err("invalid legacy installation".into());
        }
        let public = ssh_key::PublicKey::from_openssh(
            row.get("public_key")
                .and_then(|v| v.as_str())
                .ok_or("missing public key")?,
        )?;
        let id = key_id(&public)?;
        row.insert("key".into(), id.clone().into());
        let entry: Installation = row.try_into()?;
        if entry.retired.is_none()
            && names.get(&name).and_then(|pairs| pairs.get(&number)) != Some(&id)
        {
            return Err("legacy installation does not match local key".into());
        }
        state.installations.push(entry);
    }
    for (alias, host) in &mut state.hosts {
        for (user, bindings) in &mut host.bindings {
            let mut fallback = Vec::new();
            for name in std::mem::take(bindings) {
                let mut ids = names
                    .get(&name)
                    .ok_or("unknown legacy binding")?
                    .values()
                    .rev();
                bindings.push(ids.next().expect("nonempty legacy key").clone());
                fallback.extend(
                    ids.filter(|id| {
                        state
                            .installations
                            .iter()
                            .any(|e| e.retired.is_none() && e.matches(id, alias, user))
                    })
                    .cloned(),
                );
            }
            bindings.extend(fallback);
        }
    }
    Ok(state)
}

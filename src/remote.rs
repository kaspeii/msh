use crate::{
    Result,
    process::Deadline,
    ssh::{self, Target},
};
use ssh_key::{HashAlg, PublicKey};
use std::collections::BTreeSet;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::process::{ChildStdin, ChildStdout, Stdio};
use std::time::Duration;

const LIMIT: usize = 4 * 1024 * 1024;
const FILE_SESSION: &str = r#"
set -efu
umask 077
dir=$HOME/.ssh
file=$dir/authorized_keys
if [ -L "$dir" ] || [ -L "$file" ]; then
    echo "msh: refusing symbolic link in authorized_keys path" >&2
    exit 1
fi
if [ "$1" = write ]; then
    mkdir -p -- "$dir"
    [ ! -L "$dir/.msh-authorized-keys.lock" ]
    exec 3>"$dir/.msh-authorized-keys.lock"
    flock -x -w 10 3
    work=$(mktemp -d "$dir/.msh-authorized-keys.XXXXXXXX")
else
    work=$(mktemp -d)
fi
trap 'rm -rf -- "$work"' EXIT
if [ -e "$file" ]; then
    [ -f "$file" ] && [ ! -L "$file" ]
    exists=yes
    [ "$(wc -c < "$file")" -le 4194304 ]
    cat -- "$file" > "$work/original"
else
    exists=no
    : > "$work/original"
fi
printf 'msh-keys-v1 %s\n' "$(wc -c < "$work/original")"
cat -- "$work/original"
if [ "$1" = read ]; then
    exit 0
fi
IFS= read -r action
case "$action" in
    unchanged) exit 0 ;;
    'replace '*) length=${action#replace } ;;
    *) exit 1 ;;
esac
case "$length" in ''|*[!0-9]*) exit 1 ;; esac
[ "$length" -le 4194304 ]
pending=$work/replacement
head -c "$length" > "$pending"
[ "$(wc -c < "$pending")" -eq "$length" ]
head -c 1 > "$work/extra"
[ ! -s "$work/extra" ]
[ ! -L "$file" ]
if [ "$exists" = yes ]; then
    cmp -s -- "$file" "$work/original" || { echo "msh: authorized_keys changed during update" >&2; exit 1; }
else
    [ ! -e "$file" ] || { echo "msh: authorized_keys appeared during update" >&2; exit 1; }
fi
mv -T -- "$pending" "$file"
"#;

/// One framed authorized_keys session, bounded even when the server stalls.
pub(crate) struct KeySession {
    /// Shared deadline for snapshot, replacement and exit status.
    child: Deadline,
    /// Consumed once when sending the final decision.
    input: Option<ChildStdin>,
    /// Consumed by the single snapshot reader.
    output: Option<ChildStdout>,
}

impl KeySession {
    /// Starts a read-only snapshot or a locked compare-and-replace transaction.
    pub(crate) fn start(target: &Target, writable: bool) -> Result<Self> {
        let mut ssh = target.command()?;
        ssh.arg("-T").stdin(Stdio::piped()).stdout(Stdio::piped());
        ssh::option(&mut ssh, "ConnectTimeout", "8");
        target.destination(&mut ssh);
        ssh.arg(format!(
            "sh -c {} msh-authorized-keys {}",
            quote(FILE_SESSION),
            if writable { "write" } else { "read" }
        ));
        let (child, input, output) =
            Deadline::spawn(&mut ssh, Duration::from_secs(90), !target.batch)?;
        let output = output.ok_or("missing OpenSSH stdout")?;
        Ok(Self {
            child,
            input,
            output: Some(output),
        })
    }

    /// Reads one bounded frame without relying on EOF from inherited handles.
    pub(crate) fn snapshot(&mut self) -> Result<Vec<u8>> {
        let output = self.output.take().ok_or("snapshot already read")?;
        Ok(self.child.io(move || {
            let mut reader = BufReader::new(output);
            let mut header = String::new();
            reader.by_ref().take(80).read_line(&mut header)?;
            let len: usize = header
                .strip_prefix("msh-keys-v1 ")
                .and_then(|line| line.strip_suffix('\n'))
                .and_then(|raw| raw.trim().parse().ok())
                .ok_or_else(|| {
                    io::Error::other("could not read authorized_keys from remote account")
                })?;
            if len > LIMIT {
                return Err(io::Error::other("remote authorized_keys exceeds 4 MiB"));
            }
            let mut bytes = vec![0; len];
            reader.read_exact(&mut bytes)?;
            Ok(bytes)
        })?)
    }

    /// Sends the optional replacement and requires confirmation by exit status.
    pub(crate) fn finish(mut self, action: Option<Option<&[u8]>>) -> Result<()> {
        if action.flatten().is_some_and(|bytes| bytes.len() > LIMIT) {
            return Err("updated authorized_keys exceeds 4 MiB".into());
        }
        let mut input = self.input.take().ok_or("missing OpenSSH stdin")?;
        if let Some(replacement) = action {
            let replacement = replacement.map(<[u8]>::to_vec);
            self.child.io(move || match replacement {
                Some(bytes) => {
                    writeln!(input, "replace {}", bytes.len())?;
                    input.write_all(&bytes)
                }
                None => input.write_all(b"unchanged\n"),
            })?;
        } else {
            drop(input);
        }
        ssh::require_success(self.child.wait()?)
    }
}

/// Reads a complete authenticated snapshot, including the remote exit status.
pub(crate) fn authorized_keys(target: &Target) -> Result<Vec<u8>> {
    let mut session = KeySession::start(target, false)?;
    let snapshot = session.snapshot()?;
    session.finish(None)?;
    Ok(snapshot)
}

/// Fingerprints ordinary authorizations, ignoring comments and CA entries.
pub(crate) fn fingerprints(data: &[u8]) -> BTreeSet<String> {
    data.split(|byte| *byte == b'\n')
        .filter_map(parse_entry)
        .filter(|(_, authority)| !authority)
        .map(|(public, _)| public.fingerprint(HashAlg::Sha256).to_string())
        .collect()
}

pub(crate) fn modified(original: &[u8], key: &PublicKey, revoke: bool) -> Result<Option<Vec<u8>>> {
    let mut result = Vec::new();
    let mut found = false;
    for line in original.split_inclusive(|byte| *byte == b'\n') {
        let matched = if let Some((entry, authority)) = parse_entry(line)
            && entry.key_data() == key.key_data()
        {
            if authority {
                return Err(
                    "key is also used as a certificate authority; change it explicitly".into(),
                );
            }
            found = true;
            true
        } else {
            false
        };
        if !(revoke && matched) {
            result.extend_from_slice(line);
        }
    }
    if revoke {
        return Ok(found.then_some(result));
    }
    if found {
        return Ok(None);
    }
    if !result.is_empty() && !result.ends_with(b"\n") {
        result.push(b'\n');
    }
    result.extend_from_slice(key.to_openssh()?.as_bytes());
    result.push(b'\n');
    Ok(Some(result))
}

pub(crate) fn ordinary_keys(data: &[u8]) -> usize {
    data.split(|byte| *byte == b'\n')
        .filter(|line| parse_entry(line).is_some_and(|(_, authority)| !authority))
        .count()
}

fn parse_entry(line: &[u8]) -> Option<(PublicKey, bool)> {
    let line = line.trim_ascii_start();
    if line.starts_with(b"#") {
        return None;
    }
    if let Some(key) = parse_public_fields(line) {
        return Some((key, false));
    }
    let mut quoted = false;
    let mut escaped = false;
    let mut previous_option = 0;
    let mut authority = false;
    for (offset, &character) in line.iter().enumerate() {
        if escaped {
            escaped = false;
        } else if character == b'\\' && quoted {
            escaped = true;
        } else if character == b'"' {
            quoted = !quoted;
        } else if !quoted && character == b',' {
            authority |= &line[previous_option..offset] == b"cert-authority";
            previous_option = offset + 1;
        } else if !quoted && character.is_ascii_whitespace() {
            let key = parse_public_fields(&line[offset..])?;
            authority |= &line[previous_option..offset] == b"cert-authority";
            return Some((key, authority));
        }
    }
    None
}

fn parse_public_fields(line: &[u8]) -> Option<PublicKey> {
    let mut fields = line
        .split(|byte| byte.is_ascii_whitespace())
        .filter(|field| !field.is_empty());
    let algorithm = std::str::from_utf8(fields.next()?).ok()?;
    let material = std::str::from_utf8(fields.next()?).ok()?;
    PublicKey::from_openssh(&format!("{algorithm} {material}")).ok()
}

pub(crate) fn quote(text: &str) -> String {
    format!("'{}'", text.replace('\'', "'\"'\"'"))
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::{fs, process::Command};

    #[test]
    fn interrupted_or_overlong_replacement_preserves_remote_authorization() {
        let home = tempfile::tempdir().unwrap();
        let directory = home.path().join(".ssh");
        fs::create_dir(&directory).unwrap();
        let authorization = directory.join("authorized_keys");
        let original = b"# existing fixture\n";
        fs::write(&authorization, original).unwrap();

        let run = |payload: &[u8]| {
            let mut process = Command::new("sh")
                .args(["-c", FILE_SESSION, "msh-authorized-keys", "write"])
                .env("HOME", home.path())
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .spawn()
                .unwrap();
            process.stdin.take().unwrap().write_all(payload).unwrap();
            let success = process.wait().unwrap().success();
            assert!(!fs::read_dir(&directory).unwrap().any(|entry| {
                let name = entry.unwrap().file_name();
                let name = name.to_string_lossy();
                name != ".msh-authorized-keys.lock" && name.starts_with(".msh-authorized-keys.")
            }));
            success
        };
        assert!(!run(b"replace 10\nshort"));
        assert_eq!(fs::read(&authorization).unwrap(), original);
        assert!(!run(b"replace 3\nlong"));
        assert_eq!(fs::read(&authorization).unwrap(), original);
        assert!(run(b"replace 3\nnew"));
        assert_eq!(fs::read(authorization).unwrap(), b"new");
    }

    #[test]
    fn key_options_do_not_change_identity_or_confuse_certificate_authorities() {
        let key = PublicKey::from_openssh(
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        )
        .unwrap();
        let text = key.to_openssh().unwrap();
        let line = format!("command=\"arg,cert-authority,arg\" {text} ");
        let mut content = line.into_bytes();
        content.extend_from_slice(b"\xff\n# preserve raw comments\xff");
        assert!(modified(&content, &key, false).unwrap().is_none());
        assert_eq!(
            modified(&content, &key, true).unwrap().unwrap(),
            b"# preserve raw comments\xff"
        );
        let authority = format!("restrict,cert-authority {text}\n");
        assert!(modified(authority.as_bytes(), &key, true).is_err());
    }
}

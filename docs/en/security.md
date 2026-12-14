# Connections and trust

[msh](../../README.md)

Connect using the host's default account or specify a login explicitly.

```bash
msh prod
msh prod alice
msh alice@prod
msh connect prod --ssh
msh alice@prod --force
msh alice@prod --ssh --force
```

`--ssh` opens an ordinary OpenSSH session with the saved login, port, keys and normal host verification. It skips the msh clipboard and `msh-remote`.

For a rescue system with a different server key, use `msh prod --ssh --force`. This disables forwarding and skips the helper. For clipboard support, use `msh prod --force`. With your permission, msh uploads a temporary helper to `~/.msh-session-<id>/` with an independent one-time secret. This directory is removed on normal exit but may remain after a disconnect.

`--force` ignores the saved server key. **Verify the SHA-256 fingerprint against your provider's console** before confirming in an interactive terminal. All subsequent connections in this session require the confirmed key. OpenSSH's `Permanently added` message refers to a temporary file. Your `known_hosts` and permanent device pairings stay unchanged. Omit `--force` when returning to the regular system. Both flags conflict with `--trust`. Plain `--ssh` also excludes `--remote-package`.

If the host has only one account, `msh` selects it automatically. If several accounts are available and none is set as the default, `msh` prompts you to choose one in an interactive terminal.

With `--force`, msh reads selected connection and authentication options from `ssh -G` and starts a fresh connection with `-F none`. User port forwards, agent forwarding and X11 forwarding are disabled. Clipboard sessions keep only the helper’s reverse tunnel. If a jump host depends on an alias in your SSH config, check that the route still works.

## Clipboard

To copy text from the server to your local clipboard, run this in the remote shell.

```bash
msh-copy < report.txt
```

To let the remote shell read your local clipboard, start a new session from your computer with `--trust`.

```bash
msh prod --trust
```

Then run this on the server.

```bash
msh-paste > report.txt
```

**Only use `--trust` with a remote environment you trust.** The remote account can read your local clipboard for the duration of that session, including text you copy after connecting.

## Remote helper

On a normal first connection, msh asks before sending the bundled Linux x86-64 helper over SSH. It installs `~/.msh-remote/bin/msh-remote` under the selected account with `msh-copy` and `msh-paste` symlinks alongside it. Check the version with `msh h remote status prod`.

Each local profile pairs independently. Its secret is stored in the profile's `pairings/` directory and in `~/.msh-remote/clients/<id>` on the server. A second device therefore prompts again. Pairing uploads the binary again but replaces it only if the contents differ. `msh h remote remove prod` removes the helper and all device pairings for that remote account.

If the helper version is incompatible, msh offers to update it and reconnect. To update manually, run `msh h remote update prod`. Use `msh h remote update --all` to update every account paired with the current local profile without prompts.

At interactive login, `msh-remote` displays up to 64 KiB each from `/run/motd.dynamic` and `/etc/motd` when available. It skips scripts that refresh these files. Create `~/.hushlogin` on the server to hide the greeting.

# Profiles and diagnostics

[msh](../../README.md)

## Profiles and permissions

By default, `msh` stores its state in `~/.ssh/msh`. Use absolute paths for custom profiles.

| Variable | Purpose |
| --- | --- |
| `MSH_SSH_DIR` | Select a different SSH directory. State defaults to its `msh` subdirectory. |
| `MSH_STATE_DIR` | Set a separate state directory. Commands that need an SSH directory also require `MSH_SSH_DIR` when this variable is set. |

**Linux.** `msh` looks up the home directory for the effective user ID in the system account database, even if `HOME` points elsewhere. For example, `sudo -u alice msh h ls` lists Alice's hosts. If numeric `SUDO_UID` differs from the effective user ID, `msh` prints the selected profile path to `stderr`.

The effective user must own the profile directories and SSH `config` file. Group and other users must have no write access to them.

**Windows.** Create the profile under the same Windows account you'll use to run `msh`. Even in an elevated terminal, new profile files and directories belong to that user. `msh` leaves ownership and permissions on existing resources unchanged.

## OpenSSH integration

On Linux and Windows, the default profile uses `Include "msh/config"` and key paths such as `IdentityFile "~/.ssh/msh/keys/<sha256>/id_ed25519"`. These paths work with OpenSSH and Git for Windows. Paths outside your home directory stay absolute. If you already enabled integration, run `msh config enable` once after updating to refresh both files.

The first time you add a host interactively, `msh` offers to add an `Include` directive to your SSH config. Press Enter to accept. You can then use the same alias with standard OpenSSH tools and Git over SSH.

```bash
ssh prod
scp file.txt prod:~/
sftp prod
```

If you decline or run `msh config disable`, the prompt won't appear again. Sessions without a terminal and commands run with `--non-interactive` skip the prompt.

| Command | Action |
| --- | --- |
| `msh config preview` | Show the generated OpenSSH configuration without changing files. |
| `msh config enable` | Add the `Include` directive to your SSH config. |
| `msh config disable` | Remove the directive and keep your saved hosts and keys. |

## Diagnostics

```bash
msh h test alice@prod
msh h test alice@prod --key a3f82e91
msh h test --all
msh config check
msh config repair
```

`h test` reports stages observed by OpenSSH, any identified key, and elapsed time. Batch mode processes up to four accounts at once without prompts. `UNKNOWN` means the trace did not establish the result, for example when a proxy resolves the destination. `N/A` for execution means authentication succeeded and the service explicitly denies remote commands.

`config check` inspects profile data, key pairs, and OpenSSH integration. `config repair` reconciles unfinished transactions, regenerates derived configuration, and restores missing public keys and repairable managed Includes. Explicitly disabled integration stays disabled. Reported issues such as missing private keys, conflicting directives, and invalid canonical state require manual repair.

Use `--key ID` to test a specific key. Diagnostics require an already trusted host. Verify its fingerprint independently before first use. In `--all`, hosts without logins appear with dashes. Explanations and totals go to stderr.

Encrypted key checks compare public identities. They cannot verify encrypted private material without the passphrase. If `state.toml` is missing while managed data remains, restore it from a backup before writing to the profile.

## Command reference

| Command | Purpose |
| --- | --- |
| `msh host` / `msh h` | Manage hosts, test connections, and maintain the remote helper. |
| `msh h user` / `msh h u` | Manage the logins and default account for a host. |
| `msh key` / `msh k` | Generate, import, install, and revoke SSH keys. |
| `msh connect` | Open an interactive SSH session with clipboard support. |
| `msh config` | Preview, enable, or disable OpenSSH integration. |
| `msh completion` | Manage tab completion for Bash, Fish, PowerShell, or CMD with Clink. |

In an interactive terminal, `msh` prompts for missing required arguments. Use `--help` at any level to see the available commands and options.

```bash
msh --help
msh h --help
msh h remote --help
```

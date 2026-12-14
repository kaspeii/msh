# msh

**English** · [Русский](README.ru.md)

**Manage SSH. Keep OpenSSH.**

`msh` is a command-line tool for Linux and Windows that manages SSH hosts, accounts, and keys. Use your saved aliases with OpenSSH, SCP, SFTP, and Git, or open a session with `msh` to share text between a remote shell and your local clipboard.

## Quick start

Replace `server.example.com` and `alice` with your server address and login name.

```bash
msh h add prod server.example.com alice
msh k install prod
msh prod
```

1. Save the host as `prod` and generate a key pair with the same name. If you omit the login name, `msh h add` defaults to `root`.
2. Install the public key in the remote account's `authorized_keys` file. You'll need an existing way to sign in, such as a password.
3. Connect to `prod`. The first time you connect, `msh` asks for permission to install or pair its bundled clipboard helper, `msh-remote`.

## Installation

Install the OpenSSH client. Download the archive for your platform and `SHA256SUMS` from [GitHub Releases](https://github.com/kaspeii/msh/releases). Verify the archive's SHA-256 checksum, extract it, and put the executable in a directory on your `PATH`.

| Client platform | Archive |
| --- | --- |
| Linux x86-64 | `msh-linux-x86_64.tar.gz` |
| Windows x64 | `msh-windows-x86_64.zip` |

Interactive `msh` sessions require a Linux x86-64 server. On a Linux client, install `xclip` for X11 or `wl-clipboard` for Wayland.

## OpenSSH integration

On Linux and Windows, the default profile uses `Include "msh/config"` and key paths such as `IdentityFile "~/.ssh/msh/keys/prod/id_ed25519"`. These paths work with OpenSSH and Git for Windows. Paths outside your home directory stay absolute. If you already enabled integration, run `msh config enable` once after updating to refresh both files.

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

## Hosts, accounts, and keys

Connect using the host's default account or specify a login explicitly.

```bash
msh prod
msh prod alice
msh alice@prod
```

If the host has only one account, `msh` selects it automatically. If several accounts are available and none is set as the default, `msh` prompts you to choose one in an interactive terminal.

```bash
msh h ls
msh h show prod
msh h u show prod
msh h u add prod deploy
msh h u default prod deploy
msh k ls
```

To set the initial default login when creating a host, use `msh h add prod server.example.com alice --default`. The `DEFAULT` column in `msh h ls` shows the login that `msh prod` will select automatically. `msh h show prod` includes the saved login names. `msh h u show prod` includes their key assignments. Use `msh h u rm prod deploy` to remove a saved login.

Keys are stored independently of hosts, so you can use one key for several accounts. To create a key named `work`, print its public key, and use it for `alice@prod`, run the following commands.

```bash
msh k add work
msh k pub work
msh k install work prod alice
msh k bind work prod alice
```

`install` authorizes the public key on the server. `bind` tells the local client which key to use for that account. When adding a login, use `msh h u add prod deploy --key work` to save a local key assignment in the same step. Use `msh k unbind work prod alice` to remove the local assignment and `msh k authorized prod alice` to read the server's authorized keys.

`bind`, `unbind`, `install`, and `revoke` use the host's default or only login when `USER` is omitted. If `HOST` is also omitted, they use the host whose alias matches the key name, as in `msh k bind prod`.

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

### Remote helper

To update the helper on an existing host, run `msh h remote update prod` locally.

At interactive login, `msh-remote` displays up to 64 KiB each from `/run/motd.dynamic` and `/etc/motd` when available. It skips scripts that refresh these files. Create `~/.hushlogin` on the server to hide the greeting.

## Profiles and permissions

By default, `msh` stores its state in `~/.ssh/msh`. Use absolute paths for custom profiles.

| Variable | Purpose |
| --- | --- |
| `MSH_SSH_DIR` | Select a different SSH directory. State defaults to its `msh` subdirectory. |
| `MSH_STATE_DIR` | Set a separate state directory. Commands that need an SSH directory also require `MSH_SSH_DIR` when this variable is set. |

**Linux.** `msh` looks up the home directory for the effective user ID in the system account database, even if `HOME` points elsewhere. For example, `sudo -u alice msh h ls` lists Alice's hosts. When running as root with a numeric `SUDO_UID`, `msh` prints the selected profile path to `stderr`. Running directly as root without that variable produces no warning.

The effective user must own the profile directories and SSH `config` file. Group and other users must have no write access to them.

**Windows.** Create the profile under the same Windows account you'll use to run `msh`. Even in an elevated terminal, new profile files and directories belong to that user. `msh` leaves ownership and permissions on existing resources unchanged.

## Shell completion

Run `msh completion enable` once, then open a new shell. On your first interactive host setup, `msh` also offers to enable completion if it recognizes your shell. Declining the offer or running `disable` stops further prompts for that shell in the current msh profile.

| Command | Action |
| --- | --- |
| `msh completion` | Show the configuration status and startup file in a terminal. |
| `msh completion status` | Show the status even when redirecting output. |
| `msh completion enable` | Add a marked completion block to the shell's startup file. |
| `msh completion disable` | Remove the block added by msh. |
| `msh completion print` | Print the script for manual setup. |

You can specify a shell, for example `msh completion enable fish`, or use `--interactive` to choose from a menu. The supported shells are Bash (`~/.bashrc`), Fish (`~/.config/fish/completions/msh.fish`), and PowerShell (the current user's console `$PROFILE`). Run the command from the PowerShell edition you use. The status describes the file on disk. A shell started with `-NoProfile` will skip it.

The installer leaves recognized manual setups and edited blocks untouched. For compatibility, `msh completion bash`, `msh completion fish`, and `msh completion powershell` still print scripts. Piping or redirecting bare `msh completion` also prints the script.

## Command reference

| Command | Purpose |
| --- | --- |
| `msh host` / `msh h` | Manage hosts, test connections, and maintain the remote helper. |
| `msh h user` / `msh h u` | Manage the logins and default account for a host. |
| `msh key` / `msh k` | Generate, import, install, and revoke SSH keys. |
| `msh connect` | Open an interactive SSH session with clipboard support. |
| `msh config` | Preview, enable, or disable OpenSSH integration. |
| `msh completion` | Manage tab completion for Bash, Fish, or PowerShell. |

In an interactive terminal, `msh` prompts for missing required arguments. Use `--help` at any level to see the available commands and options.

```bash
msh --help
msh h --help
msh h remote --help
```

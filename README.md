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

1. Save the host as `prod` and generate a primary key for its first account. If you omit the login name, `msh h add` defaults to `root`.
2. Install the public key in the remote account's `authorized_keys` file. You'll need an existing way to sign in, such as a password.
3. Connect to `prod`. The first time you connect, `msh` asks for permission to install or pair its bundled clipboard helper, `msh-remote`.

## Installation

Install OpenSSH and download the [msh release](https://github.com/kaspeii/msh/releases) for Linux x86-64 or Windows x64. Clipboard sessions require a Linux x86-64 server. Each device pairs independently.

Back up your profile before upgrading. The first state write automatically upgrades versions 1 and 2 to format 3.

## Connecting

`msh prod --ssh` opens an ordinary OpenSSH session. For temporary access to a rescue system, use `msh prod --ssh --force` or `msh prod --force` with clipboard support. **Verify the fingerprint against your provider’s console** before confirming. The permanent `known_hosts` file stays unchanged.

Run `msh config enable` to use your aliases with `ssh`, `scp`, `sftp` and Git.

## Clipboard

```bash
# In the remote shell
msh-copy < report.txt

# Only when connected with msh prod --trust
msh-paste > report.txt
```

## Documentation

- [Installation and shell completion](docs/en/installation.md)
- [Keys, safe rotation and migration](docs/en/keys.md)
- [Trust, clipboard and msh-remote](docs/en/security.md)
- [Profiles, diagnostics and commands](docs/en/configuration.md)

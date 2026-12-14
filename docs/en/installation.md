# Installation and shell completion

[msh](../../README.md)

## Installation

Install the OpenSSH client. Download the archive for your platform and `SHA256SUMS` from [GitHub Releases](https://github.com/kaspeii/msh/releases). Verify the archive's SHA-256 checksum, extract it, and put the executable in a directory on your `PATH`.

| Client platform | Archive |
| --- | --- |
| Linux x86-64 | `msh-linux-x86_64.tar.gz` |
| Windows x64 | `msh-windows-x86_64.zip` |

Interactive `msh` sessions require a Linux x86-64 server. On a Linux client, install `xclip` for X11 or `wl-clipboard` for Wayland.

## Shell completion

Run `msh completion enable` once, then open a new shell. On your first interactive host setup, `msh` also offers to enable completion if it recognizes your shell. Declining the offer or running `disable` stops further prompts for that shell in the current msh profile.

| Command | Action |
| --- | --- |
| `msh completion` | Show the configuration status and startup file in a terminal. |
| `msh completion status` | Show the status even when redirecting output. |
| `msh completion enable` | Add a marked completion block to the shell's startup file. |
| `msh completion disable` | Remove the block added by msh. |
| `msh completion print` | Print the script for manual setup. |

You can specify a shell, for example `msh completion enable fish`, or use `--interactive` to choose from a menu. Bash uses `~/.bashrc`, Fish uses `~/.config/fish/completions/msh.fish`, and PowerShell uses the current user's console `$PROFILE`. Run the command from the PowerShell edition you use. The status describes the file on disk. A shell started with `-NoProfile` will skip it. On Windows, msh accepts a PowerShell profile owned by the local Administrators group if the file passes the usual access checks.

For CMD, install and activate [Clink](https://chrisant996.github.io/clink/), run `msh completion enable cmd`, and reopen CMD with Clink. The script is installed in `%CLINK_PROFILE%` when set, or in `%LOCALAPPDATA%\clink` by default. If Clink loads scripts from a custom directory listed by `clink info`, use `msh completion print cmd` to save a `.lua` script there instead.

The installer leaves recognized manual setups and edited blocks untouched. For compatibility, `msh completion bash`, `msh completion fish`, and `msh completion powershell` still print scripts. Piping or redirecting bare `msh completion` also prints the script.

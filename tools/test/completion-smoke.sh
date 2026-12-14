#!/bin/sh
set -eu

msh=$1
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
export MSH_STATE_DIR=$work/state
mkdir "$work/bin"
ln -s "$msh" "$work/bin/msh"
export PATH="$work/bin:$PATH"

msh h add production example.test root --no-key
msh h u add production deploy
msh h add staging stage.example guest --no-key
msh k add work --no-passphrase
msh k add spare --no-passphrase
msh k bind work production root
test "$(msh __complete -- key pub wo)" = work
test "$(msh __complete -- connect production de)" = deploy
test "$(msh __complete -- connect root@pro)" = root@production
test "$(msh __complete -- h u default production de)" = deploy
test "$(msh __complete -- h u remove production ro)" = root
test "$(msh __complete -- h user add production other --key wo)" = work
test "$(msh __complete -- k unbind '')" = work
test "$(msh __complete -- k unbind work '')" = production
test "$(msh __complete -- k unbind work production '')" = root
test -z "$(msh __complete -- k unbind spare '')"
test -z "$(msh __complete -- k unbind work staging '')"
test "$(msh __complete -- k bind work production de)" = deploy
test "$(msh __complete -- h test --key=wo)" = --key=work
for alias in h k; do msh __complete -- '' | grep -Fxq "$alias"; done
msh __complete -- h '' | grep -Fxq u
if msh __complete -- '' | grep -Eq '^(u|user)$'; then
    echo 'Unexpected top-level user command' >&2
    exit 1
fi
msh completion bash > "$work/bash"
msh completion fish > "$work/fish"
msh completion powershell > "$work/completion.ps1"
export MSH_COMPLETION_DIR="$work"
if SHELL=/bin/bash python3 -c 'import subprocess; exit(subprocess.call(["msh", "--non-interactive", "completion"]))' > "$work/unknown" 2> "$work/error"; then
    echo 'Unexpectedly detected the login shell instead of the calling shell' >&2
    exit 1
fi
test ! -s "$work/unknown"
grep -q 'bash.*fish.*powershell' "$work/error"
printf '\n' | timeout 10 script -qefc 'msh completion --interactive > "$MSH_COMPLETION_DIR/menu"' /dev/null > "$work/prompt"
cmp "$work/bash" "$work/menu"
bash -c '
    set -e
    SHELL=/bin/fish msh completion > "$MSH_COMPLETION_DIR/auto"
    cmp "$MSH_COMPLETION_DIR/bash" "$MSH_COMPLETION_DIR/auto"
    source <(msh completion)
    COMP_WORDS=(msh connect production de)
    COMP_CWORD=3
    _msh_complete
    test "${COMPREPLY[*]}" = deploy
    COMP_WORDS=(msh connect root @ pro)
    COMP_CWORD=4
    _msh_complete
    test "${COMPREPLY[*]}" = production
    COMP_WORDS=(msh connect root @)
    COMP_CWORD=3
    _msh_complete
    test "${COMPREPLY[*]}" = production
'
fish -c '
    msh completion > "$MSH_COMPLETION_DIR/auto"
    cmp "$MSH_COMPLETION_DIR/fish" "$MSH_COMPLETION_DIR/auto"; or exit 1
    msh completion | source
    test (complete -C "msh connect production de") = deploy
'
pwsh -NoLogo -NoProfile -Command '
    $ErrorActionPreference = "Stop"
    if ((msh completion | Out-String) -cne (msh completion powershell | Out-String)) {
        throw "PowerShell detection failed"
    }
    msh completion | Out-String | Invoke-Expression
    $line = "msh connect production de"
    $result = TabExpansion2 $line $line.Length
    if ($result.CompletionMatches.CompletionText -ne "deploy") {
        throw "Expected deploy, found $($result.CompletionMatches.CompletionText)"
    }
'
printf 'Completion verified in Bash, Fish and PowerShell\n'

# This test runs in the disposable container. Use the account's real startup
# paths so each new shell must load the installed completion on its own.
test -f /.dockerenv
unset XDG_CONFIG_HOME
for shell in bash fish powershell; do
    msh completion print "$shell" > "$work/printed"
    msh completion "$shell" | cmp - "$work/printed"
    msh completion enable "$shell"
    msh completion enable "$shell"
    msh completion status "$shell" | grep -q 'completion: enabled'
done
script -qefc 'bash -c "msh completion; exit"' /dev/null </dev/null | grep -q 'Bash completion: enabled'
script -qefc "bash -ic 'complete -p msh | grep -q _msh_complete'" /dev/null </dev/null
fish -c 'test (complete -C "msh connect production de") = deploy'
pwsh -NoLogo -Command '
    $line = "msh connect production de"
    if ((TabExpansion2 $line $line.Length).CompletionMatches.CompletionText -ne "deploy") { exit 1 }
'
for shell in bash fish powershell; do
    msh completion disable "$shell"
    msh completion status "$shell" | grep -q 'completion: disabled'
done
export MSH_STATE_DIR="$work/new-state"
export MSH_SSH_DIR="$work/new-ssh"
test ! -e "$MSH_STATE_DIR"
(sleep 1; printf nn) | timeout 10 script -qefc 'bash -c "msh h add first first.example --no-key && msh h add second second.example --no-key; exit"' /dev/null > "$work/choices"
test "$(grep -c 'Enable Bash tab completion' "$work/choices")" = 1
msh completion status bash | grep -q 'completion: disabled'
export MSH_STATE_DIR="$work/accepted-state"
(sleep 1; printf ny) | timeout 10 script -qefc 'bash -c "msh h add new new.example --no-key; exit"' /dev/null > "$work/accepted"
msh completion status bash | grep -q 'completion: enabled'
msh completion disable bash
timeout 10 script -qefc 'bash -c "msh h add final final.example --no-key; exit"' /dev/null </dev/null > "$work/last"
if grep -q 'Enable Bash tab completion' "$work/last"; then exit 1; fi
echo 'Persistent completion and first-host prompts verified'

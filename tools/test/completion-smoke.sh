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
msh u add production deploy
msh k add work --no-passphrase
msh k add spare --no-passphrase
msh u bind production root work
test "$(msh __complete -- key pub wo)" = work
test "$(msh __complete -- connect production de)" = deploy
test "$(msh __complete -- connect root@pro)" = root@production
test "$(msh __complete -- u unbind production root '')" = work
test "$(msh __complete -- h test --key=wo)" = --key=work
for alias in h k u; do msh __complete -- '' | grep -Fxq "$alias"; done
msh completion bash > "$work/bash"
msh completion fish > "$work/fish"
msh completion powershell > "$work/completion.ps1"
export MSH_COMPLETION_DIR="$work"
bash -c '
    set -e
    source "$MSH_COMPLETION_DIR/bash"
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
    source "$MSH_COMPLETION_DIR/fish"
    test (complete -C "msh connect production de") = deploy
'
pwsh -NoLogo -NoProfile -Command '
    $ErrorActionPreference = "Stop"
    . "$env:MSH_COMPLETION_DIR/completion.ps1"
    $line = "msh connect production de"
    $result = TabExpansion2 $line $line.Length
    if ($result.CompletionMatches.CompletionText -ne "deploy") {
        throw "Expected deploy, found $($result.CompletionMatches.CompletionText)"
    }
'
printf 'Completion verified in Bash, Fish and PowerShell\n'

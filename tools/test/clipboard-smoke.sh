#!/bin/sh
set -eu

work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT

# Test the ordinary connection first, then the explicit trusted connection.
printf '%s\n' 'printf "msh-clipboard-probe\n" | msh-copy || exit 6' 'msh-paste' 'exit 0' |
    timeout 20 script -qefc 'exec "$MSH_TEST_BIN" lab' /dev/null > "$work/copy.log" 2>&1 ||
    { cat "$work/copy.log" >&2; exit 1; }
grep -Fq 'clipboard reading requires msh connect --trust' "$work/copy.log" ||
    { cat "$work/copy.log" >&2; exit 1; }
printf 'msh-clipboard-probe\n' > "$work/expected"
if [ -n "${WAYLAND_DISPLAY:-}" ]; then
    wl-paste --no-newline --type text > "$work/after" || { cat "$work/copy.log" >&2; exit 1; }
else
    xclip -selection clipboard -target UTF8_STRING -out > "$work/after" || { cat "$work/copy.log" >&2; exit 1; }
fi
cmp "$work/expected" "$work/after"

printf '%s\n' 'msh-paste || exit 6' 'exit 0' |
    timeout 20 script -qefc 'exec "$MSH_TEST_BIN" connect operator@lab --trust' /dev/null > "$work/paste.log" 2>&1 ||
    { cat "$work/paste.log" >&2; exit 1; }
grep -Fq 'msh-clipboard-probe' "$work/paste.log" ||
    { cat "$work/paste.log" >&2; exit 1; }
printf 'Clipboard %s: copy survived exit; paste restricted to trusted connection\n' "${WAYLAND_DISPLAY:+Wayland}${DISPLAY:+X11}"

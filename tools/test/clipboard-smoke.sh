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

if [ -z "${WAYLAND_DISPLAY:-}" ]; then
    mkdir "$work/stubs"
    cat > "$work/stubs/xclip" <<'PYTHON'
#!/usr/bin/python3
import os
import signal

signal.signal(signal.SIGTERM, signal.SIG_IGN)
open(os.environ["MSH_TEST_HANG_MARKER"], "w").close()
while True:
    signal.pause()
PYTHON
    chmod 700 "$work/stubs/xclip"
    printf '%s\n' 'msh-paste </dev/null >/dev/null 2>&1 & sleep 2; exit 0' |
        env PATH="$work/stubs:$PATH" MSH_TEST_HANG_MARKER="$work/started" \
            timeout 12 script -qefc 'exec "$MSH_TEST_BIN" connect operator@lab --trust' \
            /dev/null > "$work/hang.log" 2>&1 ||
        { cat "$work/hang.log" >&2; exit 1; }
    test -f "$work/started"
    printf 'Clipboard session exited while its backend ignored the first termination signal\n'
fi

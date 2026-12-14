#!/bin/sh
set -eu

work=$(mktemp -d)
stalled=
child=
ssh_master() {
    ssh -F "$MSH_SSH_DIR/config" -S "$work/master" -l operator -p 2222 \
        -i "$MSH_SSH_DIR/msh/keys/$bootstrap/id_ed25519" -o HostName=127.0.0.1 "$@" lab
}
cleanup() {
    if [ -n "$stalled" ]; then kill -CONT "$stalled" 2>/dev/null || true; fi
    if [ -n "$child" ]; then kill "$child" 2>/dev/null || true; fi
    if [ -S "$work/master" ]; then ssh_master -O exit >/dev/null 2>&1 || true; fi
    rm -rf -- "$work"
}
trap cleanup EXIT

ssh_master -fMN -o BatchMode=yes
printf '%s\n' 'printf "\nCONNECTED_%s\n" "$$"; exec sleep 120' |
    timeout 75 script -qefc 'exec "$MSH_TEST_BIN" connect lab' /dev/null > "$work/closed" 2>&1 &
child=$!

shell=
for attempt in 1 2 3 4 5; do
    shell=$(sed -n 's/^CONNECTED_\([0-9][0-9]*\)\r$/\1/p' "$work/closed" | head -n 1)
    if [ -n "$shell" ]; then break; fi
    sleep 1
done
if [ -z "$shell" ]; then cat "$work/closed" >&2; exit 1; fi

# Suspend only the test connection's server process to simulate a quiet link.
parent=$shell
for attempt in 1 2 3 4 5; do
    parent=$(ps -o ppid= -p "$parent" | tr -d ' ')
    if [ "$(ps -o comm= -p "$parent")" = sshd ]; then stalled=$parent; break; fi
done
test -n "$stalled"
kill -STOP "$stalled"
if wait "$child"; then cat "$work/closed" >&2; exit 1; fi
child=
grep -iq 'not responding' "$work/closed" || { cat "$work/closed" >&2; exit 1; }
ssh_master -O check >/dev/null 2>&1
printf 'Unresponsive SSH session timed out while an existing OpenSSH master stayed open\n'

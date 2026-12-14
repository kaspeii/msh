#!/bin/sh
set -eu
umask 077

if [ "$#" -ne 3 ]; then
    printf 'Usage: %s ARCHIVE FINGERPRINT x11|wayland|both\n' "$0" >&2
    exit 2
fi

archive=$1
fingerprint=$2
mode=$3
case "$mode" in x11|wayland|both) ;; *) exit 2 ;; esac

work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
tar -xzf "$archive" -C "$work"
msh="$work/msh"
export MSH_SSH_DIR="$work/ssh profile"
mkdir "$MSH_SSH_DIR"

config="$MSH_SSH_DIR/config"
printf 'Host *\n    UserKnownHostsFile "%s/known_hosts"\n    StrictHostKeyChecking yes\n    HashKnownHosts yes\n    IdentityAgent none\n    IdentitiesOnly yes\n' \
    "$MSH_SSH_DIR" > "$config"
"$msh" --non-interactive h add native 127.0.0.1 fixture 32222 --no-passphrase
"$msh" h trust native --fingerprint "$fingerprint" --yes
grep -q '^|1|' "$MSH_SSH_DIR/known_hosts"
"$msh" h show native | grep -Fq "$fingerprint"
printf 'When asked for the disposable account password, enter msh-native-fixture.\n'
"$msh" k install native
native_id=$("$msh" k show native | awk '/^ID:/ {print $2}')
"$msh" h test native --key "$native_id"
key="$MSH_SSH_DIR/msh/keys/$native_id/id_ed25519"
test "$(stat -c '%a:%u' "$key")" = "600:$(id -u)"

cp "$config" "$work/config-before"
"$msh" config enable
test "$(ssh -F "$config" -T native id -un)" = fixture
printf 'msh-native-transfer' > "$work/upload"
scp -q -B -F "$config" "$work/upload" native:upload.txt
printf 'get upload.txt %s/download\n' "$work" | sftp -q -b - -F "$config" native
cmp "$work/upload" "$work/download"
"$msh" config disable
cmp "$work/config-before" "$config"
"$msh" h test native --key "$native_id"

clipboard_check() {
    sentinel="msh-linux-clipboard-$1"
    printf '\nAccept the installation prompt if shown. In the remote shell, run:\n'
    printf "printf '%s' | msh-copy; msh-paste; exit 0\n" "$sentinel"
    printf 'Copy should succeed and paste should be refused.\n'
    "$msh" connect native
    if [ "$1" = x11 ]; then
        timeout 8 xclip -selection clipboard -target UTF8_STRING -out > "$work/clipboard"
    else
        timeout 8 wl-paste --no-newline --type text > "$work/clipboard"
    fi
    printf '%s' "$sentinel" > "$work/expected"
    cmp "$work/expected" "$work/clipboard"

    printf 'In the trusted shell, run msh-paste. Verify that it prints %s, then exit.\n' "$sentinel"
    "$msh" connect fixture@native --trust
    printf '%s system clipboard verified.\n' "$1"
}

if [ "$mode" != wayland ]; then
    (unset WAYLAND_DISPLAY; clipboard_check x11)
fi
if [ "$mode" != x11 ]; then
    (unset DISPLAY; clipboard_check wayland)
fi
"$msh" h remote remove native --yes
printf 'Native Linux checks complete.\n'

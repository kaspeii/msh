#!/bin/sh
set -eu

run_dir=$(mktemp -d)
pid=
compositor=
wayland_runtime=
cleanup() {
    if [ "$run_dir/motd" -ef /run/motd.dynamic ]; then rm /run/motd.dynamic; fi
    if [ -n "$compositor" ]; then
        kill "$compositor" 2>/dev/null || true
        wait "$compositor" 2>/dev/null || true
    fi
    if [ -n "$pid" ]; then
        kill "$pid" 2>/dev/null || true
        wait "$pid" 2>/dev/null || true
    fi
    rm -rf -- "$run_dir"
    if [ -n "$wayland_runtime" ]; then rm -rf -- "$wayland_runtime"; fi
}
trap cleanup EXIT

useradd -m -g users -s /bin/bash operator
useradd -m -g users -s /usr/bin/fish deploy
useradd -m -g users -s /bin/sh guest
printf '%s\n' 'export MSH_FIXTURE_LOGIN=bash' 'export PATH="$HOME/profile-tools:/usr/bin:/bin"' > /home/operator/.bash_profile
install -d -o deploy -g users /home/deploy/.config /home/deploy/.config/fish
printf '%s\n' 'if status is-login' '    set -gx MSH_FIXTURE_LOGIN fish' '    set -gx PATH "$HOME/profile-tools" /usr/bin /bin' 'end' > /home/deploy/.config/fish/config.fish
chown operator:users /home/operator/.bash_profile
chown deploy:users /home/deploy/.config/fish/config.fish
passwd -d guest >/dev/null
printf '%s\n' 'operator:fixture-password' 'deploy:fixture-password' | chpasswd
mkdir -p /run/sshd
ssh-keygen -q -t ed25519 -N '' -f "$run_dir/host"
for user in operator deploy; do
    ssh-keygen -q -t ed25519 -N '' -f "$run_dir/$user"
    install -d -o "$user" -g users -m 700 "/home/$user/.ssh"
    install -o "$user" -g users -m 600 "$run_dir/$user.pub" "/home/$user/.ssh/authorized_keys"
done

cat > "$run_dir/sshd_config" <<EOF
ListenAddress 127.0.0.1
Port 2222
HostKey $run_dir/host
UsePAM no
PasswordAuthentication yes
PermitEmptyPasswords yes
KbdInteractiveAuthentication no
PermitRootLogin no
Subsystem sftp internal-sftp
PidFile $run_dir/sshd.pid
EOF
/usr/sbin/sshd -t -f "$run_dir/sshd_config"
/usr/sbin/sshd -D -e -f "$run_dir/sshd_config" > "$run_dir/sshd.log" 2>&1 &
pid=$!
printf '[127.0.0.1]:2222 %s\n' "$(cat "$run_dir/host.pub")" > "$run_dir/known_hosts"
cat > "$run_dir/config" <<EOF
Host fixture
    HostName 127.0.0.1
    User operator
    Port 2222
    BatchMode yes
    StrictHostKeyChecking yes
    UserKnownHostsFile $run_dir/known_hosts
    IdentitiesOnly yes
Match originalhost fixture user operator
    IdentityFile $run_dir/operator
Match originalhost fixture user deploy
    IdentityFile $run_dir/deploy
EOF

ready=no
for attempt in 1 2 3 4 5; do
    if [ "$(ssh -F "$run_dir/config" fixture id -un 2>/dev/null)" = operator ]; then
        ready=yes
        break
    fi
    sleep 1
done
if [ "$ready" != yes ]; then
    cat "$run_dir/sshd.log" >&2
    exit 1
fi
test "$(ssh -F "$run_dir/config" deploy@fixture id -un)" = deploy
test "$(ssh -T -G -F "$run_dir/config" fixture | awk '$1 == "identityfile" {print $2}')" = "$run_dir/operator"
test "$(ssh -T -G -F "$run_dir/config" deploy@fixture | awk '$1 == "identityfile" {print $2}')" = "$run_dir/deploy"
sed '/    User operator/d' "$run_dir/config" > "$run_dir/no-default"
test "$(ssh -T -G -F "$run_dir/no-default" fixture | awk '$1 == "user" {print $2}')" = "$(id -un)"
printf 'OpenSSH fixture: verified host key; default operator and explicit deploy used distinct keys\n'

if [ "$#" -gt 0 ]; then
    msh=$1
    export MSH_TEST_BIN="$msh"
    (
        unset MSH_SSH_DIR MSH_STATE_DIR SUDO_UID SUDO_USER
        export HOME="$run_dir/unrelated"
        "$msh" h ls > "$run_dir/root.out" 2> "$run_dir/root.err"
        test ! -s "$run_dir/root.err"
        export SUDO_UID="$(id -u operator)" SUDO_USER=operator
        "$msh" h ls > "$run_dir/sudo.out" 2> "$run_dir/sudo.err"
        cmp "$run_dir/root.out" "$run_dir/sudo.out"
        grep -Fq 'Warning: sudo changed the effective user. Using msh profile /root/.ssh/msh' "$run_dir/sudo.err"
        MSH_STATE_DIR="$run_dir/explicit" "$msh" h ls 2> "$run_dir/explicit.err" > /dev/null
        grep -Fq "$run_dir/explicit" "$run_dir/explicit.err"
        test ! -e "$HOME"
        runuser -u guest -- env HOME=/root SUDO_UID="$SUDO_UID" SUDO_USER=operator \
            "$msh" h add own own.example --no-key 2> "$run_dir/guest.err" || { cat "$run_dir/guest.err"; exit 1; }
        grep -Fq 'Warning: sudo changed the effective user. Using msh profile /home/guest/.ssh/msh' "$run_dir/guest.err"
        test -f /home/guest/.ssh/msh/state.toml
        if MSH_STATE_DIR="$run_dir/safe" MSH_SSH_DIR=/home/guest/.ssh "$msh" config enable 2> "$run_dir/foreign.err"; then exit 1; fi
        grep -Fq 'unsafe ownership' "$run_dir/foreign.err"
        test ! -e /home/guest/.ssh/config
        test ! -e "$run_dir/safe"
        mkdir "$run_dir/unsafe"
        chmod 777 "$run_dir/unsafe"
        if MSH_STATE_DIR="$run_dir/safe" MSH_SSH_DIR="$run_dir/unsafe" "$msh" config enable 2> "$run_dir/unsafe.err"; then exit 1; fi
        test ! -e "$run_dir/unsafe/config"
        echo 'Effective UID, sudo diagnostics and explicit profile isolation verified'
        # Test the normal profile without -F, including a stale HOME during setup.
        install -o deploy -g users -m 600 "$run_dir/known_hosts" /home/deploy/.ssh/known_hosts
        install -o deploy -g users -m 600 "$run_dir/deploy" /home/deploy/test-key
        install -o deploy -g users -m 600 "$run_dir/deploy.pub" /home/deploy/test-key.pub
        as_deploy() { runuser -u deploy -- env -u SUDO_UID -u SUDO_USER HOME=/root "$msh" "$@"; }
        portable_id=$(as_deploy k import /home/deploy/test-key /home/deploy/test-key.pub)
        as_deploy h add portable 127.0.0.1 deploy 2222 --key "$portable_id"
        as_deploy config enable
        grep -Fxq 'Include "msh/config"' /home/deploy/.ssh/config
        grep -Fxq '    IdentityFile "~/.ssh/msh/keys/'"$portable_id"'/id_ed25519"' /home/deploy/.ssh/msh/config
        test "$(runuser -u deploy -- ssh -o StrictHostKeyChecking=yes -o IdentitiesOnly=yes -o IdentityAgent=none -o BatchMode=yes portable id -un)" = deploy
        as_deploy config disable
        echo 'Portable Include and IdentityFile verified by real SSH login'
    )
    (
        export MSH_SSH_DIR="$run_dir/offer"
        "$msh" --non-interactive h add scripted scripted.example --no-key
        test ! -e "$MSH_SSH_DIR/config"
        (sleep 1; printf '\n') |
            timeout 10 script -qefc 'exec "$MSH_TEST_BIN" h add offered offered.example --no-key' /dev/null > "$run_dir/offer.log"
        grep -Fq 'Enable OpenSSH integration' "$run_dir/offer.log"
        ssh -G -T -F "$MSH_SSH_DIR/config" offered | grep -Fxq 'hostname offered.example'
        "$msh" config disable
        timeout 10 script -qefc 'exec "$MSH_TEST_BIN" h add disabled disabled.example --no-key' /dev/null </dev/null > "$run_dir/disabled.log"
        if grep -Fq 'Enable OpenSSH integration' "$run_dir/disabled.log"; then exit 1; fi
        echo 'OpenSSH offer accepted by Enter, suppressed after disable'
    )
    export MSH_SSH_DIR="$run_dir/client"
    mkdir "$MSH_SSH_DIR"
    cp "$run_dir/known_hosts" "$MSH_SSH_DIR/known_hosts"
    printf 'Host *\n    IdentityFile "%s/operator"\n    UserKnownHostsFile "%s/known_hosts"\n    StrictHostKeyChecking yes\n' \
        "$run_dir" "$MSH_SSH_DIR" > "$MSH_SSH_DIR/config"
    "$msh" h add lab 127.0.0.1 operator 2222 --no-passphrase
    bootstrap=$("$msh" k import "$run_dir/operator" "$run_dir/operator.pub")
    export bootstrap
    lab_id=$("$msh" k show lab | awk '/^ID:/ {print $2}')
    "$msh" h test lab --key "$bootstrap"
    "$msh" h add noauth 127.0.0.1 guest 2222 --key "$bootstrap"
    "$msh" --non-interactive h test noauth
    if "$msh" --non-interactive h test noauth --key "$bootstrap" >"$run_dir/noauth.log" 2>&1; then
        echo 'A server accepting the none method incorrectly passed the strict key test' >&2
        exit 1
    fi
    grep -Fq 'did not confirm authentication with the requested key' "$run_dir/noauth.log"
    if "$msh" h test lab --key "$lab_id" 2>"$run_dir/negative.log"; then
        echo 'A different authorized key incorrectly passed the strict key test' >&2
        exit 1
    fi
    "$msh" k install lab
    "$msh" k install lab
    "$msh" h test lab --key "$lab_id"
    installed=$("$msh" k pub lab)
    test "$("$msh" k authorized lab | grep -Fx "$installed" | wc -l)" -eq 1
    "$msh" k bind lab --key "$bootstrap"
    sed '/IdentityFile/d' "$MSH_SSH_DIR/config" > "$run_dir/without-global-key"
    cp "$run_dir/without-global-key" "$MSH_SSH_DIR/config"
    "$msh" config enable
    "$msh" config disable
    "$msh" h test lab --key "$lab_id"
    "$msh" k install lab
    # The unrecorded previous key must still work without the bootstrap binding.
    "$msh" k forget lab
    "$msh" k unbind lab --key "$bootstrap"
    "$msh" k regen lab --no-passphrase
    "$msh" h test operator@lab
    "$msh" k bind lab --key "$bootstrap"
    "$msh" h test operator@lab --key "$lab_id"
    "$msh" k install operator@lab
    "$msh" k sync operator@lab
    "$msh" k installations "$lab_id" | grep -Fq observed
    "$msh" k unbind lab --key "$lab_id"
    "$msh" k rm "$lab_id" --force --yes
    "$msh" k installations "$lab_id" | grep -Fq retained
    "$msh" k revoke lab --key "$lab_id" --yes
    if "$msh" k installations | grep -Fq retained; then exit 1; fi
    lab_id=$("$msh" k show lab | awk '/^ID:/ {print $2}')
    "$msh" k revoke lab --yes
    if "$msh" h test lab --key "$lab_id" 2>"$run_dir/revoked.log"; then
        echo 'A revoked key incorrectly passed the strict key test' >&2
        exit 1
    fi
    "$msh" h test lab --key "$bootstrap"
    old_host_key=$(ssh-keygen -lf "$run_dir/host.pub" | awk '{print $2}')
    test "$("$msh" h show lab | grep -Fc "$old_host_key")" -eq 1
    cp "$MSH_SSH_DIR/known_hosts" "$run_dir/known-original"
    if "$msh" h trust lab --fingerprint SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA --yes 2>"$run_dir/fingerprint.log"; then
        echo 'An incorrect server fingerprint was accepted' >&2
        exit 1
    fi
    cmp "$MSH_SSH_DIR/known_hosts" "$run_dir/known-original"
    "$msh" h trust lab --fingerprint "$old_host_key" --yes
    "$msh" h test lab --key "$bootstrap"
    cp "$MSH_SSH_DIR/config" "$run_dir/client-original"
    printf 'Host lab\n    HostKeyAlias another-name\n    ProxyCommand touch %s\n' "$run_dir/proxy-ran" > "$run_dir/conflict"
    cat "$run_dir/client-original" >> "$run_dir/conflict"
    cp "$run_dir/conflict" "$MSH_SSH_DIR/config"
    cp "$MSH_SSH_DIR/known_hosts" "$run_dir/known-after-trust"
    if "$msh" h trust lab --fingerprint "$old_host_key" --yes > "$run_dir/incompatible.log" 2>&1; then
        echo 'An incompatible OpenSSH configuration unexpectedly updated trust' >&2
        exit 1
    fi
    grep -Fq 'use OpenSSH to manage server trust' "$run_dir/incompatible.log"
    cmp "$MSH_SSH_DIR/known_hosts" "$run_dir/known-after-trust"
    test ! -e "$run_dir/proxy-ran"
    "$msh" h show lab | grep -Fq "$old_host_key"
    printf 'Host lab\n    HostKeyAlias none\n' > "$run_dir/conflict"
    cat "$run_dir/client-original" >> "$run_dir/conflict"
    cp "$run_dir/conflict" "$MSH_SSH_DIR/config"
    if "$msh" h trust lab --fingerprint "$old_host_key" --yes > "$run_dir/alias.log" 2>&1; then
        echo 'A literal HostKeyAlias unexpectedly updated the default endpoint' >&2
        exit 1
    fi
    grep -Fq 'hostkeyalias' "$run_dir/alias.log"
    cmp "$MSH_SSH_DIR/known_hosts" "$run_dir/known-after-trust"
    cp "$run_dir/client-original" "$MSH_SSH_DIR/config"
    printf 'Host *\n    HashKnownHosts yes\n    CheckHostIP yes\n    VerifyHostKeyDNS ask\n    CanonicalizeHostname yes\n' >> "$MSH_SSH_DIR/config"
    unrelated="unrelated.example $(cat "$run_dir/host.pub")"
    printf '%s\n' "$unrelated" >> "$MSH_SSH_DIR/known_hosts"
    "$msh" h trust lab --fingerprint "$old_host_key" --yes
    grep -q '^|1|' "$MSH_SSH_DIR/known_hosts"
    grep -Fxq "$unrelated" "$MSH_SSH_DIR/known_hosts"
    if grep -Fq '[127.0.0.1]:2222' "$MSH_SSH_DIR/known_hosts"; then
        echo 'A hashed update exposed the endpoint' >&2
        exit 1
    fi
    "$msh" h show lab | grep -Fq "$old_host_key"
    printf 'msh remote checks: install, repeat, revoke, strict identity and host fingerprint passed\n'
    "$msh" h add password 127.0.0.1 deploy 2222 --no-passphrase
    export MSH_TEST_BIN="$msh"
    (sleep 1; printf '%s\n' 'fixture-password') |
        timeout 15 script -qefc 'exec "$MSH_TEST_BIN" k install password' /dev/null > "$run_dir/password.log" 2>&1 ||
        { cat "$run_dir/password.log" >&2; exit 1; }
    password_id=$("$msh" k show password | awk '/^ID:/ {print $2}')
    "$msh" h test password --key "$password_id"
    printf 'msh remote checks: first registration authenticated using the account password\n'
fi

if [ "$#" -gt 1 ]; then
    package=$2
    export MSH_TEST_BIN="$msh"
    export MSH_TEST_PACKAGE="$package"
    "$msh" h u add lab deploy --key "$password_id"
    "$msh" config enable
    test "$(ssh -G -T -F "$MSH_SSH_DIR/config" lab | awk '$1 == "user" {print $2}')" = "$(id -un)"
    for action in connect 'k install'; do
        if "$msh" --non-interactive $action lab </dev/null > "$run_dir/ambiguous.log" 2>&1; then
            echo 'An ambiguous account unexpectedly succeeded without interaction' >&2
            exit 1
        fi
        grep -Fq 'missing required argument: user' "$run_dir/ambiguous.log"
    done
    if (sleep 1; printf '\033') |
        timeout 10 script -qefc 'exec "$MSH_TEST_BIN" connect lab' /dev/null > "$run_dir/cancel.log" 2>&1; then
        echo 'Cancelling user selection unexpectedly succeeded' >&2
        exit 1
    fi
    grep -Fq 'cancelled' "$run_dir/cancel.log"
    "$msh" config disable
    (sleep 1; printf '\n') |
        timeout 10 script -qefc 'exec "$MSH_TEST_BIN" k install lab' /dev/null > "$run_dir/choose-key.log" 2>&1 ||
        { cat "$run_dir/choose-key.log" >&2; exit 1; }
    "$msh" h test lab deploy --key "$password_id"
    (sleep 1; printf '\n'; sleep 1; printf 'y\n'; sleep 1; printf '%s\n' 'test (id -un) = deploy; and status is-interactive; and status is-login; and test "$MSH_FIXTURE_LOGIN" = fish; and contains -- "$HOME/profile-tools" $PATH; and type -q msh-copy; exit $status') |
        timeout 15 script -qefc 'exec "$MSH_TEST_BIN" connect lab --remote-package "$MSH_TEST_PACKAGE"' \
            /dev/null > "$run_dir/choose-connect.log" 2>&1 ||
        { cat "$run_dir/choose-connect.log" >&2; exit 1; }
    "$msh" h remote remove lab deploy --yes
    "$msh" h u default lab operator
    "$msh" config enable
    test "$(ssh -T -F "$MSH_SSH_DIR/config" lab id -un)" = operator
    test "$(ssh -T -F "$MSH_SSH_DIR/config" deploy@lab id -un)" = deploy
    "$msh" config disable
    printf 'Account menu, cancellation and OpenSSH default and explicit logins passed\n'

    cp /home/operator/.ssh/authorized_keys "$run_dir/auth-before"
    test "$("$msh" h remote status lab)" = 'msh-remote is not installed'
    ssh -F "$run_dir/config" fixture 'mkdir -p ~/.msh-remote/bin && echo existing > ~/.msh-remote/bin/msh-paste'
    if "$msh" h remote install lab --remote-package "$package" 2>"$run_dir/conflict.log"; then
        echo 'Unexpectedly overwrote a conflicting remote helper' >&2
        exit 1
    fi
    grep -Fq 'conflicting remote helper: msh-paste' "$run_dir/conflict.log" ||
        { cat "$run_dir/conflict.log" >&2; exit 1; }
    echo 'Verified that a conflicting remote helper prevents installation'
    ssh -F "$run_dir/config" fixture 'test ! -L ~/.msh-remote/bin/msh-copy && test "$(cat ~/.msh-remote/bin/msh-paste)" = existing && rm ~/.msh-remote/bin/msh-paste'
    if env -u DISPLAY -u WAYLAND_DISPLAY timeout 10 script -qefc \
        'exec "$MSH_TEST_BIN" connect lab --remote-package "$MSH_TEST_PACKAGE"' \
        /dev/null > "$run_dir/no-backend.log" 2>&1 </dev/null; then
        echo 'An extended SSH session unexpectedly opened without a display' >&2
        exit 1
    fi
    grep -Fq 'needs a Wayland or X11 desktop' "$run_dir/no-backend.log"
    if "$msh" connect lab </dev/null >"$run_dir/no-tty.log" 2>&1; then
        echo 'A noninteractive connect unexpectedly succeeded' >&2
        exit 1
    fi
    grep -Fq 'requires an interactive terminal' "$run_dir/no-tty.log"
    if (sleep 1; printf 'n\n') |
        timeout 10 script -qefc 'exec "$MSH_TEST_BIN" connect lab --remote-package "$MSH_TEST_PACKAGE"' \
            /dev/null > "$run_dir/refused.log" 2>&1; then
        echo 'Declining msh-remote unexpectedly opened a session' >&2
        exit 1
    fi
    grep -Fq 'For ordinary SSH' "$run_dir/refused.log"
    test "$("$msh" h remote status lab)" = 'msh-remote is not installed'
    printf 'msh fixture welcome\n' > "$run_dir/motd"
    chmod 644 "$run_dir/motd"
    ln "$run_dir/motd" /run/motd.dynamic
    (sleep 1; printf 'y\n'; sleep 1; printf '%s\n' 'shopt -q login_shell && test "$MSH_FIXTURE_LOGIN" = bash && test "${PATH%%:*}" = "$HOME/profile-tools" && type msh-copy >/dev/null; exit $?') |
        timeout 15 script -qefc 'exec "$MSH_TEST_BIN" connect lab' \
            /dev/null > "$run_dir/first-connect.log" 2>&1 ||
        { cat "$run_dir/first-connect.log" >&2; exit 1; }
    test "$(grep -Fc 'msh fixture welcome' "$run_dir/first-connect.log")" = 1
    rm /run/motd.dynamic
    "$msh" h remote update lab --remote-package "$package"
    printf 'Bash and Fish login profiles and clipboard commands verified\n'
    "$msh" h remote status lab | grep -q '^msh-remote/'
    cmp /home/operator/.ssh/authorized_keys "$run_dir/auth-before"

    server_pairs=/home/operator/.msh-remote/clients
    pair_file=$(find "$server_pairs" -maxdepth 1 -type f -print -quit)
    test -n "$pair_file"
    cp "$pair_file" "$run_dir/pair-before-update"
    mark_helper_outdated() {
        printf '%s\n' '#!/bin/sh' 'echo msh-remote/0.0.0/2' |
            runuser -u operator -- sh -c 'cat > "$HOME/.msh-remote/bin/msh-remote"'
    }
    mark_helper_outdated
    if (sleep 1; printf 'n\n') |
        timeout 10 script -qefc 'exec "$MSH_TEST_BIN" connect operator@lab --remote-package "$MSH_TEST_PACKAGE"' \
            /dev/null > "$run_dir/refused-update.log" 2>&1; then
        echo 'Declining an update unexpectedly opened a session' >&2
        exit 1
    fi
    grep -Fq 'and reconnect?' "$run_dir/refused-update.log"
    grep -Fq 'msh host remote update operator@lab' "$run_dir/refused-update.log"
    test "$("$msh" h remote status operator@lab)" = 'Incompatible msh-remote version: msh-remote/0.0.0/2'
    (sleep 1; printf 'y\n'; sleep 1; printf '%s\n' 'type msh-copy >/dev/null; exit $?') |
        timeout 15 script -qefc 'exec "$MSH_TEST_BIN" connect operator@lab --remote-package "$MSH_TEST_PACKAGE"' \
            /dev/null > "$run_dir/accepted-update.log" 2>&1 ||
        { cat "$run_dir/accepted-update.log" >&2; exit 1; }
    grep -Fq 'and reconnect?' "$run_dir/accepted-update.log"
    cmp "$pair_file" "$run_dir/pair-before-update"
    mark_helper_outdated
    "$msh" h remote update --all --remote-package "$package" | grep -Fxq 'operator@lab: updated'
    test "$("$msh" h remote status operator@lab)" = "$("$package" --version)"
    cmp "$pair_file" "$run_dir/pair-before-update"
    # A temporary clipboard session must not reuse or replace the registered device.
    cp "$MSH_SSH_DIR/known_hosts" "$run_dir/hosts-before-force"
    cp -R "$MSH_SSH_DIR/msh/pairings" "$run_dir/pairings-before-force"
    cp -R "$server_pairs" "$run_dir/clients-before-force"
    (sleep 1; printf y; sleep 1; printf '%s\n' "$old_host_key"; sleep 2
        printf '%s\n' 'test "$MSH_REMOTE_BIN" = "$HOME/.msh-session-$MSH_REMOTE_CLIENT/bin" && type msh-copy >/dev/null && ! msh-paste; exit $?') |
        timeout 20 script -qefc 'exec "$MSH_TEST_BIN" operator@lab --force --remote-package "$MSH_TEST_PACKAGE"' \
            /dev/null > "$run_dir/force-clipboard.log" 2>&1 ||
        { cat "$run_dir/force-clipboard.log" >&2; exit 1; }
    grep -Fq 'clipboard reading requires' "$run_dir/force-clipboard.log"
    cmp "$run_dir/hosts-before-force" "$MSH_SSH_DIR/known_hosts"
    diff -r "$run_dir/pairings-before-force" "$MSH_SSH_DIR/msh/pairings"
    diff -r "$run_dir/clients-before-force" "$server_pairs"
    test -z "$(find /home/operator -maxdepth 1 -name '.msh-session-*' -print -quit)"
    first_pair=${pair_file##*/}
    stale="/tmp/msh-$first_pair-00000000000000000000000000000000.sock"
    other="/tmp/msh-$first_pair-ffffffffffffffffffffffffffffffff.sock"
    runuser -u operator -- python3 -c \
        'import os, socket, sys; os.umask(0o177); s = socket.socket(socket.AF_UNIX); s.bind(sys.argv[1]); s.close(); open(sys.argv[2], "x").close()' \
        "$stale" "$other"
    test -S "$stale"
    xvfb-run -a sh /msh-test/clipboard-smoke.sh
    test ! -e "$stale"
    test -f "$other"
    rm -- "$other"
    printf 'Next connection removed a stale socket and preserved a non-socket file\n'

    second_profile="$run_dir/second-client"
    mkdir -m 700 "$second_profile"
    cp "$MSH_SSH_DIR/known_hosts" "$second_profile/known_hosts"
    printf 'Host *\n    StrictHostKeyChecking yes\n' > "$second_profile/config"
    second_msh() { MSH_SSH_DIR="$second_profile" "$msh" "$@"; }
    second_msh k import "$run_dir/operator" "$run_dir/operator.pub"
    second_msh h add lab 127.0.0.1 operator 2222 --key "$bootstrap"
    second_msh h remote install lab --remote-package "$package"
    test "$(find "$server_pairs" -maxdepth 1 -type f | wc -l)" -eq 2
    timeout 30 xvfb-run -a python3 /msh-test/session-crash-smoke.py "$msh" "$MSH_SSH_DIR" "$second_profile"
    second_msh h rm lab --yes
    test -z "$(find "$second_profile/msh/pairings" -maxdepth 1 -type f -print -quit)"
    test "$(find "$server_pairs" -maxdepth 1 -type f | wc -l)" -eq 2

    wayland_runtime=$(mktemp -d)
    chown operator:users "$wayland_runtime"
    runuser -u operator -- env XDG_RUNTIME_DIR="$wayland_runtime" WLR_BACKENDS=headless \
        WLR_RENDERER=pixman WLR_LIBINPUT_NO_DEVICES=1 sway --config /dev/null > "$run_dir/sway.log" 2>&1 &
    compositor=$!
    socket=
    for attempt in 1 2 3 4 5; do
        for candidate in "$wayland_runtime"/wayland-*; do
            if [ -S "$candidate" ]; then socket=$candidate; break; fi
        done
        [ -z "$socket" ] || break
        sleep 1
    done
    if [ -z "$socket" ]; then
        cat "$run_dir/sway.log" >&2
        exit 1
    fi
    env -u DISPLAY XDG_RUNTIME_DIR="$wayland_runtime" WAYLAND_DISPLAY="$socket" sh /msh-test/clipboard-smoke.sh
    sh /msh-test/disconnect-smoke.sh

    "$msh" h remote remove lab --yes
    test ! -d "$server_pairs"
    "$msh" h remote remove lab --yes
    test "$("$msh" h remote status lab)" = 'msh-remote is not installed'
    cmp /home/operator/.ssh/authorized_keys "$run_dir/auth-before"
    printf 'msh-remote lifecycle verified without touching authorized_keys\n'
fi

if [ "$#" -gt 0 ]; then
    "$msh" config enable
    printf 'msh file fixture\n' > "$run_dir/source"
    scp -B -F "$MSH_SSH_DIR/config" "$run_dir/source" operator@lab:msh-scp-check
    printf 'get msh-scp-check %s/sftp-destination\n' "$run_dir" |
        sftp -q -b - -F "$MSH_SSH_DIR/config" operator@lab >/dev/null
    cmp "$run_dir/source" "$run_dir/sftp-destination"
    if command -v git >/dev/null; then
        runuser -u operator -- git init -q --bare /home/operator/msh-git-check.git
        GIT_SSH_COMMAND="ssh -F $MSH_SSH_DIR/config" git ls-remote operator@lab:msh-git-check.git
    fi
    "$msh" config disable
    kill "$pid"
    wait "$pid" || true
    pid=
    ssh-keygen -q -t ed25519 -N '' -f "$run_dir/replacement-host"
    sed "s@^HostKey .*@HostKey $run_dir/replacement-host@" "$run_dir/sshd_config" > "$run_dir/replacement-config"
    /usr/sbin/sshd -D -e -f "$run_dir/replacement-config" > "$run_dir/sshd.log" 2>&1 &
    pid=$!
    for attempt in 1 2 3 4 5; do
        if ssh-keyscan -T 2 -p 2222 127.0.0.1 2>/dev/null | grep -q ssh-ed25519; then break; fi
        sleep 1
    done
    if "$msh" h test lab --key "$bootstrap" >"$run_dir/changed.log" 2>&1; then
        echo 'A changed host key was accepted' >&2
        exit 1
    fi
    grep -Fq 'REMOTE HOST IDENTIFICATION HAS CHANGED' "$run_dir/changed.log"
    replacement=$(ssh-keygen -lf "$run_dir/replacement-host.pub" | awk '{print $2}')
    # Confirm a rescue key for this session only, with no helper or persistent trust.
    cp "$MSH_SSH_DIR/known_hosts" "$run_dir/normal-hosts"
    (sleep 1; printf '%s\n' "$replacement"; sleep 1; printf 'exit 0\n') |
        timeout 15 script -qefc 'exec "$MSH_TEST_BIN" connect operator@lab --ssh --force' /dev/null > "$run_dir/rescue.log" 2>&1 ||
        { cat "$run_dir/rescue.log" >&2; exit 1; }
    cmp "$run_dir/normal-hosts" "$MSH_SSH_DIR/known_hosts"
    if "$msh" lab --ssh </dev/null > "$run_dir/plain.log" 2>&1; then
        echo 'A temporary rescue key became trusted' >&2
        exit 1
    fi
    grep -Fq 'REMOTE HOST IDENTIFICATION HAS CHANGED' "$run_dir/plain.log"
    "$msh" h trust lab --fingerprint "$replacement" --yes
    test "$(grep -c '^|1|' "$MSH_SSH_DIR/known_hosts")" -eq 1
    grep -Fxq "$unrelated" "$MSH_SSH_DIR/known_hosts"
    "$msh" h test lab --key "$bootstrap"
    printf 'exit 0\n' | "$msh" connect operator@lab --ssh
    printf 'Native OpenSSH scp/sftp and verified server key rotation passed\n'
fi

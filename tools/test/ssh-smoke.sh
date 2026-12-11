#!/bin/sh
set -eu

run_dir=$(mktemp -d)
pid=
cleanup() {
    if [ -n "$pid" ]; then
        kill "$pid" 2>/dev/null || true
        wait "$pid" 2>/dev/null || true
    fi
    rm -rf -- "$run_dir"
}
trap cleanup EXIT

useradd -m -g users -s /bin/sh operator
useradd -m -g users -s /bin/sh deploy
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
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitRootLogin no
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

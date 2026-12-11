#!/bin/sh
set -eu
umask 077

work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT

useradd -m -g users -s /bin/bash fixture
printf '%s\n' 'fixture:msh-native-fixture' | chpasswd
mkdir -p /run/sshd
ssh-keygen -q -t ed25519 -N '' -f "$work/host"
cat > "$work/sshd_config" <<EOF
ListenAddress 0.0.0.0
Port 2222
HostKey $work/host
PermitRootLogin no
PasswordAuthentication yes
KbdInteractiveAuthentication no
UsePAM no
AllowUsers fixture
AllowTcpForwarding remote
GatewayPorts no
AllowStreamLocalForwarding remote
Subsystem sftp internal-sftp
PidFile $work/sshd.pid
EOF
/usr/sbin/sshd -t -f "$work/sshd_config"
printf 'Disposable native SSH fixture at fixture@127.0.0.1:32222\n'
printf 'Fixture password: msh-native-fixture\n'
ssh-keygen -lf "$work/host.pub"
exec /usr/sbin/sshd -D -e -f "$work/sshd_config"

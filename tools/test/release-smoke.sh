#!/bin/sh
set -eu
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
dist=$work/dist
linux=$work/msh-linux-x86_64
windows=$work/msh-windows-x86_64
mkdir "$dist" "$linux" "$windows"
printf '#!/bin/sh\nexit 0\n' > "$linux/msh"
chmod +x "$linux/msh"
echo client > "$windows/msh.exe"
echo helper > "$linux/msh-remote-linux-x86_64"
cp "$linux/msh-remote-linux-x86_64" "$windows/"
publish() { sh /msh-test/publish-release.sh "$work" "$dist"; }
publish
first=$(cat "$dist/CURRENT")
echo invalid > "$windows/msh-remote-linux-x86_64"
if publish; then exit 1; fi
test "$(cat "$dist/CURRENT")" = "$first"
(cd "$dist/$first" && sha256sum -c SHA256SUMS)
cp "$linux/msh-remote-linux-x86_64" "$windows/"
publish
test "$(cat "$dist/CURRENT")" != "$first"
(cd "$dist/$(cat "$dist/CURRENT")" && sha256sum -c SHA256SUMS)

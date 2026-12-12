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
publish() { sh /msh-test/publish-release.sh "$work" "$dist"; }
publish
first=$(cat "$dist/CURRENT")
mv "$windows/msh.exe" "$work/saved.exe"
if publish 2>"$work/error"; then
    echo 'Unexpectedly published a bundle without msh.exe' >&2
    exit 1
fi
grep -Fq 'msh.exe' "$work/error" || { cat "$work/error" >&2; exit 1; }
echo 'Verified that an incomplete bundle preserves the current release'
test "$(cat "$dist/CURRENT")" = "$first"
(cd "$dist/$first" && sha256sum -c SHA256SUMS)
mv "$work/saved.exe" "$windows/msh.exe"
publish
test "$(cat "$dist/CURRENT")" != "$first"
(cd "$dist/$(cat "$dist/CURRENT")" && sha256sum -c SHA256SUMS)

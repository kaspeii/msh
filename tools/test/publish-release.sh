#!/bin/sh
set -eu

source=$1
dist=$2
# Stage on the destination filesystem. CURRENT is the only mutable publication point.
stage=$(mktemp -d "$dist/.stage.XXXXXXXX")
trap 'rm -rf -- "$stage"' EXIT
name=release-${stage##*.}
mkdir "$stage/bundle" "$stage/check"
for target in msh-linux-x86_64 msh-windows-x86_64; do
    archive="$stage/bundle/$target.tar.gz"
    tar -czf "$archive" -C "$source" "$target"
    tar -xzf "$archive" -C "$stage/check"
done
linux="$stage/check/msh-linux-x86_64"
windows="$stage/check/msh-windows-x86_64"
MSH_STATE_DIR="$stage/test-profile" "$linux/msh" h ls
cmp "$windows/msh-remote-linux-x86_64" "$linux/msh-remote-linux-x86_64"
cmp "$windows/msh.exe" "$source/msh-windows-x86_64/msh.exe"
(cd "$stage/bundle" && sha256sum ./*.tar.gz > SHA256SUMS && sha256sum -c SHA256SUMS)
printf '%s\n' "$name" > "$stage/CURRENT"
mv -T -- "$stage/bundle" "$dist/$name"
mv -Tf -- "$stage/CURRENT" "$dist/CURRENT"

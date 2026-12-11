#!/bin/sh
set -eu

source=$1
dist=$2
# Stage on the destination filesystem. CURRENT is the only mutable publication point.
stage=$(mktemp -d "$dist/.stage.XXXXXXXX")
trap 'rm -rf -- "$stage"' EXIT
name=release-${stage##*.}
mkdir "$stage/bundle" "$stage/check"
linux=msh-linux-x86_64.tar.gz
windows=msh-windows-x86_64.zip
tar -czf "$stage/bundle/$linux" -C "$source/msh-linux-x86_64" msh
tar -xzf "$stage/bundle/$linux" -C "$stage/check"
python3 - "$source/msh-windows-x86_64/msh.exe" "$stage/bundle/$windows" "$stage/check" <<'PY'
import sys
from zipfile import ZipFile, ZIP_DEFLATED
binary, archive, check = sys.argv[1:]
with ZipFile(archive, "w", ZIP_DEFLATED) as output:
    output.write(binary, "msh.exe")
with ZipFile(archive) as output:
    output.extract("msh.exe", check)
PY
MSH_STATE_DIR="$stage/test-profile" "$stage/check/msh" h ls
cmp "$stage/check/msh" "$source/msh-linux-x86_64/msh"
cmp "$stage/check/msh.exe" "$source/msh-windows-x86_64/msh.exe"
(cd "$stage/bundle" && sha256sum "$linux" "$windows" > SHA256SUMS && sha256sum -c SHA256SUMS)
printf '%s\n' "$name" > "$stage/CURRENT"
mv -T -- "$stage/bundle" "$dist/$name"
mv -Tf -- "$stage/CURRENT" "$dist/CURRENT"

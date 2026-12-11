#!/bin/sh
set -eu

worktree=$(mktemp -d)
trap 'rm -rf -- "$worktree"' EXIT
cp -R /msh-project/. "$worktree/"
cd "$worktree"
export CARGO_TARGET_DIR=/opt/msh-preflight/target

sh /msh-test/build-client.sh
sh /msh-test/build-client.sh --target x86_64-pc-windows-gnu

linux="$worktree/msh-linux-x86_64"
windows="$worktree/msh-windows-x86_64"
mkdir "$linux" "$windows"
install -m 755 "$CARGO_TARGET_DIR/release/msh" "$linux/msh"
install -m 755 "$CARGO_TARGET_DIR/x86_64-pc-windows-gnu/release/msh.exe" "$windows/msh.exe"

"$linux/msh" --version
x86_64-w64-mingw32-objdump -f "$windows/msh.exe" | grep -q 'pei-x86-64'
# Verify both distributable clients contain the exact helper built from this checkout.
python3 - "$CARGO_TARGET_DIR/release/msh-remote" "$linux/msh" "$windows/msh.exe" <<'PY'
from pathlib import Path
import sys
helper = Path(sys.argv[1]).read_bytes()
for client in sys.argv[2:]:
    if not helper or helper not in Path(client).read_bytes():
        raise SystemExit(f"missing embedded Linux helper in {client}")
PY
sh /msh-test/publish-release.sh "$worktree" /msh-dist

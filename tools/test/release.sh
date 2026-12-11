#!/bin/sh
set -eu

worktree=$(mktemp -d)
trap 'rm -rf -- "$worktree"' EXIT
cp -R /msh-project/. "$worktree/"
cd "$worktree"
export CARGO_TARGET_DIR=/opt/msh-preflight/target

cargo build --release --offline --locked --bin msh --bin msh-remote
cargo build --release --offline --locked --target x86_64-pc-windows-gnu --bin msh

linux="$worktree/msh-linux-x86_64"
windows="$worktree/msh-windows-x86_64"
mkdir "$linux" "$windows"
install -m 755 "$CARGO_TARGET_DIR/release/msh" "$linux/msh"
install -m 755 "$CARGO_TARGET_DIR/release/msh-remote" "$linux/msh-remote-linux-x86_64"
install -m 755 "$CARGO_TARGET_DIR/release/msh-remote" "$windows/msh-remote-linux-x86_64"
install -m 755 "$CARGO_TARGET_DIR/x86_64-pc-windows-gnu/release/msh.exe" "$windows/msh.exe"
install -m 644 README.md "$linux/README.md"
install -m 644 README.md "$windows/README.md"

"$linux/msh" --version
x86_64-w64-mingw32-objdump -f "$windows/msh.exe" | grep -q 'pei-x86-64'
sh /msh-test/publish-release.sh "$worktree" /msh-dist

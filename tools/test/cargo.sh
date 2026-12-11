#!/bin/sh
set -eu

worktree=$(mktemp -d)
trap 'rm -rf -- "$worktree"' EXIT
cp -R /msh-project/. "$worktree/"
cd "$worktree"
export CARGO_TARGET_DIR=/opt/msh-preflight/target

case "${1:-check}" in
    lock)
        cargo generate-lockfile --offline
        cat Cargo.lock
        ;;
    check)
        cargo fmt --all -- --check
        cargo clippy --offline --locked --all-targets -- -D warnings
        cargo test --offline --locked --all-targets
        cargo build --offline --locked --release
        sh /msh-test/release-smoke.sh
        sh /msh-test/completion-smoke.sh "$CARGO_TARGET_DIR/release/msh"
        xvfb-run -a sh /msh-test/ssh-smoke.sh "$CARGO_TARGET_DIR/release/msh" "$CARGO_TARGET_DIR/release/msh-remote"
        ;;
    *)
        printf 'Usage: %s [lock|check]\n' "$0" >&2
        exit 2
        ;;
esac

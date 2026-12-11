#!/bin/sh
set -eu
cargo build --offline --locked --release --bin msh-remote
export MSH_REMOTE_BINARY="$CARGO_TARGET_DIR/release/msh-remote"
cargo build --offline --locked --release --features embedded-remote --bin msh "$@"

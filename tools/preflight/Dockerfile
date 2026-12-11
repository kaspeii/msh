FROM rust:1.100.1-slim-bookworm@sha256:e7e97f5b70b6b2ddad4aa07a235d2cf56863618ea254483aebf9e93fbac6f3bc

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        build-essential \
        gcc-mingw-w64-x86-64-posix \
        python3 \
        openssh-client \
        openssh-server \
        util-linux \
    && rm -rf /var/lib/apt/lists/*

RUN rustup component add clippy rustfmt \
    && rustup target add x86_64-pc-windows-gnu

ENV CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER=x86_64-w64-mingw32-gcc

WORKDIR /opt/msh-preflight
COPY Cargo.toml Cargo.lock main.rs ./
RUN cargo fetch --locked \
    && cargo build --offline --locked \
    && cargo build --offline --locked --target x86_64-pc-windows-gnu \
    && cargo fmt --check \
    && cargo clippy --offline --locked --all-targets -- -D warnings

RUN apt-get update \
    && apt-get install -y --no-install-recommends curl fish sway wl-clipboard xauth xclip xvfb \
    && curl --fail --silent --show-error --location \
        https://packages.microsoft.com/config/debian/12/packages-microsoft-prod.deb \
        --output /tmp/packages-microsoft-prod.deb \
    && dpkg -i /tmp/packages-microsoft-prod.deb \
    && apt-get update \
    && apt-get install -y --no-install-recommends powershell \
    && rm -rf /var/lib/apt/lists/* /tmp/packages-microsoft-prod.deb

RUN apt-get update \
    && apt-get install -y --no-install-recommends git \
    && rm -rf /var/lib/apt/lists/*

# Build environment for Anthropic's OSS Scanner. Network access is available
# only while this image builds; everything an agent needs afterwards (crates,
# dashboard assets, toolchain components) must be fetched here.
FROM oven/bun:1-debian AS bun

FROM rust:1.99.1-bookworm

ENV DEBIAN_FRONTEND=noninteractive
# protobuf-compiler and rustfmt: sozu's build.rs generates its command module with them.
RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates clang cmake git pkg-config protobuf-compiler \
    && rm -rf /var/lib/apt/lists/* \
    && rustup component add rustfmt clippy

COPY --from=bun /usr/local/bin/bun /usr/local/bin/bun

COPY . /src
WORKDIR /src

# rust-toolchain.toml pins the version and its components: install them now.
RUN rustup show active-toolchain

# The binary embeds the dashboard build (rust-embed), so it must exist to compile.
RUN cd dashboard && bun install --frozen-lockfile && bun run build

ENV RUSTFLAGS="-C force-frame-pointers=yes"

RUN cargo fetch --locked
ENV CARGO_NET_OFFLINE=true

RUN cargo build --locked --bin sozune --all-targets

RUN cargo test --locked --bin sozune || echo "WARNING: cargo test reported failures"

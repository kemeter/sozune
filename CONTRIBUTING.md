# Contributing to Sōzune

Thanks for your interest in Sōzune. Bug reports, documentation fixes and code changes are all welcome.

## Reporting a bug or asking for a feature

Open an [issue](https://github.com/kemeter/sozune/issues). For a bug, include:

- the Sōzune version (the image tag, or `version` in the API's `GET /config`) and the providers involved (Docker, Kubernetes, file, ...);
- the configuration, labels or resources that trigger it, reduced to the smallest set that still does;
- what you expected and what happened, with the relevant logs and the request that shows it (`curl -v`).

Replace passwords, password hashes, tokens, DNS provider credentials and private keys with placeholders before posting a configuration, a command or logs.

**Do not open a public issue for a security vulnerability.** Follow [SECURITY.md](SECURITY.md) instead.

For a sizeable change (a new provider, a new middleware, a change to the API, the labels or the configuration), open an issue first so the design can be agreed on before you write the code.

## Development setup

Prerequisites:

- Rust, at the version pinned in [`rust-toolchain.toml`](rust-toolchain.toml) (`rustup` picks it up automatically);
- `protoc`;
- [Bun](https://bun.sh), to build the dashboard embedded in the binary;
- for the end-to-end tests: Docker with Compose v2, `curl`, `openssl`, `nc`, `jq` and `python3`.

Build the dashboard once, then the proxy:

```bash
cd dashboard && bun install && bun run build && cd ..
cargo build
```

See [Installation](documentation/getting-started/installation.md) and the [Quick start](documentation/getting-started/quick-start.md) to run it locally.

## Before opening a pull request

Run the same checks as CI:

```bash
cargo fmt -- --check
cargo clippy --bin sozune --all-targets -- -D warnings
cargo test --bin sozune
cargo build --release --locked
```

If you touched the dashboard:

```bash
cd dashboard
bun run build
bun run check
bun run lint
bunx playwright install chromium && bun run test:e2e
```

For a change to routing, a middleware, a provider or TLS, also run the end-to-end suite, which builds Sōzune and runs it against Docker containers:

```bash
bash tests/e2e/run-all.sh
```

`E2E_HTTP_PORT`, `E2E_HTTPS_PORT` and `E2E_API_PORT` move its ports if they are taken. For a change to the Gateway API provider, [`tests/conformance/run.sh`](tests/conformance/run.sh) runs the upstream conformance suite on kind. It tests a Docker image, not your checkout: build one first (`make docker-build`) and pass its tag in `SOZUNE_IMAGE_REF`.

## Pull requests

- Branch from `main` and target `main`.
- Keep a pull request to one change. A feature comes with its tests and its documentation in the same commit.
- Write commit messages as one line in the imperative that says what the change does and why, for example `Read the SOZUNE_* variables in validate and doctor, as sozune does`.
- Cover new behaviour with tests: unit tests next to the code, an end-to-end test when it depends on real traffic.
- Add an entry under `[Unreleased]` in [`CHANGELOG.md`](CHANGELOG.md) for any user-visible change. If users must act when upgrading, also add a step to [`UPGRADE.md`](UPGRADE.md).
- Update the [documentation](documentation/index.md) when you change a label, a configuration key, the API or a CLI command.

## License

By contributing, you agree that your contributions are licensed under the [MIT License](LICENSE.md).

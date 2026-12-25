# AGENTS.md

## Project

- `agyctl` is a Rust 2024 CLI and HA account server (`agyctl-central`) for managing multiple Google Antigravity accounts across `agy` CLI (macOS & Linux), Antigravity 2.0 App, IDE extensions, and the Antigravity Python SDK.
- `Cargo.toml` is the source of truth for the package version. License: Apache-2.0.

## Map

- `GLOSSARY.md` defines canonical domain terms; use them everywhere.
- `CODING_STANDARDS.md` defines deep-module, error-boundary, and review standards.
- `docs/adr/` records architecture decisions.
- `src/main.rs` (`agyctl`) and `src/bin/agyctl-central.rs` (`agyctl-central`) are thin entry points.
- `src/auth/` owns credential schemas (`go-keyring-base64:` JSON), composite Google identity, OS keyring + SSH file storage, and OAuth refresh/userinfo.
- `src/quota/` owns dual-group (`gemini` + `3p`) 5h/weekly quota fetching, AI credits, fleet pace, and model/Orchestrator-aware selection scoring.
- `src/relay/` owns the loopback `HTTPS_PROXY` + `AGY_CA_CERT` bearer-swapping relay, local CA generation, Google 429/`RESOURCE_EXHAUSTED`/503 classifier, and bounded evidence log.
- `src/central/` owns the PostgreSQL HA account server (`agyctl-central`), AES-256-GCM vault, single refresh owner leases, company SSO, teammate loans, swarm/lane soft leases, web dashboard, HTTP client, and `app-auth` desktop/IDE refresher.
- `src/commands/` owns every CLI subcommand.
- `deploy/k8s/` holds Kubernetes + ArgoCD GitOps manifests for `agyctl-central`.

## Commands

- Format check: `cargo fmt --all -- --check`
- Lint: `cargo clippy --all-targets`
- Test: `cargo test --all-targets`
- Release build: `cargo build --release`

## Rules

- Preserve the OS keyring contract (`service="gemini"`, `account="antigravity"`, `go-keyring-base64:` UTF-8 JSON envelope) so `agy` CLI, Antigravity 2.0 App, and IDE extensions stay compatible.
- Keep `agyctl use` strictly offline (zero Google network requests).
- Never mutate `$HOME` during pinned `agyctl agy --account <alias>` sessions; inject short-lived tokens through the loopback relay (`HTTPS_PROXY` + `AGY_CA_CERT`), ADC, or `GOOGLE_GEMINI_BASE_URL`.
- Always pass `--settings '{"useG1Credits":false}'` on `agyctl agy` launches unless `--allow-overage` is set.
- Preserve upstream `agy` approval and sandbox behavior by default; inject `--dangerously-skip-permissions` only on explicit opt-in (`--dangerously-skip-permissions`, `AGYCTL_DANGEROUSLY_SKIP_PERMISSIONS=1`, or `~/.agyctl/config.json` `{"dangerously_skip_permissions":true}`) while always preserving explicit caller `--sandbox` flags.
- Keep `--allow-overage` (AI credits) separate from `--allow-billing` (GCP PAYG / Gemini API key).
- Identify accounts by `(google_sub, email, auth_method, gcp_project, gcp_location)` and require positive identity agreement before overwriting stored credentials.
- Never hardcode Google OAuth client secrets or log tokens/Authorization headers.
- Never run tests against the operator's live `~/.gemini`, `~/.agyctl`, or OS Keychain.

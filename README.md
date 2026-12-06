# agyctl

**Multi-account manager, dual-bucket quota monitor, loopback relay, and HA account server for Google Antigravity (`agy` CLI, Antigravity 2.0 App, IDE extensions, and Python SDK).**

Run multiple Google AI Ultra/Pro (and Enterprise/GCP/API-key) accounts across macOS laptops, Linux devboxes, Antigravity 2.0 App, and IDE extensions without overwriting your OS keyring, breaking `$HOME` for `git`/`ssh`/`cargo`, hitting silent AI-credit overages, or duplicating refresh tokens.

---

## Highlights

- **Model- & bucket-aware routing:** Antigravity tracks independent 5-hour and weekly quotas for **Gemini Models** (`gemini-5h`, `gemini-weekly`) and **Claude/GPT Models** (`3p-5h`, `3p-weekly`). `agyctl agy --model claude-opus-5-5-high` picks the account with the most `3p` headroom; `--model gemini-4-neon-high` picks the account with the most `gemini` headroom; `Orchestrator` checks both.
- **Zero-`$HOME`-breakage pinned lanes:** Concurrent `agyctl agy --account <alias>` sessions inject short-lived `Authorization: Bearer` tokens in-flight through a loopback relay (`HTTPS_PROXY` + `AGY_CA_CERT`) scoped strictly to Google Antigravity endpoints, leaving `$HOME` untouched for `git`, `ssh`, `aws`, `gh`, and `cargo`.
- **Single refresh owner (`agyctl-central`):** Encrypted AES-256-GCM vault + PostgreSQL HA advisory leases keep Google OAuth refresh tokens off developer machines. Includes company SSO enrollment, teammate loans with borrower backoff, swarm/lane soft leases, and a built-in web dashboard.
- **Antigravity 2.0 App & IDE extensions (`app-auth`):** Keeps the shared OS keyring slot (`service="gemini"`, `account="antigravity"`) stocked with short-lived access tokens via a background `launchd` / `systemd` refresher without writing refresh tokens to laptops.
- **Strict billing & overage boundaries:** Injects `--settings '{"useG1Credits":false}'` on every launch unless `--allow-overage` is passed; never auto-selects GCP Pay-As-You-Go or Gemini API Key accounts unless `--allow-billing` is passed.
- **Native `agy` integrations:** Dual-purpose `statusline` (passive `agy` hook + tmux/Starship prompt), holder-aware `state cap` using `presence/*.lock`, `rate` telemetry from `cli-*.log` + relay evidence, `acp` & SDK credential brokering, and secret-linted `~/.gemini/config/` sync.

---

## Quick Start

### Local Profiles (Single Machine)

```sh
agyctl login ultra-1          # Isolated login home -> captures Google OAuth profile
agyctl login ultra-2          # Add a second Google AI Ultra/Pro account
agyctl status                 # Dual-group 5h/weekly usage, AI credits, and fleet pace
agyctl switch                 # Interactive fuzzy picker (or: agyctl use ultra-1)
agyctl agy                    # Launch agy on the least-loaded account for your model
agyctl agy --account ultra-2  # Pin one session via loopback relay (zero $HOME mutation)
```

### Team Account Server (`agyctl-central`)

```sh
agyctl connect --server https://agyctl.example.com
agyctl doctor                 # Verify agy CLI, keyring, relay CA, server, and ~/.gemini state
agyctl status --watch         # Live-refreshing dual-group dashboard
agyctl app-auth enable --account ultra-1   # Pin Antigravity 2.0 App & IDE extensions
agyctl loans lend ultra-2 --to teammate@company.com
agyctl lease acquire --group 3p --ttl 30m  # Reserve distinct account for a swarm worker
```

---

## Command Reference

| Group | Commands |
|---|---|
| **Daily & Launching** | `agy`, `status` (`--watch`, `--json`, `--group`), `use` (`--history`), `switch`, `whoami`, `doctor` |
| **Accounts & Profiles** | `list`, `login`, `save`, `rename`, `label`, `remove`, `credits` |
| **Relay, Rate & Statusline** | `relay`, `rate`, `statusline` (`--install`, `--ingest`), `exec`, `acp` |
| **Account Server & Team** | `connect`, `disconnect`, `migrate`, `devices`, `loans`, `lease`, `app-auth` |
| **Maintenance & Sync** | `state cap`, `sync`, `completions` |

---

## Development

```sh
cargo fmt --all -- --check
cargo clippy --all-targets
cargo test --all-targets
cargo build --release
```

<div align="center">

# agyctl

**Multi-account manager, dual-bucket quota monitor, and multi-machine soft-lease coordinator for the unmodified Google Antigravity CLI (`agy`).**

[![CI](https://github.com/Sawmills/agyctl/actions/workflows/ci.yml/badge.svg)](https://github.com/Sawmills/agyctl/actions/workflows/ci.yml)
[![Rust](https://img.shields.io/badge/rust-1.89%2B-orange.svg)](Cargo.toml)
[![Platforms](https://img.shields.io/badge/platforms-macOS%20%7C%20Linux-lightgrey.svg)](https://github.com/Sawmills/agyctl)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

Run multiple personal or work Google AI Ultra, Pro, and Enterprise Antigravity accounts across your own macOS laptops and Linux devboxes via the **unmodified `agy` binary** in isolated per-account homes — with zero TLS interception, zero direct calls to Google's Antigravity APIs, zero credentials stored on central servers, and strict cost boundaries.

[Install](#install) · [Quick Start](#quick-start) · [Workflows](#workflows) · [How It Works](#how-it-works) · [Self-Hosting](#self-hosting-agyctl-central) · [Command Reference](#command-reference) · [Contributing](#contributing)

</div>

---

```text
❯ agyctl usage
ultra-1 (dev@example.com, plan: ultra)
┌───────────────────┬────────┬───────────┬──────────────────┬───────────┐
│ Model Group       ┆ Window ┆ Remaining ┆ Bar              ┆ Resets    │
╞═══════════════════╪════════╪═══════════╪══════════════════╪═══════════╡
│ Gemini Models     ┆ 5-hour ┆ 94%       ┆ ███████████████░ ┆ in 4h 23m │
├╌╌╌╌╌╌╌╌╌╌╌╌╌╌╌╌╌╌╌┼╌╌╌╌╌╌╌╌┼╌╌╌╌╌╌╌╌╌╌╌┼╌╌╌╌╌╌╌╌╌╌╌╌╌╌╌╌╌╌┼╌╌╌╌╌╌╌╌╌╌╌┤
│ Gemini Models     ┆ Weekly ┆ 90%       ┆ ██████████████░░ ┆ in 6d 18h │
├╌╌╌╌╌╌╌╌╌╌╌╌╌╌╌╌╌╌╌┼╌╌╌╌╌╌╌╌┼╌╌╌╌╌╌╌╌╌╌╌┼╌╌╌╌╌╌╌╌╌╌╌╌╌╌╌╌╌╌┼╌╌╌╌╌╌╌╌╌╌╌┤
│ Claude & GPT (3P) ┆ 5-hour ┆ 100%      ┆ ████████████████ ┆ -         │
├╌╌╌╌╌╌╌╌╌╌╌╌╌╌╌╌╌╌╌┼╌╌╌╌╌╌╌╌┼╌╌╌╌╌╌╌╌╌╌╌┼╌╌╌╌╌╌╌╌╌╌╌╌╌╌╌╌╌╌┼╌╌╌╌╌╌╌╌╌╌╌┤
│ Claude & GPT (3P) ┆ Weekly ┆ 100%      ┆ ████████████████ ┆ -         │
└───────────────────┴────────┴───────────┴──────────────────┴───────────┘
AI Credits: 0  ·  Banked Resets: 2/0 (total/claimable)

❯ agyctl status
┌───────────┬───────┬────────────────┬─────────────────────┬───────────┬────────┬────────────┬───────────────┬───────────┐
│ Account   ┆ Plan  ┆ Gemini 5h / Wk ┆ 3P (Claude) 5h / Wk ┆ Wk Reset  ┆ Resets ┆ AI Credits ┆ State         ┆ Pace      │
╞═══════════╪═══════╪════════════════╪═════════════════════╪═══════════╪════════╪════════════╪═══════════════╪═══════════╡
│ * ultra-1 ┆ ultra ┆ 94% / 90%      ┆ 100% / 100%         ┆ in 6d 18h ┆ 2/0    ┆ 0          ┆ local (1L)    ┆ -4 behind │
│ ultra-2   ┆ ultra ┆ 62% / 84%      ┆ 40% / 78%           ┆ in 5d 11h ┆ 1/0    ┆ 42         ┆ local         ┆ +2 ahead  │
│ pro-work  ┆ pro   ┆ 100% / 96%     ┆ 95% / 95%           ┆ in 6d 02h ┆ -      ┆ 0          ┆ remote:devbox ┆ -6 behind │
│ Fleet     ┆       ┆                ┆                     ┆           ┆        ┆            ┆               ┆ -3 behind │
└───────────┴───────┴────────────────┴─────────────────────┴───────────┴────────┴────────────┴───────────────┴───────────┘

❯ agyctl doctor
✔ Antigravity CLI: 1.5.25
✔ macOS Keychain (service=gemini, account=antigravity): signed in as dev@example.com (personal, refresh_token=present)
✔ Local profiles: 2 saved in ~/.agyctl/profiles (isolated exec homes in ~/.agyctl/exec-homes)
✔ Connected to https://agyctl.example.com as dev@company.com (3 synced accounts, metadata-only)
✔ ~/.gemini state: 436.5 MiB (cli=394.5 MiB, app=42.0 MiB)
```

## Why `agyctl`

Google Antigravity stores a single active session in your OS keyring (`service="gemini"`, `account="antigravity"`), tracks separate five-hour and weekly quotas for Gemini models and third-party models (Claude Opus/Sonnet), and shares credentials across `agy` CLI, Antigravity App, and IDE extensions. `agyctl` lets you manage your own accounts cleanly while staying strictly within Antigravity's supported harness boundaries:

- **Unmodified `agy` everywhere.** `agyctl` never ships a Google OAuth client ID/secret, never refreshes tokens itself, never calls internal Google Antigravity APIs, and never intercepts TLS. Every sign-in, token refresh, inference call, and quota check (`agy usage --json`, `agy -p /credits --output-format json`) is executed directly by the official unmodified `agy` binary over standard TLS.
- **Isolated per-account exec homes (zero MITM, zero config breakage).** `agyctl agy --account <alias>` provisions `~/.agyctl/exec-homes/<alias>/`, seeding only `.gemini/antigravity-cli/antigravity-oauth-token` as a real `0600` file and symlinking the rest of `$HOME` and `~/.gemini` (conversations, skills, MCP config, `.ssh`, `.gitconfig`). Multiple concurrent sessions run unmodified `agy` in parallel without mutating your host OS keyring.
- **Model- and Orchestrator-aware routing.** Gemini prompts pick the local account with the most `gemini` headroom, Claude prompts pick the account with the most `3p` headroom (skipping Free and Pro Trial tiers), and `Orchestrator` sessions verify headroom across both pools.
- **Separate cost boundaries.** Google One AI credit overages (`--allow-overage`) and pay-as-you-go accounts (`--allow-billing`) require distinct explicit flags. Every `agyctl agy` prompt launch injects `--settings '{"useG1Credits":false}'` by default.
- **Metadata-only multi-machine coordination (`agyctl-central`).** Optionally connect your own laptops and devboxes to `agyctl-central` to view combined quota dashboards and coordinate swarm soft leases (`agyctl lease`) across machines. **Zero Google OAuth credentials ever leave your machine**, and each user's dashboard is strictly isolated (no cross-user account sharing).
- **Built for daily terminal ergonomics.** Live `--watch` views, interactive fuzzy `switch`, versioned `--json` schemas (`schema_version: 1`), native `agy` `statusLine` passive quota harvesting, typo suggestions on unknown aliases, offline shell completions, and one-command `doctor` diagnostics.

## Operating Modes

| Capability | Local Only | Local + `agyctl-central` |
| --- | --- | --- |
| Credential storage | Strictly local (`~/.agyctl/profiles/`, `0600`) | Strictly local — **zero OAuth tokens on server** |
| Auth & token refresh | Official unmodified `agy` binary | Official unmodified `agy` binary |
| Quota queries | `agy usage --json` in isolated exec homes | `agy usage --json` + metadata synced to dashboard |
| Concurrent pinned sessions | `agyctl agy --account <alias>` / `agyctl exec` | Same + cross-machine swarm soft leases (`agyctl lease`) |
| Switching global active account | Offline OS keyring swap (`agyctl use <alias>`) | Offline OS keyring swap (`agyctl use <alias>`) |
| Multi-machine visibility | Single host | Built-in web dashboard across all your enrolled hosts |

---

## Install

Install [Google Antigravity CLI (`agy`)](https://antigravity.google/download) first, then install `agyctl`:

### Homebrew (macOS & Linux)

```sh
brew install Sawmills/tap/agyctl
# Upgrade later:
brew upgrade agyctl
```

Homebrew installs both `agyctl` and `agyctl-central`, plus zsh, bash, and fish completions automatically.

### mise (Linux & macOS)

```sh
mise use -g github:Sawmills/agyctl@latest
```

### Cargo (from source)

Requires Rust `1.89+`:

```sh
cargo install --git https://github.com/Sawmills/agyctl --locked
```

> [!NOTE]
> To build only the local CLI without `agyctl-central` server dependencies, pass `--no-default-features`.

<details>
<summary>Shell completions (zsh, bash, fish)</summary>

```sh
# zsh
mkdir -p "${fpath[1]}" && agyctl completions zsh > "${fpath[1]}/_agyctl"

# bash
mkdir -p ~/.local/share/bash-completion/completions && agyctl completions bash > ~/.local/share/bash-completion/completions/agyctl

# fish
mkdir -p ~/.config/fish/completions && agyctl completions fish > ~/.config/fish/completions/agyctl.fish
```

</details>

---

## Quick Start

Run `agyctl quickstart` (or bare `agyctl`) at any time for an offline, state-aware guide tailored to your current machine — or pass `--json` when calling `agyctl` from an AI agent or script:

```sh
agyctl quickstart             # State-aware guide (detects live login, profiles, server)
agyctl quickstart migrate     # Step-by-step account import & metadata sync
agyctl quickstart --json      # Machine-readable state, workflows & agent contract
```

### Local Multi-Account Setup

```sh
agyctl save ultra-1           # Import your currently signed-in keyring account (alias: `import`)
agyctl login ultra-2          # Sign into a second account via unmodified `agy` in an isolated home
agyctl usage                  # Inspect live Gemini + Claude/GPT 5h/weekly bars and resets
agyctl status                 # Compare dual-group usage, AI credits, and fleet pace
agyctl agy                    # Launch unmodified `agy` on the least-loaded account for your model
```

### Multi-Machine Dashboard & Swarm Leases (`agyctl-central`)

```sh
agyctl connect --server https://agyctl.example.com
agyctl push --all             # Publish quota metadata (zero OAuth tokens leave your machine)
agyctl status --watch         # Live-refreshing dual-group dashboard across your machines
agyctl lease acquire --group 3p --lane worker-1 --json
```

---

## Workflows

### Live Usage, Fleet Status, and Diagnostics

```sh
agyctl usage                       # Active account dual-group bars, credits, and banked resets
agyctl usage --account ultra-2     # Inspect one account by alias
agyctl usage --all                 # Fleet-wide status view across all accounts
agyctl usage --watch 15            # Auto-refreshing usage dashboard
agyctl status --group 3p           # Focus pace and rate-limit filtering on Claude/GPT buckets
agyctl status --json               # Versioned JSON (schema_version: 1) for scripts and widgets
agyctl rate --minutes 30           # Recent 429s and 503s from local `agy` CLI logs
agyctl whoami --json               # Active account, auth mode, and token TTL
agyctl doctor --json               # Structured diagnostics across CLI, keyring, profiles, and server
```

### Bucket-Aware Launching, Pinning, and Automatic Failover

```sh
agyctl agy                                       # Auto-select least-loaded local account for default model
agyctl agy -- --model claude-opus-5-5-high       # Route using 3P (Claude/GPT) headroom
agyctl agy --account ultra-2                     # Pin one lane in an isolated exec home (no keyring swap)
agyctl agy --allow-overage                       # Allow Google One AI credit overages (useG1Credits: true)
agyctl agy --allow-billing                       # Allow GCP Pay-As-You-Go or Gemini API key fallback
agyctl exec --account ultra-2 -- agy -p "hi"     # Pin any child command to `ultra-2`'s isolated home
agyctl acp --account ultra-1                     # Run `agy acp` pinned for Zed, JetBrains, or Xcode
```

When an unpinned `agyctl agy` session exits non-zero and `agy usage --json` confirms its pool is exhausted, `agyctl` excludes the exhausted alias, picks the next eligible local account, and resumes with `--conversation <ID>` and `--recovery-prompt`. Any OAuth token rotated by `agy` inside the isolated home is monotonically captured back to `~/.agyctl/profiles/<alias>.json`.

### Banked Quota Resets and AI Credits

```sh
agyctl resets                          # List banked quota resets, buckets, and expiry across accounts
agyctl reset ultra-1                   # Launch unmodified `agy` for `ultra-1` to claim a reset in `/usage`
agyctl credits                         # View AI credit balances and global useG1Credits setting
```

### Native Statusline Hook and Terminal Prompt

`agyctl statusline` works both as an offline prompt segment and as an `agy` native `statusLine` command hook that passively caches live quota, plan tier, and cost telemetry every turn without extra calls:

```sh
agyctl statusline --install --stack-with-default   # Register hook in ~/.gemini/antigravity-cli/settings.json
agyctl statusline                                  # Print compact offline segment: ultra-1 · gem 94%/90% · 3p 100%/100%
```

Add to `~/.tmux.conf`:

```tmux
set -g status-interval 15
set -g status-right '#(agyctl statusline)'
```

### State Maintenance and Secret-Linted Customization Sync

```sh
agyctl state cap --max-bytes 2147483648          # Dry-run report of ~/.gemini/{antigravity-cli,antigravity}
agyctl state cap --max-bytes 2147483648 --apply  # Checkpoint idle SQLite WAL + gzip cold transcripts & logs
agyctl sync export ~/dotfiles/agy-config         # Export secret-linted skills, MCP config, and CLI settings
agyctl sync import ~/dotfiles/agy-config         # Restore onto another laptop or Linux devbox
```

`state cap` inspects `presence/*.lock` file locks so active conversations are never compacted mid-turn. `sync` rejects any file containing OAuth tokens, API keys, or private keys before copying.

---

## How It Works

```mermaid
flowchart LR
    subgraph Machine["Developer Laptop / Linux Devbox"]
        CTL["agyctl CLI"]
        EXEC["Isolated Home (~/.agyctl/exec-homes/<alias>)\nReal antigravity-oauth-token + symlinked ~/.gemini & $HOME"]
        AGY["Unmodified agy CLI"]
        HOOK["statusLine Hook (passive quota ingest)"]
        KEY["OS Keyring (gemini/antigravity)"]
        CTL -->|"Provisions isolated HOME"| EXEC
        EXEC --> AGY
        AGY -->|"Live quota JSON"| HOOK --> CTL
        CTL <-->|"Offline swap (`agyctl use`)"| KEY
    end

    subgraph Server["agyctl-central (Optional Metadata & Lease Coordinator)"]
        API["Axum API + SSO + Web Dashboard\n(ZERO Google OAuth tokens stored)"]
        PG[("PostgreSQL HA")]
        API --> PG
    end

    subgraph Google["Google Antigravity"]
        GCP["Official Antigravity Service\n(Standard TLS directly from unmodified agy)"]
    end

    AGY -->|"Direct standard TLS"| GCP
    CTL <-->|"Quota metadata & soft leases only"| API
```

### Safety and Compliance Guarantees

- **Unmodified harness only.** All OAuth flows, token refreshes, inference traffic, and quota reads run inside the official unmodified `agy` binary over direct standard TLS.
- **Zero credentials in `agyctl-central`.** The coordination server stores only quota snapshots, machine enrollments, audit logs, and soft leases — strictly isolated per authenticated user.
- **Composite account identity.** Local profiles are matched by `(google_sub, email, auth_method, gcp_project, gcp_location)` rather than alias alone. Proven identity conflicts are refused unconditionally.
- **Monotonic token freshness.** Captured rotated tokens are ordered by expiry so an older token copy never overwrites a fresher session.
- **Private storage by default.** Profile files, session signing keys, and machine tokens are written atomically with `0600` / `0700` Unix permissions.

---

## Self-Hosting `agyctl-central`

`agyctl-central` ships in the same repository with a multi-arch [Dockerfile](Dockerfile) and Kubernetes + ArgoCD manifests in [deploy/k8s/](deploy/k8s/).

### Local Development Server

```sh
agyctl-central setup --key-file ./session.key
AGYCTL_CENTRAL_STORE=file agyctl-central serve \
  --listen 127.0.0.1:8787 \
  --public-url http://127.0.0.1:8787 \
  --key-file ./session.key \
  --state-file ./agyctl-state.json
```

Open `http://127.0.0.1:8787/` to view the built-in web dashboard, or check `GET /ready` (`{"databaseReachable":true,"ready":true,"storeMode":"file"}`).

### Production PostgreSQL HA

Set `AGYCTL_CENTRAL_STORE=postgres` along with `DATABASE_URL` (or `DB_HOST`, `DB_PORT`, `DB_NAME`, `DB_USER`, `DB_PASSWORD`, and optional `AGYCTL_CENTRAL_DB_CA_FILE` for RDS CA bundles).

```sh
agyctl-central migrate
agyctl-central serve --listen 0.0.0.0:8787 --public-url https://agyctl.example.com --key-file /keys/vault-key
```

Validate the included Kubernetes manifests locally:

```sh
kubectl kustomize deploy/k8s/overlays/staging >/dev/null
```

---

## Command Reference

| Group | Commands |
| --- | --- |
| **Quickstart and Guidance** | `quickstart` (`guide`, `migrate\|add\|usage\|launch\|server\|agents`, `--json`), `doctor` (`--json`) |
| **Daily and Launching** | `agy`, `usage` (`--account`, `--all`, `--watch`, `--json`), `status` (`--watch`, `--json`, `--group`), `use` (`--history`), `switch`, `whoami` |
| **Accounts and Profiles** | `list` (`--json`), `login`, `save` (`import`), `rename`, `label`, `remove` |
| **Resets and Credits** | `resets` (`--json`), `reset`, `credits` (`--json`) |
| **Isolated Exec and Telemetry** | `exec`, `acp`, `rate` (`--json`), `statusline` (`--install`, `--ingest`) |
| **Multi-Machine Coordination** | `connect`, `disconnect`, `push` (`[alias]`, `--all`), `devices` (`--json`), `audit` (`--json`), `lease` (`acquire`, `list`, `release`) |
| **Maintenance and Tooling** | `state cap` (`--json`), `sync` (`export`, `import`), `completions` |

Run `agyctl --help` or `agyctl <command> --help` for full flags and defaults.

---

## Contributing

Before opening a pull request, run all local checks:

```sh
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
cargo check --no-default-features --bins --tests
kubectl kustomize deploy/k8s/overlays/staging >/dev/null
```

## License

Licensed under the [Apache License 2.0](LICENSE).

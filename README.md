<div align="center">

# agyctl

**Multi-account manager, dual-bucket quota monitor, loopback relay, and HA account server for Google Antigravity.**

[![CI](https://github.com/Sawmills/agyctl/actions/workflows/ci.yml/badge.svg)](https://github.com/Sawmills/agyctl/actions/workflows/ci.yml)
[![Rust](https://img.shields.io/badge/rust-1.89%2B-orange.svg)](Cargo.toml)
[![Platforms](https://img.shields.io/badge/platforms-macOS%20%7C%20Linux-lightgrey.svg)](https://github.com/Sawmills/agyctl)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

Run multiple Google AI Ultra, Pro, and Enterprise Antigravity accounts across macOS laptops, Linux devboxes, Antigravity 2.0 App, IDE extensions, and the Antigravity SDK without overwriting your OS keyring, breaking `$HOME`, triggering silent AI-credit charges, or duplicating refresh tokens.

[Install](#install) · [Quick Start](#quick-start) · [Workflows](#workflows) · [How It Works](#how-it-works) · [Self-Hosting](#self-hosting-agyctl-central) · [Command Reference](#command-reference) · [Contributing](#contributing)

<br />

<img src="docs/assets/agyctl-demo.gif" alt="agyctl product walkthrough: dual-group usage, bucket-aware routing, loopback relay, banked resets, and agyctl-central" width="880" />

<sub>Rendered programmatically with [Remotion](demo-video/) · [Watch full 1080p MP4](docs/assets/agyctl-demo.mp4) · [GitHub Social Banner (1280×640)](docs/assets/social-preview.png)</sub>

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
┌───────────┬───────┬────────────────┬─────────────────────┬───────────┬────────┬────────────┬─────────────┬───────────┐
│ Account   ┆ Plan  ┆ Gemini 5h / Wk ┆ 3P (Claude) 5h / Wk ┆ Wk Reset  ┆ Resets ┆ AI Credits ┆ State       ┆ Pace      │
╞═══════════╪═══════╪════════════════╪═════════════════════╪═══════════╪════════╪════════════╪═════════════╪═══════════╡
│ * ultra-1 ┆ ultra ┆ 94% / 90%      ┆ 100% / 100%         ┆ in 6d 18h ┆ 2/0    ┆ 0          ┆ server (1L) ┆ -4 behind │
│ ultra-2   ┆ ultra ┆ 62% / 84%      ┆ 40% / 78%           ┆ in 5d 11h ┆ 1/0    ┆ 42         ┆ server (0L) ┆ +2 ahead  │
│ pro-work  ┆ pro   ┆ 100% / 96%     ┆ 95% / 95%           ┆ in 6d 02h ┆ -      ┆ 0          ┆ local       ┆ -6 behind │
│ Fleet     ┆       ┆                ┆                     ┆           ┆        ┆            ┆             ┆ -3 behind │
└───────────┴───────┴────────────────┴─────────────────────┴───────────┴────────┴────────────┴─────────────┴───────────┘

❯ agyctl doctor
✔ Antigravity CLI: 1.5.24
✔ macOS Keychain (service=gemini, account=antigravity): signed in as dev@example.com (personal, refresh_token=present)
✔ Local profiles: 1 saved in ~/.agyctl/profiles
✔ Relay CA ready at ~/.agyctl/ca/relay-ca.pem
✔ Connected to https://agyctl.example.com as dev@company.com (2 accounts)
✔ ~/.gemini state: 436.5 MiB (cli=394.5 MiB, app=42.0 MiB)
```

## Why `agyctl`

Google Antigravity stores a single active session in your OS keyring (`service="gemini"`, `account="antigravity"`), tracks separate five-hour and weekly quotas for Gemini models and third-party models (Claude Opus 5.5 and Claude Sonnet 5.5), and shares credentials across `agy` CLI, Antigravity 2.0 App, and IDE extensions. `agyctl` turns that single-login environment into a reliable multi-account fleet:

- **Model- and Orchestrator-aware routing.** Gemini prompts pick the account with the most `gemini` headroom, Claude prompts pick the account with the most `3p` headroom (skipping Free and Pro Trial tiers), and `Orchestrator` sessions verify headroom across every required bucket.
- **Zero-`$HOME`-breakage concurrent lanes.** Naive `$HOME` switching breaks `git`, `ssh`, `aws`, `gh`, `cargo`, and MCP servers inside agent sessions. `agyctl agy --account <alias>` spawns an ephemeral loopback relay (`HTTPS_PROXY` + `AGY_CA_CERT`) that swaps `Authorization: Bearer` tokens in-flight on Google Antigravity endpoints and tunnels all other traffic untouched.
- **One refresh owner per account.** `agyctl-central` encrypts Google OAuth refresh tokens with AES-256-GCM and guards refreshes with PostgreSQL advisory leases. Developer machines and Antigravity 2.0 App receive only short-lived access tokens.
- **Three separate cost boundaries.** Banked quota resets (`--allow-resets`), Google One AI credit overages (`--allow-overage`), and pay-as-you-go accounts (`--allow-billing`) require distinct explicit flags and fail closed in non-interactive shells. Every `agyctl agy` launch injects `--settings '{"useG1Credits":false}'` by default.
- **Day-1 banked quota reset support.** Inspect `bankedResets` across every account, spend the soonest-expiring eligible reset only after a window is exhausted, and protect remote redemptions with `requestId` idempotency keys.
- **Built for daily terminal ergonomics.** Live `--watch` views, interactive fuzzy `switch`, versioned `--json` schemas (`schema_version: 1`), native `agy` `statusLine` passive quota harvesting, typo suggestions on unknown aliases, offline shell completions, and one-command `doctor` diagnostics.

## Operating Modes

Both modes run through the same binary and coexist on a single machine.

| Capability | Account Server (`agyctl-central`) | Local Profiles (Single Machine) |
| --- | --- | --- |
| Credential storage | AES-256-GCM encrypted vault in PostgreSQL; refresh tokens stay off machines | Private `~/.agyctl/profiles/` store (`0600`) |
| Sign-in and renewal | Company SSO (`agyctl connect`) + `agyctl login <alias>` | Isolated login home (`agyctl login --local <alias>`) |
| Switching active account | Leases short-lived access-only token into OS keyring | Offline OS keyring / SSH file swap (zero network calls) |
| Concurrent pinned sessions | `agyctl agy --account <alias>` via loopback relay | `agyctl agy --account <alias>` or `agyctl exec --account <alias>` |
| Antigravity 2.0 App and IDEs | `agyctl app-auth enable --account <alias>` (`launchd` / `systemd`) | Shared OS keyring slot (`service="gemini"`, `account="antigravity"`) |
| Team sharing and swarms | `agyctl loans`, `agyctl lease`, and built-in web dashboard | Single-user local state |

---

## Install

Install [Google Antigravity CLI (`agy`)](https://antigravity.google/download) first, then install `agyctl` (requires Rust `1.89+`):

### Build and Install from Source

```sh
git clone https://github.com/Sawmills/agyctl.git
cd agyctl
cargo build --release --locked --bin agyctl --bin agyctl-central
mkdir -p ~/.local/bin
install -m 0755 target/release/agyctl ~/.local/bin/agyctl
install -m 0755 target/release/agyctl-central ~/.local/bin/agyctl-central
```

### Cargo Install

```sh
cargo install --git https://github.com/Sawmills/agyctl --locked
```

> [!NOTE]
> To build only the local CLI and loopback relay without `agyctl-central` server dependencies, pass `--no-default-features`.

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

Run `agyctl quickstart` (or bare `agyctl`) at any time for a fast, offline, state-aware guide tailored to your current machine—or pass `--json` when calling `agyctl` from an AI agent or script:

```sh
agyctl quickstart             # State-aware guide (detects live login, profiles, server)
agyctl quickstart migrate     # Step-by-step account import & agyctl-central migration
agyctl quickstart --json      # Machine-readable state, workflows & agent contract
```

### Local Profiles (Single Machine)

```sh
agyctl save ultra-1           # Import your currently signed-in keyring account (alias: `import`)
agyctl login ultra-2          # Add a second Google AI Ultra/Pro account in an isolated home
agyctl usage                  # Inspect live Gemini + Claude/GPT 5h/weekly bars and resets
agyctl status                 # Compare dual-group usage, AI credits, and fleet pace
agyctl agy                    # Launch agy on the least-loaded account for your model
```

### Team Account Server (`agyctl-central`)

```sh
agyctl connect --server https://agyctl.example.com
agyctl doctor                 # Verify agy CLI, keyring, relay CA, server health, and ~/.gemini
agyctl status --watch         # Live-refreshing dual-group dashboard
agyctl app-auth enable --account ultra-1   # Keep Antigravity 2.0 App & IDE extensions signed in
agyctl agy --model claude-opus-5-5-high    # Auto-picks the account with the most 3P headroom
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
agyctl rate --minutes 30           # Per-account requests, 429s, quota exhaustions, and 503s
agyctl whoami --json               # Active account, auth mode, app-auth state, and token TTL
agyctl doctor --json               # Structured diagnostics across CLI, keyring, CA, and server
```

### Bucket-Aware Launching, Pinning, and Automatic Recovery

```sh
agyctl agy                                       # Auto-select least-loaded account for default model
agyctl agy --model claude-opus-5-5-high          # Route using 3P (Claude/GPT) headroom
agyctl agy --account ultra-2                     # Pin one lane via loopback relay without moving other sessions
agyctl agy --allow-resets                        # Allow automatic failover to redeem an eligible banked reset
agyctl agy --allow-overage                       # Allow Google One AI credit overages (useG1Credits: true)
agyctl agy --allow-billing                       # Allow GCP Pay-As-You-Go or Gemini API key fallback
agyctl exec --account ultra-2 -- python bot.py   # Pin an Antigravity Python SDK script or CLI tool
agyctl acp --account ultra-1                     # Run `agy acp` pinned for Zed, JetBrains, or Xcode
```

When the loopback relay detects a five-hour or weekly quota exhaustion during an unpinned `agyctl agy` session, `agyctl` excludes the exhausted alias, picks the next eligible account, and resumes the active session with `--conversation <ID>` and `--recovery-prompt`.

### Banked Quota Resets and AI Credits

```sh
agyctl resets                          # List banked quota resets, buckets, and expiry across accounts
agyctl resets --redeem ultra-1         # Redeem the soonest-expiring eligible reset for ultra-1
agyctl reset ultra-1 -y                # Non-interactive shorthand (requires -y/--yes)
agyctl reset ultra-1 --reset-id <ID>   # Target a specific banked reset ID
agyctl resets --claim --within-days 3  # Claim resets lapsing within 3 days on exhausted accounts
agyctl credits                         # View AI credit balances and global useG1Credits setting
```

`agyctl` enforces four strict reset invariants:

1. Never redeem a banked reset before at least one targeted bucket (`gemini-5h`, `gemini-weekly`, `3p-5h`, or `3p-weekly`) is exhausted and marked `claimable`.
2. Spend the qualifying reset closest to expiry by default.
3. Keep `--allow-resets` separate from `--allow-overage` and `--allow-billing`.
4. Send a unique `requestId` idempotency key on every `POST /v1internal:claimBankedQuotaReset` request.

### Pin Antigravity 2.0 App and IDE Extensions (`app-auth`)

Antigravity CLI, Antigravity 2.0 App, and official IDE extensions (VS Code, JetBrains, Visual Studio, Zed, Xcode, Eclipse) read the same OS keyring slot (`service="gemini"`, `account="antigravity"`). `app-auth` keeps that slot stocked with short-lived access tokens leased from `agyctl-central` while leaving refresh tokens on the server:

```sh
agyctl app-auth enable --account ultra-1 --interval-secs 1800
agyctl app-auth status
agyctl app-auth refresh    # Trigger one immediate short-lived token refresh
agyctl app-auth disable    # Unload launchd / systemd timer and clear app-auth config
```

### Swarm Leases and Teammate Loans

Prevent parallel `/swarm`, `/teamwork`, `/boost`, or Herdr lanes from draining one five-hour bucket at once:

```sh
agyctl lease acquire --group 3p --lane worker-1 --ttl-minutes 30 --json
agyctl lease list
agyctl lease release <LEASE_ID>
```

Share spare capacity with teammates under borrower backoff rules (borrowers cannot overwrite accounts or redeem lender resets):

```sh
agyctl loans lend ultra-2 --to teammate@company.com --hours 24
agyctl loans list
agyctl loans end <LOAN_ID>
agyctl loans audit
```

### Native Statusline Hook and Terminal Prompt

`agyctl statusline` works both as an offline prompt segment and as an `agy` native `statusLine` command hook that passively caches live quota, plan tier, and cost telemetry every turn without extra API calls:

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
        AGY["agy CLI / Antigravity 2.0 App / IDE / SDK"]
        HOOK["statusLine Hook (passive quota ingest)"]
        RELAY["agyctl relay (HTTPS_PROXY + AGY_CA_CERT)"]
        CTL["agyctl CLI"]
        KEY["OS Keyring (gemini/antigravity) & SSH File Store"]
        AGY -->|"Live quota JSON"| HOOK
        HOOK --> CTL
        AGY -->|"Google APIs (Bearer swapped in-flight)"| RELAY
        CTL <-->|"Offline swap / app-auth refresh"| KEY
        CTL -->|"Spawns & leases tokens"| RELAY
    end

    subgraph Server["agyctl-central (HA Account Server)"]
        API["Axum API + Company SSO + Web Dashboard"]
        OWN["Single Refresh Owner (PostgreSQL advisory leases)"]
        VAULT["AES-256-GCM Encrypted Vault"]
        PG[("PostgreSQL HA")]
        API --> OWN --> VAULT --> PG
    end

    subgraph Google["Google Antigravity Backends"]
        OAUTH["oauth2.googleapis.com"]
        CC["daily-cloudcode-pa / cloudcode-pa.googleapis.com"]
        ENT["businessaicode / aiplatform.googleapis.com"]
    end

    CTL <-->|"Machine Token -> Short-lived Access Tokens"| API
    OWN -->|"Refresh Tokens NEVER leave server"| OAUTH
    OWN -->|"Dual-group Quota & Reset Polling"| CC
    RELAY -->|"Direct Inference (code & tools stay local)"| CC
    RELAY -->|"Direct Inference"| ENT
```

### Safety and Billing Guarantees

- **Composite account identity.** Accounts are matched by `(google_sub, email, auth_method, gcp_project, gcp_location)` rather than alias alone. Proven identity conflicts are refused unconditionally; `--allow-adopt` applies only when neither side declares enough claims to compare.
- **Monotonic token freshness.** Captured tokens are ordered by expiry so an older token copy never overwrites a fresher session.
- **Refresh tokens stay off machines.** In account-server mode, `agyctl-central` strips `refresh_token` from every leased token and `app-auth` keyring payload.
- **Strict scope on TLS interception.** The loopback relay terminates TLS only for allowlisted Google Antigravity API hostnames (`daily-cloudcode-pa.googleapis.com`, `cloudcode-pa.googleapis.com`, `aicode.googleapis.com`, `businessaicode*.googleapis.com`, `aiplatform*.googleapis.com`, `www.googleapis.com`) and tunnels every other host raw.
- **Private storage by default.** Profile files, vault keys, relay CA keys, and connection credentials are written atomically (same-directory temp file, `sync_all`, rename) with `0600` / `0700` Unix permissions.

---

## Self-Hosting `agyctl-central`

`agyctl-central` ships in the same repository with a multi-arch [Dockerfile](Dockerfile) and Kubernetes + ArgoCD manifests in [deploy/k8s/](deploy/k8s/).

### Local Development Server

```sh
agyctl-central setup --key-file ./vault.key
AGYCTL_CENTRAL_STORE=file agyctl-central serve \
  --listen 127.0.0.1:8787 \
  --public-url http://127.0.0.1:8787 \
  --key-file ./vault.key \
  --state-file ./agyctl-state.json
```

Open `http://127.0.0.1:8787/` to view the built-in web dashboard, or check `GET /ready` (`{"databaseReachable":true,"ready":true,"storeMode":"file"}`).

### Production PostgreSQL HA

Set `AGYCTL_CENTRAL_STORE=postgres` along with `DATABASE_URL` (or `DB_HOST`, `DB_PORT`, `DB_NAME`, `DB_USER`, `DB_PASSWORD`, and optional `AGYCTL_CENTRAL_DB_CA_FILE` for RDS CA bundles). Supply `AGYCTL_OAUTH_CLIENT_ID` and `AGYCTL_OAUTH_CLIENT_SECRET` via Kubernetes Secrets or ExternalSecrets so no OAuth credentials ever enter git.

```sh
agyctl-central migrate
agyctl-central serve --listen 0.0.0.0:8787 --public-url https://agyctl.example.com --key-file /keys/vault-key
```

Validate the included Kubernetes manifests locally:

```sh
kustomize build deploy/k8s/overlays/staging
```

---

## Troubleshooting

- **Something looks wrong with auth, keyring, or server state?** Run `agyctl doctor` first. It checks the `agy` binary, OS keyring or SSH file store, relay CA, account server connectivity, `app-auth`, and `~/.gemini` disk usage, and prints `fix:` steps for any warning or error.
- **Headless Linux or SSH machine has no D-Bus keyring?** `agyctl` automatically uses file-based token storage when `SSH_CONNECTION` or `AGYCTL_USE_FILE_KEYRING=1` is set, matching `agy`'s `composite_token_storage` behavior.
- **Non-interactive CI or cron job refused an action?** Pass `--allow-resets`, `--allow-overage`, `--allow-billing`, or `-y` explicitly for the specific cost boundary you intend to authorize, and use `--json` on `usage`, `status`, `resets`, `credits`, `whoami`, `doctor`, and `rate`.
- **Mistyped an alias?** `agyctl` prints Levenshtein typo suggestions automatically; run `agyctl list` to view every local, server, and borrowed account.

<details>
<summary>Local paths and environment variables</summary>

| Path / Variable | Purpose |
| --- | --- |
| `~/.agyctl/profiles/<alias>.json` | Saved local profiles, composite identity, and encrypted/private token envelopes |
| `~/.agyctl/login-homes/<alias>` | Isolated `HOME` used during `agyctl login` (`SSH_CONNECTION` file-token capture) |
| `~/.agyctl/ca/relay-ca.pem` | Local Root CA passed to `agy` via `AGY_CA_CERT` |
| `~/.agyctl/relay/evidence.jsonl` | Bounded sanitized relay telemetry (no tokens, prompts, or response bodies) |
| `~/.agyctl/statusline.json` | Credential-free quota cache read by `agyctl statusline` |
| `~/.agyctl/connection.json` | Enrolled `agyctl-central` server URL and machine bearer token |
| `~/.agyctl/app-auth.json` | Active `app-auth` alias and refresh schedule for Antigravity 2.0 App and IDEs |
| `AGYCTL_HOME` | Override `~/.agyctl` (useful for tests or isolated environments) |
| `AGYCTL_GEMINI_HOME` | Override `~/.gemini` |
| `AGYCTL_PINNED_ALIAS` | Exported to pinned child processes so automatic recovery excludes that account |
| `AGYCTL_USE_FILE_KEYRING` | Set to `1` to prefer SSH/headless file token storage over OS keyring |
| `AGYCTL_OAUTH_CLIENT_ID` / `_SECRET` | Operator-supplied Google OAuth client credentials for `agyctl-central` token refresh |
| `AGYCTL_CENTRAL_STORE` | Account server backend: `postgres` (default), `file`, or `memory` |
| `NO_COLOR` | Any non-empty value disables ANSI colors |

</details>

---

## Command Reference

| Group | Commands |
| --- | --- |
| **Quickstart and Guidance** | `quickstart` (`guide`, `migrate\|add\|usage\|launch\|server\|agents`, `--json`), `doctor` (`--json`) |
| **Daily and Launching** | `agy`, `usage` (`--account`, `--all`, `--watch`, `--json`), `status` (`--watch`, `--json`, `--group`), `use` (`--history`), `switch`, `whoami` |
| **Accounts and Profiles** | `list` (`--json`), `login`, `save` (`import`), `rename`, `label`, `remove` |
| **Resets and Credits** | `resets` (`--redeem`, `--claim`, `--within-days`, `--json`), `reset` (`--reset-id`, `-y`), `credits` (`--json`) |
| **Relay, Exec, and Telemetry** | `relay` (`start`, `ca-path`, `inspect`), `exec`, `acp`, `rate` (`--json`), `statusline` (`--install`, `--ingest`) |
| **Account Server and Team** | `connect`, `disconnect`, `migrate` (`[alias]`, `--all`, `--remove-local`), `devices` (`--json`), `loans` (`lend`, `list --json`, `end`, `audit --json`), `lease` (`acquire`, `list`, `release`), `app-auth` (`enable`, `status`, `refresh`, `disable`) |
| **Maintenance and Tooling** | `state cap` (`--json`), `sync` (`export`, `import`), `completions` |

Run `agyctl --help` or `agyctl <command> --help` for full flags and defaults.

---

## Documentation and Contributing

- [Glossary](GLOSSARY.md) — Canonical domain terms (`company user`, `account server`, `refresh owner`, `quota group`, `relay`, `app-auth`, `lease`, `loan`)
- [Coding Standards](CODING_STANDARDS.md) — Deep-module design, typed error boundaries, and review rules
- [Contributing Guide](CONTRIBUTING.md) — PR workflow, validation gates, and Remotion video rendering
- [Security Policy](SECURITY.md) — Vulnerability reporting and vault/relay security model
- [Architecture Decision Record 0001](docs/adr/0001-agyctl-architecture.md) — Protocol research and isolation design
- [AGENTS.md](AGENTS.md) — Repository map and invariants for contributors and coding agents

Before opening a pull request, run all local checks:

```sh
cargo fmt --all -- --check
cargo clippy --all-targets
cargo test --all-targets
cargo check --no-default-features --bins --tests
kustomize build deploy/k8s/overlays/staging >/dev/null
```

## License

Licensed under the [Apache License 2.0](LICENSE).

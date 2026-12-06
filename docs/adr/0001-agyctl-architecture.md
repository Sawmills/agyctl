# ADR 0001: agyctl Architecture & Protocol Boundaries

- **Status:** Accepted
- **Date:** 2026-12-05

## Context

Google Antigravity (`agy` CLI, Antigravity 2.0 App, IDE extensions) stores a single active OAuth session in the operating system keyring (`service="gemini"`, `account="antigravity"`, encoded with `zalando/go-keyring`'s `go-keyring-base64:` prefix over a UTF-8 JSON envelope containing `token`, `auth_method`, `id_token_email`, and `writer_id`), falling back to file-based token storage under `$HOME` when `SSH_CONNECTION` is set or the OS keyring is unavailable.

Unlike OpenAI Codex (which honors `CODEX_HOME` and shares a single 5h/7d quota window), Antigravity:
1. Does not provide an `AGY_HOME` environment variable; overriding `$HOME` breaks child dev tools (`git`, `ssh`, `aws`, `gh`, `cargo`, MCP servers).
2. Enforces **independent dual-group quotas** on every account: `Gemini Models` (`gemini-5h`, `gemini-weekly`) and `Claude and GPT models` (`3p-5h`, `3p-weekly`), plus optional Google One AI Premium credit overages (`useG1Credits`).
3. Natively honors `HTTPS_PROXY` + `AGY_CA_CERT`, `--settings '<json>'` (ephemeral per-session overrides), `AGY_ADC_AUTH=true`, `GOOGLE_GEMINI_BASE_URL`, `agy usage --json`, `agy -p /credits --output-format json`, `--output-format stream-json`, `--conversation <ID>`, and the `statusLine` JSON hook.

## Decision

1. **Keyring & File-Store Compatibility:** `agyctl` reads and writes the exact `go-keyring-base64:` JSON envelope in the OS keyring (`service="gemini"`, `account="antigravity"`) and SSH/headless file storage, keeping `agyctl use` strictly offline and compatible across `agy` CLI, Antigravity 2.0 App, and IDE extensions.
2. **Zero-`$HOME`-Breakage Pinned Execution:** Concurrent pinned launches (`agyctl agy --account <alias>`) run through a per-session loopback relay (`HTTPS_PROXY` + `AGY_CA_CERT`) that intercepts only Antigravity Google API hosts (`daily-cloudcode-pa.googleapis.com`, `cloudcode-pa.googleapis.com`, `aicode.googleapis.com`, `businessaicode*.googleapis.com`, `aiplatform*.googleapis.com`, `www.googleapis.com`), swaps `Authorization: Bearer` in-flight, and tunnels all other traffic untouched.
3. **Bucket-Aware & Orchestrator-Aware Routing:** Selection scores accounts against the quota group(s) required by `--model` (`gemini`, `3p`, or both for `Orchestrator`), while honoring soft account leases on `agyctl-central` for `/swarm` and parallel lanes.
4. **Strict Billing Separation:** `agyctl agy` injects `--settings '{"useG1Credits":false}'` by default unless `--allow-overage` is passed. Pay-as-you-go (`gcp-payg`) and `gemini-api-key` accounts are never auto-selected unless `--allow-billing` is passed.
5. **PostgreSQL-Only HA Account Server (`agyctl-central`):** Refresh tokens are encrypted at rest (AES-256-GCM) and owned by a single refresh owner replica via PostgreSQL advisory leases. Developer machines and `app-auth` (for Antigravity 2.0 App + IDE extensions) only receive short-lived access tokens (`<= 1h`).

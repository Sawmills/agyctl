# agyctl Coding Standards

These standards govern implementation and independent review of `agyctl`.

## Deep modules and narrow facades
- Own substantial behavior behind a small, explicit interface. Keep policy beside the state it governs.
- Prefer concrete domain types and enums (`AuthMethod`, `QuotaGroup`, `SelectionPolicy`, `RelayFailureClass`, `IdentityMatch`) over raw strings or boolean soup.
- Keep `src/lib.rs` exports narrow; internal helpers stay `pub(crate)`.
- Do not panic on malformed external data, poisoned mutexes, or expected filesystem/network failures. Use `lock_unpoisoned` helpers and typed domain errors (`thiserror`) at module boundaries, converting to `anyhow::Result` at the CLI edge.
- Keep functions focused and files cohesive; avoid mega-files and `#[allow(clippy::too_many_arguments)]`.

## Composite identity and credential authority
- Identify a Google Antigravity account by its composite identity: `(google_sub, email, auth_method, gcp_project, gcp_location)`. An alias is only a local name, never account proof.
- Require positive identity agreement before `login` or `save` overwrites stored credentials. Proven conflicts are refused unconditionally; unknown ownership asks interactively or requires `--allow-adopt` in non-interactive shells.
- Order captured tokens monotonically by expiry/issued-at; never overwrite a fresher token with an older copy of the same account.
- Keep one account identity in one profile. Never log raw `access_token`, `refresh_token`, `Authorization` headers, or keyring blobs.
- Private state files and directories use `0700` / `0600` permissions, same-directory atomic temp files, fsync, and rename.

## Billing and overage safety
- Never auto-select pay-as-you-go (`gcp-payg`) or Gemini API key (`gemini-api-key`) accounts during auto-selection or recovery unless `--allow-billing` is explicitly passed.
- Keep AI credit overage approval (`--allow-overage`) strictly separate from PAYG/API-key billing approval (`--allow-billing`).
- By default, `agyctl agy` injects `--settings '{"useG1Credits":false}'` on every launch so Antigravity never silently drains Google One AI credits unless `--allow-overage` is passed.

## Isolation and surface hygiene
- `agyctl use` is a purely offline swap of the OS keyring slot (`service="gemini"`, `account="antigravity"`) and/or SSH file token store plus active pointer — zero Google network calls.
- Concurrent pinned launches (`agyctl agy --account <alias>`) use the loopback `relay` (`HTTPS_PROXY` + `AGY_CA_CERT` or `GOOGLE_GEMINI_BASE_URL` or ADC) so `$HOME` remains untouched for `git`, `ssh`, `aws`, `gh`, `cargo`, and MCP tools.
- Isolated `HOME=~/.agyctl/login-homes/<alias>` is reserved for `agyctl login --local <alias>` and explicit `--isolated-home` runs.
- Preserve current working directory, exit status, and signal forwarding on all child invocations.

## Validation
- Never run mutation tests against the operator's real `~/.gemini`, `~/.agyctl`, or macOS login Keychain. Always use temporary directories and synthetic tokens/in-memory keyring adapters.
- Gate every change on `cargo fmt --all -- --check`, `cargo clippy --all-targets`, and `cargo test --all-targets`.

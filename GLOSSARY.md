# agyctl Glossary

`agyctl` manages multiple Google Antigravity accounts (`agy` CLI, Antigravity 2.0 App, IDE extensions, and Antigravity SDK) for one person or a team. Credentials can live locally on one machine or on a private account server (`agyctl-central`) shared across machines.

## People and machines

**Company user**:
A person authenticated via company SSO on the account server.
_Avoid_: account owner, user (alone).

**Machine**:
A laptop, desktop, or Linux devbox connected to the account server via an enrolled machine token.
_Avoid_: device (except in the `agyctl devices` command).

**Account server**:
The private `agyctl-central` service that holds encrypted Google OAuth refresh credentials and leases short-lived access tokens to machines.
_Avoid_: central server, broker.

## Accounts and quotas

**Alias**:
The short name a company user gives to a profile or server account (for example, `ultra-1`, `personal`, `work`).
_Avoid_: account name.

**Profile**:
A Google Antigravity login saved locally on one machine under an alias (`~/.agyctl/profiles/`).
_Avoid_: local account.

**Server account**:
A Google Antigravity login stored on the account server under one company user and one alias. Refresh tokens never leave the account server.

**Refresh owner**:
The single `agyctl-central` replica holding the PostgreSQL advisory lease that may refresh a server account's Google OAuth credentials.

**Quota group**:
One of Antigravity's independent model-quota pools on an account:
- `gemini` — Gemini Models (`Gemini 4 Neon`, `Carbon`, `Hydrogen`, `Orchestrator`)
- `3p` — Third-party partner models (`Claude Opus 5.5`, `Claude Sonnet 5.5`)

Each quota group exposes a **five-hour bucket** (`gemini-5h`, `3p-5h`) and a **weekly bucket** (`gemini-weekly`, `3p-weekly`).

**AI credits**:
Google One AI Premium overage credits consumed only when `useG1Credits` is enabled and a baseline quota bucket is exhausted.

## Operations

**Relay**:
The local loopback HTTP/HTTPS proxy (`HTTPS_PROXY` + `AGY_CA_CERT` or `GOOGLE_GEMINI_BASE_URL`) that swaps short-lived `Authorization: Bearer` tokens in-flight on Antigravity Google endpoints, classifies 429/`RESOURCE_EXHAUSTED`/503 failures, and records bounded sanitized evidence without mutating `$HOME`.

**App-auth**:
Short-lived access-token refresh mode (`agyctl app-auth`) that keeps the shared OS keyring slot (`service="gemini"`, `account="antigravity"`) updated for Antigravity 2.0 App and IDE extensions without writing refresh tokens to developer machines.

**Lease**:
A soft, time-bounded account reservation acquired on the account server (for `/swarm`, `/teamwork`, or parallel Herdr lanes) so concurrent workers spread load across accounts and quota groups.

**Loan**:
A time-bounded grant allowing a teammate (the **borrower**) to use one of another company user's (the **lender**'s) server accounts under borrower backoff policy.

**Login renewal**:
A fresh Google OAuth sign-in for an existing server account that updates credentials on the account server.
_Avoid_: relogin, re-login.

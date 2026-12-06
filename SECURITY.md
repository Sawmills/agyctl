# Security Policy

## Reporting a Vulnerability

Please do not open a public GitHub issue for security vulnerabilities.
Report suspected vulnerabilities privately via GitHub Security Advisories on `Sawmills/agyctl` (or email `security@sawmills.ai`) with reproduction steps and affected versions.

## Security Model Summary

- **Encrypted vault at rest:** `agyctl-central` encrypts every Google OAuth envelope with AES-256-GCM using a 256-bit key loaded from an operator-managed secret file.
- **No refresh tokens on developer machines in server mode:** Every token leased via `/v1/accounts/{alias}/token` and written by `agyctl app-auth` strips `refresh_token` before leaving the server.
- **Allowlisted loopback relay interception:** `agyctl relay` terminates TLS only for Google Antigravity API hostnames (`daily-cloudcode-pa.googleapis.com`, `cloudcode-pa.googleapis.com`, `aicode.googleapis.com`, `businessaicode*.googleapis.com`, `aiplatform*.googleapis.com`, `www.googleapis.com`) and raw-tunnels all other hosts.
- **Sanitized telemetry:** Relay evidence logs (`~/.agyctl/relay/evidence.jsonl`) never persist `Authorization` headers, tokens, prompts, or response bodies.
- **Private file permissions:** Local profiles, relay CA keys, vault keys, and connection tokens are written atomically with `0600` / `0700` permissions on Unix.

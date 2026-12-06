# Contributing to `agyctl`

Thank you for contributing to `agyctl`.

## Ground Rules

- Read [GLOSSARY.md](GLOSSARY.md) and [CODING_STANDARDS.md](CODING_STANDARDS.md) before making architectural changes.
- Keep modules deep and cohesive, use typed domain errors (`thiserror`) at module boundaries, and never panic on external inputs or poisoned locks.
- Never hardcode OAuth client secrets, personal tokens, or real user emails in code, tests, or fixtures.
- Never write tests that mutate the operator's real `~/.gemini`, `~/.agyctl`, or OS Keychain. Use temporary directories and `MemoryKeyring`.

## Local Validation Gates

Every pull request must pass:

```sh
cargo fmt --all -- --check
cargo clippy --all-targets
cargo test --all-targets
cargo check --no-default-features --bins --tests
kustomize build deploy/k8s/overlays/staging >/dev/null
```

## Updating the Remotion Demo Video & Social Banner

The animated README demo (`docs/assets/agyctl-demo.mp4` / `.gif`) and GitHub social preview (`docs/assets/social-preview.png`) are programmatically built with [Remotion](demo-video/):

```sh
cd demo-video
pnpm install
pnpm run studio       # Interactive preview in Remotion Studio
pnpm run render:all   # Re-render MP4 + 1280x640 social preview PNG
```

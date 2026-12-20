# AGENTS.md

Dagger **1.0** (`1.0.0-beta.33` via [`mise.toml`](mise.toml); system `dagger` stays on stable).
No `dagger.json`, blueprints, toolchains or `dagger call`: use `dagger.toml`, modules, `dagger api call`.

## Rules

- Official `dagger/*` modules first; pin every remote module in `_base/dagger.toml` to a tag or commit.
- In-house code lives only in `modules/ci-flow` (Dang). Add to it only what no official module does.
- Environment-specific values (proxies, registries, engine) come from the tools' standard environment
  variables via `env://` settings — never literals in modules, Dockerfiles or CI files.
- Nothing is installed at runtime: no `curl | sh`, `apk add` or Docker-in-Docker in CI or Dockerfiles.
  CI jobs run in the engine image and connect to `DAGGER_ENGINE`.
- Pin `.dang` images by `tag@sha256:...`. Example images run non-root and pass hadolint and Trivy HIGH/CRITICAL.
- CI files pass inputs through `env:`, never `${{ }}` inside `run:` (zizmor checks this).

## Verify

```sh
dagger -W . check --env ci
for ex in examples/go-service examples/python-service examples/web-app; do dagger -W "$ex" check --env ci; done
# Rust examples need Cargo.toml at the git root, so they run as their own repositories:
for ex in examples/rust-service examples/platform-monorepo; do scripts/check-standalone.sh "$ex" --env ci; done
```

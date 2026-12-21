# AGENTS.md

Dagger **1.0** (`1.0.0-beta.33` via [`mise.toml`](mise.toml); system `dagger` stays on stable).
No `dagger.json`, blueprints, toolchains or `dagger call`: use `dagger.toml`, modules, `dagger api call`.

## Rules

- Official `dagger/*` modules first; pin every remote module in `_base/dagger.toml` to a tag or commit.
- In-house code lives only in `modules/ci-flow` (Dang). Add to it only what no official module does.
  `modules/preset-tests` tests the preset for this repository only; `_base` never references it.
- Environment-specific values (proxies, registries, engine) come from the tools' standard environment
  variables via `env://` settings — never literals in modules, Dockerfiles or CI files.
- Nothing is installed at runtime: no `curl | sh`, `apk add` or Docker-in-Docker in CI or Dockerfiles.
  CI jobs run in the engine image: they connect to `DAGGER_ENGINE`, or start that image's engine in the job.
- Pin `.dang` images by `tag@sha256:...`. Example images run non-root and pass hadolint and Trivy HIGH/CRITICAL.
- CI files pass inputs through `env:`, never `${{ }}` inside `run:` (zizmor checks this).

## Verify

```sh
dagger check --env ci   # preset + every example as its own repository (modules/preset-tests)
```

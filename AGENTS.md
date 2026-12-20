# AGENTS.md

Dagger **1.0** (`1.0.0-beta.33` via repo-local [`mise.toml`](mise.toml); system-wide `dagger` stays on stable `zerobrew`).
Legacy 0.x `dagger.json`, Go blueprints/toolchains, `ci.services.json`, and `dagger call` are removed.

## Conventions

- **Official & Daggerverse 1.0 first:** always prefer official `dagger/*` or native 1.0 Daggerverse modules over custom code. Pin every remote module in [`_base/dagger.toml`](_base/dagger.toml) to an immutable tag or commit SHA.
- **Minimal in-house surface:** only [`modules/oci`](modules/oci) remains in-repo (`dagger-module.toml` with `[runtime] source = "dang"`, no separate `dang.toml`), delegating Dockerfile discovery and builds to `github.com/dagger/docker@v0.1.0`.
- **Centralized configuration:** defaults and `[env.ci]` strict overlays live in `_base/dagger.toml`. CI files ([`.github/workflows/reusable-ci.yml`](.github/workflows/reusable-ci.yml), [`templates/ci.yml`](templates/ci.yml)) only bind runner events and secrets to `dagger check` / `dagger api call` — never interpolate `${{ ... }}` directly inside `run:` blocks (`zizmor` enforces this).
- **Supply-chain hygiene:** pin container images in `.dang` by `tag@sha256:...`; Dockerfiles and Helm charts in `examples/` must run non-root and pass `hadolint` + Trivy `HIGH,CRITICAL` misconfig/CVE gates.

## Verification

```sh
mise x -- dagger check --env ci
for ex in examples/*; do mise x -- dagger -W "$ex" check --env ci; done
```

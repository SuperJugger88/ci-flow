# ci-flow

Shared CI for **Dagger 1.0** workspaces: one preset of official modules ([`_base/dagger.toml`](_base/dagger.toml)),
one in-house module for what no official module covers ([`modules/ci-flow`](modules/ci-flow)), and thin
CI-platform adapters that only connect to a persistent Dagger engine. Same commands on a laptop, an agent, and CI.

## Toolchain

- System: latest stable `dagger` from zerobrew.
- This repository: `1.0.0-beta.33` from [`mise.toml`](mise.toml) (`mise install`); mise switches to it on `cd`.

## Adopt in a repository

`dagger.toml` at the repository root:

```toml
[[include]]
source = "github.com/YOUR_ORG/ci-flow/_base@v2.0.0"

# Rust (`dagger/rust` reads Cargo.toml from the git root, so the repository must be a Cargo workspace root):
# [modules.rust]
# check.skip = []
# generate.skip = []
```

Then pick how checks are triggered:

| Trigger | When | Setup |
| --- | --- | --- |
| Dagger Cloud Checks | GitHub / GitLab.com, internet allowed | `dagger cloud checks on`, no CI file |
| GitLab component | self-hosted / air-gapped | `include: component: $CI_SERVER_FQDN/YOUR_GROUP/ci-flow/dagger@v2.0.0` with `inputs.engine` |
| GitHub reusable workflow | GHES / self-hosted runners | `uses: YOUR_ORG/ci-flow/.github/workflows/dagger.yml@v2.0.0` with `engine` |

The adapters exist only for the self-hosted case: Dagger documents that a CI job there runs `dagger check`
against a persistent engine. They install nothing: the job image is the engine image, which ships the CLI.

```yaml
# .gitlab-ci.yml
include:
  - component: $CI_SERVER_FQDN/YOUR_GROUP/ci-flow/dagger@v2.0.0
    inputs:
      engine: tcp://dagger-engine.ci.svc:1234
      runner-tags: [dagger]
```

```yaml
# .github/workflows/ci.yml
jobs:
  dagger:
    uses: YOUR_ORG/ci-flow/.github/workflows/dagger.yml@v2.0.0
    with:
      engine: ${{ vars.DAGGER_ENGINE }}
      publish: ${{ github.ref_type == 'tag' || github.ref == 'refs/heads/main' }}
    permissions:
      contents: read
      packages: write
      id-token: write
```

## Commands

```sh
dagger check                        # every check at or below cwd
dagger check --env ci               # strict gates: -race, --locked, deny warnings, hadolint warnings
dagger check --since=origin/main    # only checks affected by the branch
dagger generate -y                  # formatters, lockfiles, go generate, zizmor fixes
OCI_REPOSITORY=registry.internal/platform \
  dagger api call ci-flow images publish --ref v1.2.3 \
  --registry-username "$USER" --registry-password env://REGISTRY_TOKEN \
  --cosign-key env://COSIGN_KEY --cosign-password env://COSIGN_PASSWORD
```

Image tags come from `--ref`: `v1.2.3` → `1.2.3`, `1.2`, `1`, `latest`; `v1.2.3-rc.1` → `1.2.3-rc.1`;
a branch → `<branch>`, `sha-<12 chars>`.

## Air-gapped and proxy caches

Every value that differs per environment is an environment variable of the tool it configures, set once
as a CI/CD (group/org) variable or in the shell. Unset means the upstream default.

| Variable | Used by |
| --- | --- |
| `DAGGER_ENGINE` | CLI → persistent engine |
| `GOPROXY`, `GOSUMDB` | `dagger/go` downloads, golangci-lint, staticcheck, Dockerfile builds |
| `NPM_CONFIG_REGISTRY` | `dagger/vitest`, Dockerfile builds |
| `UV_DEFAULT_INDEX` | ruff, pytest, uv, ty, Dockerfile builds |
| `TRIVY_DB_REPOSITORY` | Trivy vulnerability DB mirror |
| `OCI_REPOSITORY` | image publish target |
| `COSIGN_KEY`, `COSIGN_PASSWORD`, `COSIGN_SIGNING_CONFIG` | signing without public Sigstore |

- **Images** (toolchains, scanners, base images) resolve through registry mirrors in the engine's
  [`engine/engine.json`](engine/engine.json): point them at the proxy repositories (e.g. Artifact Keeper).
- **Packages** go through `dag://ci-flow/{go,node,python}`, wired into the official modules' base settings,
  and through Dockerfile `ARG`s for image builds.
- **Biome**: the module has no base container and a required `environment`, so it cannot read the registry
  from an unset-able variable; air-gapped repositories add
  `[modules.biome.settings] environment = ["NPM_CONFIG_REGISTRY=https://..."]` to their own `dagger.toml`.
- **Rust**: Cargo cannot replace crates.io from the environment; set source replacement in the repository's
  `.cargo/config.toml`.
- **Modules** are Git sources pinned in `_base/dagger.toml` and `dagger.lock`; mirror those repositories
  internally and change their prefix there.

## Layout

- `_base/dagger.toml` — the preset: module pins, wiring, settings, `[env.ci]` gates.
- `_base/renovate.json` — Renovate rules for Dagger TOML refs and `.dang` image digests (until Renovate supports them natively).
- `modules/ci-flow/` — toolchain containers with proxies; Trivy source scan; images built by the engine's
  Dockerfile frontend (no Docker daemon), scanned, SBOM'd, pushed multi-arch, signed with Cosign.
- `engine/engine.json` — registry mirrors, CA, GC and security for self-hosted engines.
- `templates/dagger.yml` — GitLab CI/CD component (`templates/` is GitLab's required layout).
- `.github/workflows/dagger.yml` — GitHub reusable workflow.
- `.github/workflows/ci.yml` — dogfood: the root and the Go, Python and web examples through the reusable
  workflow (`dagger -W <example>`); the Rust examples through `standalone`, as their own repositories.
- `.github/zizmor.yml` — disables `self-repository`: it asks for `$/` in same-repo `uses:`, which actionlint rejects.
- `scripts/check-standalone.sh` — copies an example into a temporary git repository together with `_base`,
  `modules` and `dagger.lock`, then runs `dagger check`; the way to verify an example as a downstream repository.
- `examples/` — `go-service`, `python-service`, `web-app`, `rust-service` (own `Cargo.toml`/`Cargo.lock`) and
  `platform-monorepo` (Cargo workspace for `billing-rust`, plus Go, Python and web apps).

## Verify

```sh
dagger -W . check --env ci
for ex in examples/go-service examples/python-service examples/web-app; do dagger -W "$ex" check --env ci; done
for ex in examples/rust-service examples/platform-monorepo; do scripts/check-standalone.sh "$ex" --env ci; done
```

Rust examples cannot run with plain `dagger -W <example>` inside this repository: `dagger/rust` resolves
`Cargo.toml` at the git root, which here is not a Cargo workspace.

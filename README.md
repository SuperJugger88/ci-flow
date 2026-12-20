# ci-flow

Centralized CI/CD preset for **Dagger 1.0** workspaces: curated official Dagger & Daggerverse
modules in [`_base/dagger.toml`](_base/dagger.toml), one minimal supply-chain/OCI release module in
[`modules/oci`](modules/oci), and thin event-only CI adapters for GitHub Actions and GitLab CI.

Identical commands execute on developer laptops, coding agents, and CI runners.

## Toolchain Setup

- **System-wide (default):** latest stable Dagger via `zerobrew` (`/opt/zerobrew/bin/dagger`).
- **This repository:** latest Dagger `1.0.0-beta.33` scoped locally via [`mise.toml`](mise.toml) (`mise install`).

## Adopt in a Repository

1. Create `dagger.toml` at your repository root:

   ```toml
   [[include]]
   source = "github.com/YOUR_ORG/ci-flow/_base@v2.0.0"

   # Enable official Rust module when Cargo.toml is at the workspace root:
   # [modules.rust]
   # check.skip = []
   # generate.skip = []

   # Override any inherited module setting per key:
   # [modules.oci.settings]
   # platforms = ["linux/amd64"]
   ```

2. Connect your CI runner:
   - **GitHub Actions:**
     ```yaml
     jobs:
       ci:
         uses: YOUR_ORG/ci-flow/.github/workflows/reusable-ci.yml@v2.0.0
         with:
           publish: ${{ github.ref_type == 'tag' || github.ref == 'refs/heads/main' }}
         permissions:
           contents: read
           packages: write
           id-token: write
     ```
   - **GitLab CI/CD Component:**
     ```yaml
     include:
       - component: $CI_SERVER_FQDN/YOUR_GROUP/ci-flow/ci@v2.0.0
     ```

3. Run locally or in any other CI:

   ```sh
   dagger check                           # fast local loop: all checks at or below cwd
   dagger check --env ci                  # strict CI overlay (-race, --locked, denyWarnings, hadolint warnings)
   dagger check --since=origin/main       # affected checks only (pull requests)
   dagger generate -y                     # apply formatters, lockfiles, codegen & workflow fixes
   dagger start --docker-compose-project=. # start local Docker Compose stack via Dagger services

   OCI_REPOSITORY=ghcr.io/acme/platform dagger api call oci images publish \
     --ref v1.2.3 \
     --source https://github.com/acme/platform \
     --registry-username "$USER" \
     --registry-password env://REGISTRY_TOKEN \
     --oidc-token env://SIGSTORE_ID_TOKEN
   ```

## Included Modules (`_base/dagger.toml`)

Modules activate automatically from native project files — no custom service manifests or CI matrices:

| Native Marker | Module | Checks, Generators & Actions |
| --- | --- | --- |
| `go.mod` | [`dagger/go`](https://github.com/dagger/go) | Per-package tests (`-race` in `ci`), `go generate`check/generator, binary builds |
| `.golangci.yml` | [`dagger/go/golangci-lint`](https://github.com/dagger/go) | `golangci-lint` per Go project |
| `staticcheck.conf` | [`dagger/go/staticcheck`](https://github.com/dagger/go) | `staticcheck` per Go project |
| `pyproject.toml` | [`dagger/python/{ruff,pytest,uv,ty}`](https://github.com/dagger/python) | `ruff` lint/format, per-test `pytest`, `uv.lock` check + `uv audit`, `ty` type-check |
| `biome.json`, `vitest.config.*` | [`dagger/biomejs`](https://github.com/dagger/biomejs), [`dagger/vitest`](https://github.com/dagger/vitest) | Biome lint/format check & generator, per-file Vitest tests |
| `Cargo.toml` (opt-in) | [`dagger/rust`](https://github.com/dagger/rust) | Per-crate cached `cargo check`, `clippy`, `rustfmt`, isolated parallel `test`, binaries |
| `Dockerfile`, `compose.yaml` | [`dagger/docker`](https://github.com/dagger/docker) | `hadolint`, multi-stage `Dockerfile` builds, Compose config/build checks, `dagger start` |
| `**/*.sh` | [`dagger/shellcheck`](https://github.com/dagger/shellcheck) | Per-script `shellcheck` |
| `**/Chart.yaml` | [`dagger/helm`](https://github.com/dagger/helm) | `helm lint` + template rendering across `ci/*-values.yaml` |
| `.github/workflows/*` | [`typesafe-ai/daggerverse/zizmor`](https://github.com/typesafe-ai/daggerverse) | GitHub Actions security audit & `zizmor --fix` generator |
| Workspace & `Dockerfile` | [`modules/oci`](modules/oci) | Trivy `fs`/`image` CVE+secret+IaC gate, SPDX SBOM (`syft`), multi-arch push, `cosign` sign+attest |

Image tags derive deterministically from `--ref`:
- `v1.2.3` → `1.2.3`, `1.2`, `1`, `latest`
- `v1.2.3-rc.1` → `1.2.3-rc.1`
- `<branch>` → `<sanitized-branch>`, `sha-<12-char-commit>`

## Repository Layout

- [`_base/dagger.toml`](_base/dagger.toml) — shared workspace preset, module pins, settings, and `[env.ci]` overlay.
- [`_base/renovate.json`](_base/renovate.json) — optional Renovate preset updating `dagger.toml` refs and `.dang` image digests (`extends: ["github>YOUR_ORG/ci-flow//_base/renovate"]`).
- [`modules/oci/`](modules/oci) — native Dang supply-chain & OCI release module built on `dagger/docker`.
- [`.github/workflows/reusable-ci.yml`](.github/workflows/reusable-ci.yml), [`templates/ci.yml`](templates/ci.yml) — reusable GitHub Actions workflow & GitLab CI/CD component.
- [`examples/`](examples) — complete standalone reference workspaces:
  - [`examples/go-service`](examples/go-service) — Go HTTP service + `golangci-lint` + `staticcheck` + Distroless `Dockerfile`.
  - [`examples/rust-service`](examples/rust-service) — Rust library/CLI + `dagger/rust` per-crate DAG checks + Distroless `Dockerfile`.
  - [`examples/python-service`](examples/python-service) — Typed `uv` Python package + `ruff` + `ty` + `pytest` + `uv audit`.
  - [`examples/web-app`](examples/web-app) — Node ESM app + `biome` + `vitest` + hardened multi-stage `Dockerfile`.
  - [`examples/platform-monorepo`](examples/platform-monorepo) — Polyglot monorepo (Go, Rust Cargo workspace, Python, Web, Docker Compose, Kubernetes Helm chart, POSIX smoke script).

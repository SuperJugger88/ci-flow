# ci-templates

Shared CI for Dagger 1.0 workspaces: one preset of official Daggerverse modules plus a few
in-house ones, and thin GitHub/GitLab adapters that only map CI events to `dagger` commands.
The same commands run on a laptop and in CI.

## Use it

1. Install Dagger 1.0 (`mise install` with this repo's [`mise.toml`](mise.toml), or
   `curl -fsSL https://dl.dagger.io/dagger/install.sh | DAGGER_VERSION=1.0.0-beta.33 sh`).
2. Add a `dagger.toml` at your repository root:

   ```toml
   [[include]]
   source = "github.com/YOUR_ORG/ci-templates/_base@v2.0.0"

   # optional overrides, merged over the preset
   [modules.oci.settings]
   platforms = ["linux/amd64"]
   ```

3. Wire CI:
   - GitHub: `uses: YOUR_ORG/ci-templates/.github/workflows/dagger.yml@v2.0.0` with
     `publish: ${{ github.ref_type == 'tag' || github.ref == 'refs/heads/main' }}`.
   - GitLab: `include: - component: $CI_SERVER_FQDN/YOUR_GROUP/ci-templates/dagger@v2.0.0`.
   - Anything else: run the two commands below.

```sh
dagger check                         # every check below the cwd
dagger check --since=origin/main     # only checks whose inputs changed (pull requests)
dagger check -l                      # list checks
OCI_REPOSITORY=ghcr.io/acme/shop dagger api call oci images publish --ref v1.2.3 \
  --registry-username "$USER" --registry-password env://TOKEN --oidc-token env://SIGSTORE_ID_TOKEN
```

## What runs

Modules act only where their project markers exist, so the same preset fits a single-service
repo and a polyglot monorepo. Run from a subdirectory to scope to it.

| Marker | Module | Checks |
| --- | --- | --- |
| `go.mod` | [`dagger.io/go`](https://github.com/dagger/go), [`govulncheck`](modules/govulncheck) | tests, `go generate` staleness, reachable CVEs |
| `.golangci.yml` | [`dagger.io/go/golangci-lint`](https://github.com/dagger/go) | lint |
| `pyproject.toml` | [`dagger.io/python/{ruff,pytest,uv}`](https://github.com/dagger/python) | lint, format, tests, `uv.lock` staleness, audit |
| `biome.json`, `vitest.config.*` | [`dagger.io/js/biome`](https://github.com/dagger/biomejs), [`vitest`](https://github.com/dagger/vitest) | lint+format, tests |
| `Cargo.toml` | [`rust`](modules/rust) | rustfmt, clippy, tests |
| any | [`trivy`](modules/trivy) | dependency CVEs, secrets, IaC misconfiguration |
| `Dockerfile` | [`oci`](modules/oci) | image CVEs; `publish`: multi-arch push, SPDX SBOM, cosign signature + attestation |

Image tags follow the git ref: `v1.2.3` → `1.2.3, 1.2, 1, latest`; `v1.2.3-rc.1` →
`1.2.3-rc.1`; a branch → `<branch>, sha-<12>`. A Dockerfile at the cwd publishes to
`$OCI_REPOSITORY`, one in `services/api` to `$OCI_REPOSITORY/api`.

## Layout

- [`_base/dagger.toml`](_base/dagger.toml) — the preset: module pins and default settings, in one place.
- [`modules/`](modules) — native Dang modules for what the official catalog lacks. Dependencies
  between them are declared in `dang.toml` (`[imports.Dagger.modules.trivy] source = "../trivy"`).
- [`.github/workflows/dagger.yml`](.github/workflows/dagger.yml), [`templates/dagger.yml`](templates/dagger.yml) — CI adapters.
- [`templates/renovate-preset.json`](templates/renovate-preset.json) — bumps `source = "...@vX"` refs and digest-pinned images.
- [`examples/`](examples) — fixtures the root `dagger.toml` checks (`dagger check` here dogfoods the preset).

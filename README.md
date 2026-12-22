# ci-flow

Shared CI for **Dagger 1.0** workspaces: one preset of official modules ([`_base/dagger.toml`](_base/dagger.toml)),
one in-house module for what no official module covers ([`modules/ci-flow`](modules/ci-flow)), and thin
CI-platform adapters that run the engine image. Same commands on a laptop, an agent, and CI.

## Toolchain

- `dagger` `1.0.0` from [`mise.toml`](mise.toml) (`mise install`); mise switches to it on `cd`.

## Adopt in a repository

`dagger.toml` at the repository root:

```toml
[[include]]
source = "github.com/superjugger88/ci-flow/_base@v2.9.0"

# Rust (`dagger/rust` reads Cargo.toml from the git root, so the repository must be a Cargo workspace root):
# [modules.rust]
# check.skip = []
# generate.skip = []

# Kubernetes manifests (GitOps repositories): kubeconform validates these directories.
# Kyverno policy tests need no setting: every `kyverno-test.yaml` runs.
# [modules.ci-flow.settings]
# kubernetesManifests = ["apps"]

# Salt (host configuration repositories): every state renders against fixture pillar.
# [modules.ci-flow.settings]
# saltStates = "states"
# saltTestPillar = "tests/pillar"

# Large Go projects on a small engine: soft memory limit for Go builds and linters.
# [modules.ci-flow.settings]
# goMemoryLimit = "3GiB"
```

Then pick how checks are triggered:

| Trigger | When | Setup |
| --- | --- | --- |
| Dagger Cloud Checks | GitHub / GitLab.com, internet allowed | `dagger cloud checks on`, no CI file |
| GitLab component | self-hosted GitLab, air-gapped | `include: component: $CI_SERVER_FQDN/homelab/ci-flow/dagger@v2.9.0`; `DAGGER_ENGINE` as a group CI/CD variable |
| GitHub reusable workflow | GitHub-hosted runners, or self-hosted with an engine | `uses: superjugger88/ci-flow/.github/workflows/dagger.yml@v2.9.0` |

The adapters install nothing: the job image is the engine image, which ships the CLI and the engine.
With `engine` set (GitLab always, through `DAGGER_ENGINE`), the job connects to a persistent engine whose
cache every pipeline shares. On GitHub-hosted runners, passing `DAGGER_CLOUD_TOKEN` selects Dagger Cloud's
persistent engine (`DAGGER_ENGINE=cloud`); without it, the job starts an engine inside its own privileged container.

```yaml
# .gitlab-ci.yml (DAGGER_ENGINE, package proxies and signing come from group CI/CD variables)
include:
  - component: $CI_SERVER_FQDN/homelab/ci-flow/dagger@v2.9.0
    inputs:
      github-repository: superjugger88/iac   # optional: report the pipeline to GitHub
```

GitLab CE cannot pull from GitHub, so gitops `git-mirror` pushes the homelab repositories' branches and tags into
GitLab group `homelab` (projects and token from `iac`). With `github-repository` set and the group variable
`GITHUB_STATUS_TOKEN` (commit statuses write), `.post` jobs report the pipeline as GitHub commit status
`gitlab/<project>`: the GitHub pull request shows checks run on the internal engine. That needs egress to
`api.github.com` from the runner's namespace.

```yaml
# .github/workflows/ci.yml
jobs:
  dagger:
    uses: superjugger88/ci-flow/.github/workflows/dagger.yml@v2.9.0
    with:
      publish: ${{ github.ref_type == 'tag' || github.ref == 'refs/heads/main' }}
    secrets:
      dagger-cloud-token: ${{ secrets.DAGGER_CLOUD_TOKEN }}
    permissions:
      contents: read
      packages: write
      id-token: write
```

## Commands

```sh
dagger check                        # every check at or below cwd
dagger check --env ci               # strict gates: -race, --locked, deny warnings, hadolint warnings
dagger generate -y                  # formatters, lockfiles, go generate, zizmor fixes
OCI_REPOSITORY=registry.internal/platform \
  dagger api call ci-flow images publish --ref v1.2.3 \
  --registry-username "$USER" --registry-password env://REGISTRY_TOKEN \
  --oidc-token env://OIDC_TOKEN   # with COSIGN_SIGNING_KEY; or --cosign-key/--cosign-password
```

Image tags come from `--ref`: `v1.2.3` → `1.2.3`, `1.2`, `1`, `latest`; `v1.2.3-rc.1` → `1.2.3-rc.1`;
a branch → `<branch>`, `sha-<12 chars>`.

## Air-gapped and proxy caches

Every value that differs per environment is an environment variable of the tool it configures, set once
as a CI/CD (group/org) variable or in the shell. Unset means the upstream default.

| Variable | Used by |
| --- | --- |
| `DAGGER_ENGINE` | CLI → persistent engine (unset on GitHub-hosted runners: `cloud` when `DAGGER_CLOUD_TOKEN` is set, else the job's own engine) |
| `DAGGER_CLOUD_TOKEN` | Dagger Cloud Engine (`DAGGER_ENGINE=cloud`, persistent cache) and traces on GitHub-hosted runners |
| `GOPROXY`, `GOSUMDB` | `dagger/go` downloads, golangci-lint, staticcheck, Dockerfile builds |
| `NPM_CONFIG_REGISTRY` | `dagger/vitest`, Dockerfile builds |
| `UV_DEFAULT_INDEX` | ruff, pytest, uv, ty, Dockerfile builds |
| `ALPINE_MIRROR` | `apk` in the toolchain containers, including the C compiler `-race` needs under `--env ci` |
| `TRIVY_DB_REPOSITORY`, `TRIVY_JAVA_DB_REPOSITORY`, `TRIVY_CHECKS_BUNDLE_REPOSITORY` | Trivy vulnerability DBs and checks bundle mirrors |
| `OCI_REPOSITORY` | image publish target |
| `COSIGN_SIGNING_KEY`, `OPENBAO_ADDR`, `OPENBAO_JWT_ROLE` | signing with a KMS key in OpenBao transit (`hashivault://<key>`): the job's OIDC token (audience `openbao`) logs in to the JWT role; no private key in CI |
| `COSIGN_KEY`, `COSIGN_PASSWORD` | signing with a key file instead |
| either key | offline signatures: no Rekor, Fulcio or TSA; verify with the public key and `--insecure-ignore-tlog` |
| `COSIGN_SIGNING_CONFIG` | private Sigstore services instead of offline key signing |

- **Images** (toolchains, scanners, base images) resolve through registry mirrors in the engine's
  `engine.json` (`/etc/dagger/engine.json`), pointed at the proxy repositories (e.g. Artifact Keeper).
  It is engine infrastructure, deployed with the engine by GitOps:
  [`gitops/values/dagger-engine/values.yaml`](https://github.com/superjugger88/gitops/blob/main/values/dagger-engine/values.yaml) (registry mirrors, CA, GC, security).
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
- Dependency updates (module pins, image digests, the Dagger version in every place) come from the
  self-hosted Renovate bot, deployed by GitOps; its rules are in
  [`gitops/values/renovate/values.yaml`](https://github.com/superjugger88/gitops/blob/main/values/renovate/values.yaml), so no repository carries a `renovate.json`.
- `modules/ci-flow/` — Go module (`main.go`; the rest is generated by the Go SDK, regenerate with
  `dagger generate --go-sdk`): toolchain containers with proxies; Trivy source scan; images built by the engine's
  Dockerfile frontend (no Docker daemon), scanned, SBOM'd, pushed multi-arch, signed with Cosign.
  Kubernetes checks wrap Daggerverse modules that ship no `+check` functions:
  [`act3-ai/dagger/kubeconform`](https://github.com/act3-ai/dagger/tree/main/kubeconform) (CRD schemas from the
  Datree catalog, fetched at run time) and [`stuttgart-things/dagger/kyverno`](https://github.com/stuttgart-things/dagger/tree/main/kyverno).
- `templates/dagger.yml` — GitLab CI/CD component (`templates/` is GitLab's required layout).
- `.github/workflows/dagger.yml` — GitHub reusable workflow.
- `modules/preset-tests/` — tests the preset; enabled only in the root `dagger.toml`. One check per `examples/*`
  consumer (a directory with a `dagger.toml`). It turns the consumer into its own workspace
  (`Directory.asWorkspace`) with this checkout's `_base/dagger.toml`, `modules/ci-flow` and `dagger.lock`, then
  runs all of that workspace's checks: exactly what a downstream repository gets, with the preset from the
  current branch. The root `dagger.toml` sets `check.skip` on the project modules, so the root itself runs only
  zizmor, shellcheck, the repo-wide source scan and `preset-tests`; `dagger generate` at the root still covers
  the examples.
- `.github/workflows/ci.yml` — `dagger check` at the root through the reusable workflow.
- `.github/zizmor.yml` — disables `self-repository`: it asks for `$/` in same-repo `uses:`, which actionlint rejects.
- `examples/` — `go-service`, `python-service`, `web-app`, `rust-service` (own `Cargo.toml`/`Cargo.lock`) and
  `platform-monorepo` (Cargo workspace for `billing-rust`, plus Go, Python and web apps).

## Verify

```sh
dagger check --env ci                                    # preset + every example as its own repository
dagger check --env ci 'dag://#PresetTestsConsumer.check&preset-tests-consumer=examples/rust-service'
```

Examples are not checked with `dagger -W examples/<name>`: an `[[include]]` cannot leave the workspace root,
and `dagger/rust` reads `Cargo.toml` from the workspace root, not from the example directory.

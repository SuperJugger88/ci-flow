// Org CI layer: proxy-aware toolchain containers for official modules, and OCI image release (Trivy gate, SPDX SBOM, multi-arch publish, Cosign)
//
// The in-house part of ci-flow. Everything else comes from official modules.
//
// Package proxy settings are optional: empty keeps each tool's upstream default.
// They reach official modules through wiring (`base = "dag://ci-flow/go"`) and
// Dockerfile builds as build args, so one setting serves checks and releases.
package ci_flow

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"dagger.io/dagger/core"

	"dagger/ci-flow/internal/dagger/clients/kubeconform"
	"dagger/ci-flow/internal/dagger/clients/kyverno"
)

type CiFlow struct {
	// Go module proxy (GOPROXY), e.g. `https://artifacts.homelab.internal/go/go-remote,off`.
	Goproxy string
	// Go checksum database (GOSUMDB), e.g. `sum.golang.org` (fetched through GOPROXY when the proxy serves `/sumdb/`), or `off`.
	Gosumdb string
	// Soft memory limit (GOMEMLIMIT) of the Go toolchain container, e.g. `3GiB`: linters collect garbage
	// harder near it instead of being OOM-killed on a small engine.
	GoMemoryLimit string
	// npm registry (NPM_CONFIG_REGISTRY), e.g. `https://artifacts.homelab.internal/npm/npm/` (the virtual npm repository).
	NpmRegistry string
	// Python package index (UV_DEFAULT_INDEX, PIP_INDEX_URL), e.g. `https://artifacts.homelab.internal/pypi/pypi/simple`.
	PypiIndex string
	// Alpine package mirror (ALPINE_MIRROR) for `apk` in the toolchain containers, laid out as
	// `https://dl-cdn.alpinelinux.org/alpine` (`<branch>/<repository>`), e.g. `https://artifacts.homelab.internal/alpine/alpine-remote`.
	AlpineMirror string
	// Go toolchain for the lint containers and the `-race` base; other tests follow each go.mod.
	GoVersion string
	// Node.js major version of the Node toolchain container.
	NodeVersion string
	// Python version of the Python + uv toolchain container.
	PythonVersion string
	// Base OCI repository images publish to, e.g. `registry.internal/platform`.
	// A Dockerfile at `.` publishes to `<repository>`; one in `services/auth` to `<repository>/auth`.
	Repository string
	// Target platforms of the multi-arch image index.
	Platforms []string
	// Vulnerability severities that fail workspace and image scans.
	Severity string
	// Fail only on vulnerabilities that have an upstream fix.
	IgnoreUnfixed bool
	// Trivy vulnerability DB repository; set to an internal mirror of `ghcr.io/aquasecurity/trivy-db` when air-gapped.
	TrivyDbRepository string
	// Trivy Java DB repository; internal mirror of `ghcr.io/aquasecurity/trivy-java-db` when air-gapped.
	TrivyJavaDbRepository string
	// Trivy misconfiguration checks bundle repository; internal mirror of `ghcr.io/aquasecurity/trivy-checks`.
	TrivyChecksBundleRepository string
	// Directories of plain Kubernetes manifests validated by kubeconform, e.g. `["apps"]`.
	// Empty disables the check: no file marks a manifest directory.
	KubernetesManifests []string
	// Kyverno CLI release for policy tests; match the Kyverno running in the cluster.
	KyvernoVersion string
	// Directories of Rego v0 policies with `_test.rego` tests run by `opa test`, e.g. `["policies/pulumi"]`.
	// Empty disables the check.
	RegoPolicies []string
	// Build tags of integration tests, e.g. `integration`. Empty disables the check: runs `go test` only on
	// packages whose file set changes under `-tags=<tags>`, in the Go toolchain with the Pulumi CLI, next to `integrationServices`.
	IntegrationTags string
	// Services the integration tests reach, as `<host>:<port>=<image>`, e.g.
	// `openbao:8200=quay.io/openbao/openbao:2.7.4@sha256:...`; each runs its image's default command.
	IntegrationServices []string
	// `KEY=VALUE` environment of the integration services and tests, e.g. a dev server's root token.
	IntegrationEnv []string
	// Salt state tree rendered by the Salt check, e.g. `states`. Empty disables the check.
	// The repository root is a file root too, so states can ship repository files (`salt://<path>`).
	SaltStates string
	// Pillar tree with fixture values for the Salt check, e.g. `tests/pillar`; real pillar may need secrets.
	SaltTestPillar string
	// Salt release for the Salt check; match the Salt master.
	SaltVersion string
	// Cosign KMS key that signs images, e.g. `hashivault://homelab-cosign` (OpenBao transit).
	// The private key never leaves OpenBao; `publish` logs in with the CI job's OIDC token.
	SigningKey string
	// OpenBao address for `signingKey`, e.g. `http://openbao.openbao.svc.cluster.local:8200`.
	OpenbaoAddress string
	// OpenBao JWT auth role (mount `jwt`) that CI OIDC tokens log in with to sign.
	OpenbaoRole string
}

func New(
	// +default=""
	goproxy string,
	// +default=""
	gosumdb string,
	// +default=""
	goMemoryLimit string,
	// +default=""
	npmRegistry string,
	// +default=""
	pypiIndex string,
	// +default=""
	alpineMirror string,
	// +default="1.27"
	goVersion string,
	// +default="26"
	nodeVersion string,
	// +default="3.15"
	pythonVersion string,
	// +default=""
	repository string,
	// +default=["linux/amd64", "linux/arm64"]
	platforms []string,
	// +default="HIGH,CRITICAL"
	severity string,
	// +default=true
	ignoreUnfixed bool,
	// +default=""
	trivyDbRepository string,
	// +default=""
	trivyJavaDbRepository string,
	// +default=""
	trivyChecksBundleRepository string,
	// +default=[]
	kubernetesManifests []string,
	// +default="1.20.0"
	kyvernoVersion string,
	// +default=[]
	regoPolicies []string,
	// +default=""
	integrationTags string,
	// +default=[]
	integrationServices []string,
	// +default=[]
	integrationEnv []string,
	// +default=""
	saltStates string,
	// +default=""
	saltTestPillar string,
	// +default="3008.6"
	saltVersion string,
	// +default=""
	signingKey string,
	// +default=""
	openbaoAddress string,
	// +default=""
	openbaoRole string,
) *CiFlow {
	return &CiFlow{
		Goproxy:                     goproxy,
		Gosumdb:                     gosumdb,
		GoMemoryLimit:               goMemoryLimit,
		NpmRegistry:                 npmRegistry,
		PypiIndex:                   pypiIndex,
		AlpineMirror:                alpineMirror,
		GoVersion:                   goVersion,
		NodeVersion:                 nodeVersion,
		PythonVersion:               pythonVersion,
		Repository:                  repository,
		Platforms:                   platforms,
		Severity:                    severity,
		IgnoreUnfixed:               ignoreUnfixed,
		TrivyDbRepository:           trivyDbRepository,
		TrivyJavaDbRepository:       trivyJavaDbRepository,
		TrivyChecksBundleRepository: trivyChecksBundleRepository,
		KubernetesManifests:         kubernetesManifests,
		KyvernoVersion:              kyvernoVersion,
		RegoPolicies:                regoPolicies,
		IntegrationTags:             integrationTags,
		IntegrationServices:         integrationServices,
		IntegrationEnv:              integrationEnv,
		SaltStates:                  saltStates,
		SaltTestPillar:              saltTestPillar,
		SaltVersion:                 saltVersion,
		SigningKey:                  signingKey,
		OpenbaoAddress:              openbaoAddress,
		OpenbaoRole:                 openbaoRole,
	}
}

const (
	trivyImage   = "aquasec/trivy:0.77.0@sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36"
	syftImage    = "anchore/syft:v1.58.0@sha256:1be4f32a53fdf0e20751603b88a26853044648089a017cc5cad7f5778a9fda03"
	cosignImage  = "ghcr.io/sigstore/cosign/cosign:v3.1.7@sha256:14c59b6bf8c81a92558aef3628978860e0ca4997797cff8d1bb363d61266134d"
	openbaoImage = "quay.io/openbao/openbao:2.7.4@sha256:6e7c059d654591ae0bc342e9d86d7f8e8c63ecc3353d1b7ea9087da302969908"
	opaImage     = "openpolicyagent/opa:1.23.3-static@sha256:897ef5d4b6620fdefbf24cc2bcb82d1fddc66d0f89235f4ca723710b722323a2"
	pulumiImage  = "pulumi/pulumi-base:3.282.0@sha256:faf6d565d75e9aa8c95f67994b01b1760e1e5a7482a3bf84a983067d525ad012"
	saltImage    = "ghcr.io/astral-sh/uv:python3.12-bookworm@sha256:85d4cb1afa769a7338e095b927bee941cf5ec92266c7424b3f6c0f2748567248"
)

var gitignore = core.WorkspaceDirectoryOpts{Gitignore: true}

// nonEmpty keeps the name/value pairs whose value is set.
func nonEmpty(pairs ...[2]string) [][2]string {
	out := pairs[:0]
	for _, kv := range pairs {
		if kv[1] != "" {
			out = append(out, kv)
		}
	}
	return out
}

func withEnv(ctr *core.Container, env [][2]string) *core.Container {
	for _, kv := range env {
		ctr = ctr.WithEnvVariable(kv[0], kv[1])
	}
	return ctr
}

func (m *CiFlow) proxyEnv() [][2]string {
	return nonEmpty(
		[2]string{"GOPROXY", m.Goproxy},
		[2]string{"GOSUMDB", m.Gosumdb},
		[2]string{"NPM_CONFIG_REGISTRY", m.NpmRegistry},
		[2]string{"UV_DEFAULT_INDEX", m.PypiIndex},
		[2]string{"PIP_INDEX_URL", m.PypiIndex},
	)
}

func (m *CiFlow) withProxies(ctr *core.Container) *core.Container {
	ctr = withEnv(ctr, m.proxyEnv())
	if m.AlpineMirror == "" {
		return ctr
	}
	return ctr.WithExec([]string{"sed", "-i", "-E",
		`s#^[a-z]+://.*/(v[0-9]+[.][0-9]+|edge)/#` + strings.TrimSuffix(m.AlpineMirror, "/") + `/\1/#`,
		"/etc/apk/repositories"})
}

// Go toolchain with the package proxy, for `dagger/go` downloads and Go linters.
func (m *CiFlow) Go() *core.Container {
	ctr := m.withProxies(core.NewContainer().From("golang:" + m.GoVersion + "-alpine"))
	if m.GoMemoryLimit != "" {
		ctr = ctr.WithEnvVariable("GOMEMLIMIT", m.GoMemoryLimit)
	}
	return ctr
}

// Go toolchain with a C compiler for `-race`, as the `dagger/go` base: the compiler comes from the
// Alpine mirror, where the default image would fetch it from the public CDN.
func (m *CiFlow) GoRace() *core.Container {
	return m.Go().WithExec([]string{"apk", "add", "--no-cache", "build-base"})
}

// Node.js toolchain with the npm registry, for `dagger/vitest`.
func (m *CiFlow) Node() *core.Container {
	return m.withProxies(core.NewContainer().From("node:" + m.NodeVersion + "-alpine"))
}

// Python + uv toolchain with the package index, for `dagger/python` modules.
// uv never downloads interpreters: the image ships one.
func (m *CiFlow) Python() *core.Container {
	return m.withProxies(core.NewContainer().From("ghcr.io/astral-sh/uv:python"+m.PythonVersion+"-alpine")).
		WithEnvVariable("UV_PYTHON_DOWNLOADS", "never")
}

func (m *CiFlow) trivy() *core.Container {
	return withEnv(
		core.NewContainer().From(trivyImage).
			WithMountedCache("/root/.cache/trivy", core.NewCacheVolume("trivy"), core.ContainerWithMountedCacheOpts{Sharing: core.CacheSharingModeLocked}).
			WithWorkdir("/scan"),
		nonEmpty(
			[2]string{"TRIVY_DB_REPOSITORY", m.TrivyDbRepository},
			[2]string{"TRIVY_JAVA_DB_REPOSITORY", m.TrivyJavaDbRepository},
			[2]string{"TRIVY_CHECKS_BUNDLE_REPOSITORY", m.TrivyChecksBundleRepository},
		))
}

func (m *CiFlow) trivyGate() []string {
	gate := []string{"--exit-code=1", "--no-progress", "--severity=" + m.Severity}
	if m.IgnoreUnfixed {
		gate = append(gate, "--ignore-unfixed")
	}
	return gate
}

// Scan workspace lockfiles, manifests, IaC/Helm/Dockerfiles and sources for CVEs,
// leaked secrets and misconfigurations.
//
// +check
// +cache="12h"
func (m *CiFlow) ScanSource(ctx context.Context, ws *core.Workspace) error {
	_, err := m.trivy().
		WithMountedDirectory(".", ws.Directory(".", gitignore)).
		WithExec(append(append([]string{"trivy", "fs", "--scanners=vuln,secret,misconfig"}, m.trivyGate()...), ".")).
		Sync(ctx)
	return err
}

// Validate Kubernetes manifests against the API and CRD schemas (kubeconform, strict).
//
// +check
func (m *CiFlow) ValidateManifests(ctx context.Context, ws *core.Workspace) error {
	for _, p := range m.KubernetesManifests {
		if _, err := kubeconform.New().Validate(ws.Directory(p, gitignore)).Sync(ctx); err != nil {
			return err
		}
	}
	return nil
}

// Run every Kyverno policy test (`kyverno-test.yaml`): policies still deny what they must and admit the rest.
//
// +check
func (m *CiFlow) TestPolicies(ctx context.Context, ws *core.Workspace) error {
	roots, err := ws.FindRoots(ctx, []string{"kyverno-test.yaml"})
	if err != nil || len(roots) == 0 {
		return err
	}
	_, err = kyverno.New().Test(ctx, ws.Directory(".", gitignore), kyverno.KyvernoTestOpts{KyvernoVersion: m.KyvernoVersion})
	return err
}

// Run the Rego unit tests (`opa test`) of every `regoPolicies` directory.
//
// +check
func (m *CiFlow) TestRego(ctx context.Context, ws *core.Workspace) error {
	if len(m.RegoPolicies) == 0 {
		return nil
	}
	_, err := core.NewContainer().From(opaImage).
		WithMountedDirectory("/src", ws.Directory(".", gitignore)).
		WithWorkdir("/src").
		// pulumi-policy-opa, the consumer of these policies, parses Rego v0.
		WithExec(append([]string{"/opa", "test", "--verbose", "--v0-compatible"}, m.RegoPolicies...)).
		Sync(ctx)
	return err
}

// Run the Go integration tests (`-tags=<integrationTags>`) on the packages those tags select, against
// `integrationServices`, with the Pulumi CLI on PATH for Automation API tests.
//
// +check
func (m *CiFlow) TestIntegration(ctx context.Context, ws *core.Workspace) error {
	if m.IntegrationTags == "" {
		return nil
	}
	env := make([][2]string, 0, len(m.IntegrationEnv))
	for _, kv := range m.IntegrationEnv {
		k, v, ok := strings.Cut(kv, "=")
		if !ok {
			return fmt.Errorf("ci-flow: integrationEnv %q is not KEY=VALUE", kv)
		}
		env = append(env, [2]string{k, v})
	}
	ctr := withEnv(m.Go(), env).
		WithDirectory("/pulumi/bin", core.NewContainer().From(pulumiImage).Directory("/pulumi/bin")).
		WithEnvVariable("PATH", "/pulumi/bin:/usr/local/go/bin:/go/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin").
		WithEnvVariable("PULUMI_SKIP_UPDATE_CHECK", "true").
		WithMountedCache("/go/pkg/mod", core.NewCacheVolume("go-mod")).
		WithMountedCache("/root/.cache/go-build", core.NewCacheVolume("go-build")).
		WithMountedCache("/root/.pulumi/plugins", core.NewCacheVolume("pulumi-plugins"))
	for _, s := range m.IntegrationServices {
		addr, image, ok := strings.Cut(s, "=")
		host, port, ok2 := strings.Cut(addr, ":")
		var portNum int
		if _, err := fmt.Sscan(port, &portNum); !ok || !ok2 || err != nil {
			return fmt.Errorf("ci-flow: integrationServices %q is not <host>:<port>=<image>", s)
		}
		svc := withEnv(core.NewContainer().From(image), env).WithExposedPort(portNum).AsService()
		ctr = ctr.WithServiceBinding(host, svc)
	}
	_, err := ctr.
		WithMountedDirectory("/src", ws.Directory(".", gitignore)).
		WithWorkdir("/src").
		WithExec([]string{"sh", "-c", `set -efu
fmt='{{if or .TestGoFiles .XTestGoFiles}}{{.ImportPath}}|{{.GoFiles}}|{{.CgoFiles}}|{{.TestGoFiles}}|{{.XTestGoFiles}}{{end}}'
base=$(go list -f "$fmt" ./...)
tagged=$(go list -tags="$1" -f "$fmt" ./...)
pkgs=$(printf '%s\n---\n%s\n' "$base" "$tagged" |
  awk -F'|' '$0 == "---" { t = 1; next } NF < 2 { next } !t { b[$0] = 1; next } !($0 in b) { print $1 }')
[ -z "$pkgs" ] && exit 0
exec go test -count=1 -tags="$1" $pkgs`, "sh", m.IntegrationTags}).
		Sync(ctx)
	return err
}

// Render every Salt state (`state.show_sls`) against the fixture pillar: Jinja, YAML and includes stay valid.
//
// +check
func (m *CiFlow) RenderSaltStates(ctx context.Context, ws *core.Workspace) error {
	if m.SaltStates == "" {
		return nil
	}
	pillar := "/srv/pillar"
	if m.SaltTestPillar != "" {
		pillar = "/srv/repo/" + m.SaltTestPillar
	}
	_, err := m.withProxies(core.NewContainer().From(saltImage)).
		WithMountedCache("/root/.cache/uv", core.NewCacheVolume("uv-salt")).
		WithExec([]string{"uv", "tool", "install", "salt==" + m.SaltVersion}).
		WithNewFile("/etc/salt/minion", "file_client: local\nfile_roots:\n  base:\n    - /srv/repo/"+m.SaltStates+"\n    - /srv/repo\npillar_roots:\n  base:\n    - "+pillar+"\n").
		WithDirectory("/srv/pillar", core.NewDirectory()).
		WithMountedDirectory("/srv/repo", ws.Directory(".", gitignore)).
		WithWorkdir("/srv/repo/" + m.SaltStates).
		WithExec([]string{"sh", "-c", `set -e
for sls in $(find . -name '*.sls' ! -name top.sls | sed 's#^[.]/##; s#/init[.]sls$##; s#[.]sls$##; s#/#.#g' | sort); do
  echo "render $sls"
  out=$(salt-call --local --retcode-passthrough --log-level=error --out=yaml state.show_sls "$sls" 2>&1) || { echo "$out" >&2; exit 1; }
done`}).
		Sync(ctx)
	return err
}

// Scan a container image for OS and library CVEs.
//
// +cache="12h"
func (m *CiFlow) ScanContainer(ctx context.Context, image *core.Container) error {
	_, err := m.trivy().
		WithMountedFile("image.tar", image.AsTarball()).
		WithExec(append([]string{"trivy", "image", "--input=image.tar"}, m.trivyGate()...)).
		Sync(ctx)
	return err
}

// OCI images: one per Dockerfile at or below the working directory.
func (m *CiFlow) Images(ctx context.Context, ws *core.Workspace) (*Images, error) {
	paths, err := ws.FindRoots(ctx, []string{"Dockerfile"}, core.WorkspaceFindRootsOpts{
		Exclude: []string{"**/node_modules/**", "**/target/**", "**/.venv/**"},
	})
	if err != nil {
		return nil, err
	}
	return &Images{Paths: paths, Tool: m}, nil
}

var (
	semverRef  = regexp.MustCompile(`^v?(\d+)\.(\d+)\.(\d+)(-[0-9A-Za-z.-]+)?$`)
	refUnsafe  = regexp.MustCompile(`[^A-Za-z0-9_.-]`)
	errNoRepo  = errors.New("ci-flow: set the repository setting (OCI_REPOSITORY), e.g. registry.internal/platform")
	errNoPlats = errors.New("ci-flow: platforms is empty")
)

// Deterministic tags for a Git ref:
// - `v1.2.3` -> `1.2.3`, `1.2`, `1`, `latest`
// - `v1.2.3-rc.1` -> `1.2.3-rc.1`
// - branch / other ref -> `<sanitized-ref>`, `sha-<12-char-commit>`
func (m *CiFlow) Tags(ctx context.Context, ws *core.Workspace, ref string) ([]string, error) {
	if v := semverRef.FindStringSubmatch(ref); v != nil {
		major, minor, patch := v[1], v[1]+"."+v[2], v[1]+"."+v[2]+"."+v[3]
		if v[4] != "" {
			return []string{patch + v[4]}, nil
		}
		return []string{patch, minor, major, "latest"}, nil
	}
	sha, err := ws.Git().Head().CommitSHA(ctx)
	if err != nil {
		return nil, err
	}
	return []string{refUnsafe.ReplaceAllString(ref, "-"), "sha-" + sha[:min(12, len(sha))]}, nil
}

// OCI images, keyed by Dockerfile directory.
//
// +collection
type Images struct {
	// Dockerfile directories relative to the workspace root.
	//
	// +keys
	Paths []string

	// +private
	Tool *CiFlow
}

// The image built from this directory.
//
// +get
func (i *Images) Image(path string) *Image {
	return &Image{Path: path, Tool: i.Tool}
}

// Scan, push multi-arch indexes, sign and attest SPDX SBOMs for all selected images.
//
// +cache="never"
func (i *Images) Publish(
	ctx context.Context,
	ws *core.Workspace,
	ref string,
	// +optional
	source string,
	// +optional
	registryUsername string,
	// +optional
	registryPassword *core.Secret,
	// +optional
	cosignKey *core.Secret,
	// +optional
	cosignPassword *core.Secret,
	// +optional
	oidcToken *core.Secret,
	// +optional
	signingConfig *core.File,
) ([]string, error) {
	digests := make([]string, 0, len(i.Paths))
	for _, p := range i.Paths {
		digest, err := i.Image(p).Publish(ctx, ws, ref, source, registryUsername, registryPassword, cosignKey, cosignPassword, oidcToken, signingConfig)
		if err != nil {
			return nil, err
		}
		digests = append(digests, digest)
	}
	return digests, nil
}

// An OCI image built natively by the engine from a Dockerfile.
type Image struct {
	// Dockerfile directory relative to the workspace root.
	Path string

	// +private
	Tool *CiFlow
}

// Target repository: `<repository>` at `.`, else `<repository>/<leaf-dir>`.
func (i *Image) Name() (string, error) {
	if i.Tool.Repository == "" {
		return "", errNoRepo
	}
	if i.Path == "." {
		return i.Tool.Repository, nil
	}
	return i.Tool.Repository + "/" + i.Path[strings.LastIndex(i.Path, "/")+1:], nil
}

// Build with the engine's Dockerfile frontend; package proxies arrive as build args.
func (i *Image) Build(
	ws *core.Workspace,
	// +optional
	platform core.Platform,
) *core.Container {
	env := i.Tool.proxyEnv()
	args := make([]core.BuildArg, len(env))
	for n, kv := range env {
		args[n] = core.BuildArg{Name: kv[0], Value: kv[1]}
	}
	return ws.Directory(i.Path, gitignore).DockerBuild(core.DirectoryDockerBuildOpts{Platform: platform, BuildArgs: args})
}

// Fail on OS or package CVEs in the built image at the configured severity.
//
// +check
func (i *Image) Scan(ctx context.Context, ws *core.Workspace) error {
	return i.Tool.ScanContainer(ctx, i.Build(ws, ""))
}

// SPDX JSON SBOM of the built image (Syft).
func (i *Image) Sbom(ws *core.Workspace) *core.File {
	return core.NewContainer().From(syftImage).
		WithMountedFile("/image.tar", i.Build(ws, "").AsTarball()).
		WithExec([]string{"/syft", "scan", "oci-archive:/image.tar", "--output", "spdx-json=/sbom.spdx.json"}).
		File("/sbom.spdx.json")
}

// Gate on the image scan, publish the multi-arch index under every tag of `ref`,
// then sign the digest and attest the SBOM with Cosign: a key, the `signingKey` KMS key (OpenBao transit,
// logged in with `oidcToken` in the same container, so the OpenBao token never leaves it), or keyless OIDC.
// Keys sign offline (no Rekor/TSA) unless `signingConfig` points Cosign at private Sigstore services.
//
// +cache="never"
func (i *Image) Publish(
	ctx context.Context,
	ws *core.Workspace,
	ref string,
	// +optional
	source string,
	// +optional
	registryUsername string,
	// +optional
	registryPassword *core.Secret,
	// +optional
	cosignKey *core.Secret,
	// +optional
	cosignPassword *core.Secret,
	// +optional
	oidcToken *core.Secret,
	// +optional
	signingConfig *core.File,
) (string, error) {
	if err := i.Scan(ctx, ws); err != nil {
		return "", err
	}
	name, err := i.Name()
	if err != nil {
		return "", err
	}
	if len(i.Tool.Platforms) == 0 {
		return "", errNoPlats
	}
	commit, err := ws.Git().Head().CommitSHA(ctx)
	if err != nil {
		return "", err
	}
	labels := nonEmpty(
		[2]string{"org.opencontainers.image.revision", commit},
		[2]string{"org.opencontainers.image.version", ref},
		[2]string{"org.opencontainers.image.source", source},
	)
	variants := make([]*core.Container, len(i.Tool.Platforms))
	for n, p := range i.Tool.Platforms {
		ctr := i.Build(ws, core.Platform(p))
		for _, kv := range labels {
			ctr = ctr.WithLabel(kv[0], kv[1]).WithAnnotation(kv[0], kv[1])
		}
		variants[n] = ctr
	}
	host := strings.Split(name, "/")[0]
	auth := registryUsername != "" && registryPassword != nil
	pusher := variants[0]
	if auth {
		pusher = pusher.WithRegistryAuth(host, registryUsername, registryPassword)
	}
	tags, err := i.Tool.Tags(ctx, ws, ref)
	if err != nil {
		return "", err
	}
	var digest string
	for _, tag := range tags {
		d, err := pusher.Publish(ctx, name+":"+tag, core.ContainerPublishOpts{PlatformVariants: variants[1:]})
		if err != nil {
			return "", err
		}
		if digest == "" {
			digest = d
		}
	}
	if cosignKey == nil && oidcToken == nil {
		return digest, nil
	}

	kms := i.Tool.SigningKey != "" && cosignKey == nil
	signer := core.NewContainer().From(cosignImage)
	if kms {
		signer = core.NewContainer().From(openbaoImage).WithFile("/ko-app/cosign", signer.File("/ko-app/cosign"))
	}
	signer = signer.
		WithEnvVariable("COSIGN_YES", "true").
		WithMountedFile("/sbom.spdx.json", i.Sbom(ws))
	if auth {
		password, err := registryPassword.Plaintext(ctx)
		if err != nil {
			return "", err
		}
		basic := base64.StdEncoding.EncodeToString([]byte(registryUsername + ":" + password))
		signer = signer.
			WithEnvVariable("DOCKER_CONFIG", "/docker").
			WithMountedSecret("/docker/config.json", core.SetSecret("ci-flow-cosign-auth-"+host, fmt.Sprintf(`{"auths":{%q:{"auth":%q}}}`, host, basic)))
	}
	var flags []string
	switch {
	case cosignKey != nil:
		flags = append(flags, "--key=env://COSIGN_KEY")
	case kms:
		flags = append(flags, "--key="+i.Tool.SigningKey)
	}
	switch {
	case signingConfig != nil:
		signer = signer.WithMountedFile("/signing-config.json", signingConfig)
		flags = append(flags, "--signing-config=/signing-config.json")
	case cosignKey != nil || kms:
		signer = signer.WithNewFile("/signing-config.json", `{"mediaType":"application/vnd.dev.sigstore.signingconfig.v0.2+json","rekorTlogConfig":{},"tsaConfig":{}}`)
		flags = append(flags, "--signing-config=/signing-config.json")
	}

	if kms {
		if i.Tool.OpenbaoAddress == "" || i.Tool.OpenbaoRole == "" {
			return "", errors.New("ci-flow: signingKey needs openbaoAddress and openbaoRole (OPENBAO_ADDR, OPENBAO_JWT_ROLE)")
		}
		if oidcToken == nil {
			oidcToken = core.SetSecret("ci-flow-no-oidc-token", "")
		}
		_, err = signer.
			WithEnvVariable("BAO_ADDR", i.Tool.OpenbaoAddress).
			WithEnvVariable("VAULT_ADDR", i.Tool.OpenbaoAddress).
			WithEnvVariable("OPENBAO_ROLE", i.Tool.OpenbaoRole).
			WithEnvVariable("DIGEST", digest).
			WithSecretVariable("OIDC_TOKEN", oidcToken).
			WithExec(append([]string{"sh", "-ec", `VAULT_TOKEN=$(bao write -field=token auth/jwt/login role="$OPENBAO_ROLE" jwt="$OIDC_TOKEN")
export VAULT_TOKEN
/ko-app/cosign sign "$@" "$DIGEST"
/ko-app/cosign attest --type=spdxjson --predicate=/sbom.spdx.json "$@" "$DIGEST"`, "sign"}, flags...)).
			Sync(ctx)
		return digest, err
	}

	switch {
	case cosignKey != nil:
		if cosignPassword == nil {
			cosignPassword = core.SetSecret("ci-flow-cosign-empty-password", "")
		}
		signer = signer.WithSecretVariable("COSIGN_KEY", cosignKey).WithSecretVariable("COSIGN_PASSWORD", cosignPassword)
	case oidcToken != nil:
		signer = signer.WithSecretVariable("SIGSTORE_ID_TOKEN", oidcToken)
	}
	_, err = signer.
		WithExec(append(append([]string{"/ko-app/cosign", "sign"}, flags...), digest)).
		WithExec(append(append([]string{"/ko-app/cosign", "attest", "--type=spdxjson", "--predicate=/sbom.spdx.json"}, flags...), digest)).
		Sync(ctx)
	return digest, err
}

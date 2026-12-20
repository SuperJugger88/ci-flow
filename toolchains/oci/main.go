// Universal OCI supply-chain toolchain: multi-arch Docker builds, Trivy CVE/secret/misconfig scans,
// Syft SBOM generation (SPDX/CycloneDX), Zstd OCI image publishing, and Cosign signing + SBOM attestation.
package main

import (
	"context"
	"dagger/oci/internal/dagger"
	"fmt"
	"strings"

	"golang.org/x/sync/errgroup"
)

type Oci struct {
	TrivyImage    string
	SyftImage     string
	CosignImage   string
	Severity      string
	IgnoreUnfixed bool
}

func New(
	// +optional
	// +default="aquasec/trivy:0.59.1"
	trivyImage string,
	// +optional
	// +default="anchore/syft:v1.20.0"
	syftImage string,
	// +optional
	// +default="ghcr.io/sigstore/cosign/cosign:v2.4.3"
	cosignImage string,
	// +optional
	// +default="HIGH,CRITICAL"
	severity string,
	// +optional
	// +default=true
	ignoreUnfixed bool,
) *Oci {
	return &Oci{
		TrivyImage:    trivyImage,
		SyftImage:     syftImage,
		CosignImage:   cosignImage,
		Severity:      severity,
		IgnoreUnfixed: ignoreUnfixed,
	}
}

func (m *Oci) trivyBase(sev string) (*dagger.Container, []string) {
	if sev == "" {
		sev = m.Severity
	}
	flags := []string{"--exit-code", "1", "--no-progress", "--severity", sev}
	if m.IgnoreUnfixed {
		flags = append(flags, "--ignore-unfixed")
	}
	ctr := dag.Container().
		From(m.TrivyImage).
		WithoutEntrypoint().
		WithMountedCache("/root/.cache/trivy", dag.CacheVolume("trivy-db-v1"), dagger.ContainerWithMountedCacheOpts{
			Sharing: dagger.CacheSharingModeLocked,
		})
	return ctr, flags
}

// Scans repository dependencies, lockfiles, IaC/Dockerfiles, and hardcoded secrets with Trivy.
// +check
// +cache="12h"
func (m *Oci) ScanFs(
	ctx context.Context,
	// +optional
	// +defaultPath="/"
	// +ignore=[".git", "**/node_modules", "**/.venv", "**/target", "**/dist", "**/build", "**/.next", "**/vendor"]
	source *dagger.Directory,
	// +optional
	severity string,
) error {
	ctr, flags := m.trivyBase(severity)
	args := append([]string{"trivy", "fs", "--scanners", "vuln,secret,misconfig"}, flags...)
	args = append(args, "/src")
	_, err := ctr.
		WithMountedDirectory("/src", source).
		WithExec(args).
		Sync(ctx)
	return err
}

// Scans a built OCI Container image for OS and application vulnerabilities before registry push.
// +cache="12h"
func (m *Oci) ScanImage(
	ctx context.Context,
	image *dagger.Container,
	// +optional
	severity string,
) (string, error) {
	ctr, flags := m.trivyBase(severity)
	args := append([]string{"trivy", "image", "--input", "/tmp/image.tar"}, flags...)
	return ctr.
		WithMountedFile("/tmp/image.tar", image.AsTarball()).
		WithExec(args).
		Stdout(ctx)
}

// Generates an SPDX-JSON or CycloneDX-JSON SBOM from a Container image via Syft.
func (m *Oci) Sbom(
	image *dagger.Container,
	// +optional
	// +default="spdx-json"
	format string,
) *dagger.File {
	return dag.Container().
		From(m.SyftImage).
		WithoutEntrypoint().
		WithMountedFile("/tmp/image.tar", image.AsTarball()).
		WithExec([]string{"/syft", "oci-archive:/tmp/image.tar", "-o", fmt.Sprintf("%s=/tmp/sbom.json", format)}).
		File("/tmp/sbom.json")
}

// Generates an SBOM directly from a source directory and its lockfiles via Syft.
func (m *Oci) SbomDir(
	// +optional
	// +defaultPath="/"
	// +ignore=[".git", "**/node_modules", "**/.venv", "**/target", "**/dist"]
	source *dagger.Directory,
	// +optional
	// +default="spdx-json"
	format string,
) *dagger.File {
	return dag.Container().
		From(m.SyftImage).
		WithoutEntrypoint().
		WithMountedDirectory("/src", source).
		WithExec([]string{"/syft", "dir:/src", "-o", fmt.Sprintf("%s=/tmp/sbom.json", format)}).
		File("/tmp/sbom.json")
}

// Stamps standard OpenContainers OCI annotations and labels onto a Container.
func (m *Oci) Annotate(
	image *dagger.Container,
	// +optional
	version string,
	// +optional
	revision string,
	// +optional
	sourceUrl string,
	// +optional
	title string,
) *dagger.Container {
	kv := map[string]string{
		"org.opencontainers.image.version":  version,
		"org.opencontainers.image.revision": revision,
		"org.opencontainers.image.source":   sourceUrl,
		"org.opencontainers.image.title":    title,
	}
	for k, v := range kv {
		if v != "" {
			image = image.WithLabel(k, v).WithAnnotation(k, v)
		}
	}
	return image
}

// Builds multi-platform OCI containers from a Dockerfile with BuildArgs and OpenContainers metadata.
func (m *Oci) Build(
	ctx context.Context,
	// +optional
	// +defaultPath="/"
	// +ignore=[".git", "**/node_modules", "**/.venv", "**/target"]
	source *dagger.Directory,
	// +optional
	// +default="Dockerfile"
	dockerfile string,
	// +optional
	target string,
	// +optional
	platforms []dagger.Platform,
	// +optional
	buildArgs []string,
	// +optional
	version string,
	// +optional
	revision string,
	// +optional
	sourceUrl string,
) ([]*dagger.Container, error) {
	if len(platforms) == 0 {
		defPlat, err := dag.DefaultPlatform(ctx)
		if err != nil {
			return nil, err
		}
		platforms = []dagger.Platform{defPlat}
	}
	var parsedArgs []dagger.BuildArg
	for _, kv := range buildArgs {
		k, v, ok := strings.Cut(kv, "=")
		if !ok {
			return nil, fmt.Errorf("invalid build-arg %q: expected KEY=VALUE", kv)
		}
		parsedArgs = append(parsedArgs, dagger.BuildArg{Name: k, Value: v})
	}
	filtered := source.Filter(dagger.DirectoryFilterOpts{Gitignore: false})
	variants := make([]*dagger.Container, len(platforms))
	for i, plat := range platforms {
		ctr := filtered.DockerBuild(dagger.DirectoryDockerBuildOpts{
			Dockerfile: dockerfile,
			Target:     target,
			Platform:   plat,
			BuildArgs:  parsedArgs,
		})
		variants[i] = m.Annotate(ctr, version, revision, sourceUrl, "")
	}
	return variants, nil
}

// Verifies (Trivy scan + Syft SBOM in parallel), publishes Zstd multi-arch OCI manifest, signs with Cosign, and attaches SBOM attestation.
// +cache="never"
func (m *Oci) Release(
	ctx context.Context,
	// Primary container image (used when variants is empty, and scanned/attested as canonical artifact)
	image *dagger.Container,
	// Target OCI image reference (e.g. ghcr.io/org/app:v1.2.0 or ttl.sh/demo-app:1h)
	address string,
	// +optional
	variants []*dagger.Container,
	// +optional
	registryUser string,
	// +optional
	registrySecret *dagger.Secret,
	// Cosign private key for self-hosted/keyed signing (e.g. env://COSIGN_PRIVATE_KEY)
	// +optional
	cosignKey *dagger.Secret,
	// Password for Cosign private key (defaults to empty password if omitted)
	// +optional
	cosignPassword *dagger.Secret,
	// OIDC identity token for keyless Sigstore Fulcio/Rekor signing (e.g. env://SIGSTORE_ID_TOKEN)
	// +optional
	oidcToken *dagger.Secret,
	// +optional
	// +default=false
	skipScan bool,
	// +optional
	// +default=true
	attachSbom bool,
) (string, error) {
	var sbomFile *dagger.File
	g, gctx := errgroup.WithContext(ctx)
	if !skipScan {
		g.Go(func() error {
			_, err := m.ScanImage(gctx, image, m.Severity)
			return err
		})
	}
	if attachSbom {
		g.Go(func() error {
			sbomFile = m.Sbom(image, "spdx-json")
			_, err := sbomFile.Sync(gctx)
			return err
		})
	}
	if err := g.Wait(); err != nil {
		return "", fmt.Errorf("pre-publish security gate failed: %w", err)
	}

	pubCtr := image
	var extraVariants []*dagger.Container
	if len(variants) > 0 {
		pubCtr = variants[0]
		if len(variants) > 1 {
			extraVariants = variants[1:]
		}
	}
	if registryUser != "" && registrySecret != nil {
		regHost := registryHostFromRef(address)
		pubCtr = pubCtr.WithRegistryAuth(regHost, registryUser, registrySecret)
	}

	digestRef, err := pubCtr.Publish(ctx, address, dagger.ContainerPublishOpts{
		PlatformVariants:  extraVariants,
		ForcedCompression: dagger.ImageLayerCompressionZstd,
		MediaTypes:        dagger.ImageMediaTypesOcimediaTypes,
	})
	if err != nil {
		return "", fmt.Errorf("publish %s: %w", address, err)
	}

	if cosignKey != nil || oidcToken != nil {
		if err := m.cosignSignAndAttest(ctx, digestRef, sbomFile, attachSbom, registryUser, registrySecret, cosignKey, cosignPassword, oidcToken); err != nil {
			return "", err
		}
	}
	return digestRef, nil
}

// End-to-end Dockerfile multi-arch build + Trivy gate + Zstd publish + Cosign sign & SPDX SBOM attestation.
// +cache="never"
func (m *Oci) ReleaseDockerfile(
	ctx context.Context,
	address string,
	// +optional
	// +defaultPath="/"
	// +ignore=[".git", "**/node_modules", "**/.venv", "**/target"]
	source *dagger.Directory,
	// +optional
	// +default="Dockerfile"
	dockerfile string,
	// +optional
	target string,
	// +optional
	platforms []dagger.Platform,
	// +optional
	buildArgs []string,
	// +optional
	version string,
	// +optional
	revision string,
	// +optional
	sourceUrl string,
	// +optional
	registryUser string,
	// +optional
	registrySecret *dagger.Secret,
	// +optional
	cosignKey *dagger.Secret,
	// +optional
	cosignPassword *dagger.Secret,
	// +optional
	oidcToken *dagger.Secret,
	// +optional
	// +default=false
	skipScan bool,
	// +optional
	// +default=true
	attachSbom bool,
) (string, error) {
	variants, err := m.Build(ctx, source, dockerfile, target, platforms, buildArgs, version, revision, sourceUrl)
	if err != nil {
		return "", err
	}
	return m.Release(ctx, variants[0], address, variants, registryUser, registrySecret, cosignKey, cosignPassword, oidcToken, skipScan, attachSbom)
}

func (m *Oci) cosignSignAndAttest(
	ctx context.Context,
	digestRef string,
	sbomFile *dagger.File,
	attachSbom bool,
	registryUser string,
	registrySecret *dagger.Secret,
	cosignKey *dagger.Secret,
	cosignPassword *dagger.Secret,
	oidcToken *dagger.Secret,
) error {
	cosignBin := dag.Container().From(m.CosignImage).File("/ko-app/cosign")
	ctr := dag.Container().
		From("alpine:3.21").
		WithExec([]string{"apk", "add", "--no-cache", "ca-certificates"}).
		WithFile("/usr/local/bin/cosign", cosignBin).
		WithEnvVariable("COSIGN_YES", "true").
		WithEnvVariable("DOCKER_CONFIG", "/tmp/docker")

	var script []string
	script = append(script, "set -eu")
	if registryUser != "" && registrySecret != nil {
		ctr = ctr.
			WithEnvVariable("REG_HOST", registryHostFromRef(digestRef)).
			WithEnvVariable("REG_USER", registryUser).
			WithSecretVariable("REG_PASS", registrySecret)
		script = append(script, `printf '%s' "$REG_PASS" | cosign login "$REG_HOST" -u "$REG_USER" --password-stdin`)
	}

	var authFlags string
	if cosignKey != nil {
		ctr = ctr.WithMountedSecret("/run/secrets/cosign.key", cosignKey)
		if cosignPassword != nil {
			ctr = ctr.WithSecretVariable("COSIGN_PASSWORD", cosignPassword)
		} else {
			ctr = ctr.WithEnvVariable("COSIGN_PASSWORD", "")
		}
		authFlags = "--key /run/secrets/cosign.key --tlog-upload=false"
	} else {
		ctr = ctr.WithSecretVariable("SIGSTORE_ID_TOKEN", oidcToken)
		authFlags = `--identity-token "$SIGSTORE_ID_TOKEN"`
	}

	ctr = ctr.WithEnvVariable("IMAGE_REF", digestRef)
	script = append(script, fmt.Sprintf(`cosign sign %s "$IMAGE_REF"`, authFlags))

	if attachSbom && sbomFile != nil {
		ctr = ctr.WithMountedFile("/tmp/sbom.spdx.json", sbomFile)
		script = append(script, fmt.Sprintf(`cosign attest %s --type spdxjson --predicate /tmp/sbom.spdx.json "$IMAGE_REF"`, authFlags))
	}

	_, err := ctr.WithExec([]string{"sh", "-ec", strings.Join(script, "\n")}).Sync(ctx)
	return err
}

func registryHostFromRef(ref string) string {
	first, _, ok := strings.Cut(ref, "/")
	if !ok || (!strings.Contains(first, ".") && !strings.Contains(first, ":") && first != "localhost") {
		return "index.docker.io"
	}
	return first
}

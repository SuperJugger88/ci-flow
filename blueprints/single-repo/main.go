// Turnkey single-repository CI/CD blueprint: auto-detects Go, Python, Rust, Frontend, or Dockerfile,
// runs parallel checks, builds distroless/multi-arch OCI images, scans CVEs, generates SBOM, publishes & signs.
package main

import (
	"context"
	"dagger/single-repo/internal/dagger"
	"fmt"
	"slices"

	"golang.org/x/sync/errgroup"
)

type SingleRepo struct {
	Source *dagger.Directory
	Stack  string
}

func New(
	// +optional
	// +defaultPath="."
	// +ignore=[".git", "**/node_modules", "**/.venv", "**/target", "**/dist", "**/build", "**/.next", "**/vendor"]
	source *dagger.Directory,
	// Stack override: auto | go | python | rust | frontend | dockerfile
	// +optional
	// +default="auto"
	stack string,
) *SingleRepo {
	return &SingleRepo{
		Source: source,
		Stack:  stack,
	}
}

// Detects the project stack from repository manifests when stack="auto".
func (m *SingleRepo) DetectStack(ctx context.Context) (string, error) {
	if m.Stack != "" && m.Stack != "auto" {
		return m.Stack, nil
	}
	entries, err := m.Source.Entries(ctx)
	if err != nil {
		return "", err
	}
	switch {
	case slices.Contains(entries, "go.mod"):
		return "go", nil
	case slices.Contains(entries, "Cargo.toml"):
		return "rust", nil
	case slices.Contains(entries, "pyproject.toml") || slices.Contains(entries, "requirements.txt"):
		return "python", nil
	case slices.Contains(entries, "package.json"):
		return "frontend", nil
	case slices.Contains(entries, "Dockerfile"):
		return "dockerfile", nil
	default:
		return "", fmt.Errorf("unable to auto-detect stack from root entries %v; pass --stack explicitly", entries)
	}
}

// Runs all stack-appropriate linters, typecheckers, unit tests, and Trivy security scans in parallel.
// +check
func (m *SingleRepo) Check(ctx context.Context) error {
	stack, err := m.DetectStack(ctx)
	if err != nil {
		return err
	}
	g, gctx := errgroup.WithContext(ctx)
	g.Go(func() error {
		return dag.Oci().ScanFS(gctx, dagger.OciScanFSOpts{Source: m.Source})
	})

	switch stack {
	case "go":
		tc := dag.Golang(dagger.GolangOpts{Source: m.Source})
		g.Go(func() error { return tc.Lint(gctx) })
		g.Go(func() error { return tc.Test(gctx) })
		g.Go(func() error { return tc.Vulncheck(gctx) })
	case "python":
		tc := dag.Python(dagger.PythonOpts{Source: m.Source})
		g.Go(func() error { return tc.Lint(gctx) })
		g.Go(func() error { return tc.Typecheck(gctx) })
		g.Go(func() error { return tc.Test(gctx) })
	case "rust":
		tc := dag.Rust(dagger.RustOpts{Source: m.Source})
		g.Go(func() error { return tc.Lint(gctx) })
		g.Go(func() error { return tc.Test(gctx) })
	case "frontend":
		tc := dag.Frontend(dagger.FrontendOpts{Source: m.Source})
		g.Go(func() error { return tc.Lint(gctx) })
		g.Go(func() error { return tc.Typecheck(gctx) })
		g.Go(func() error { return tc.Test(gctx) })
	case "dockerfile":
		g.Go(func() error {
			ctr, err := m.Image(gctx, 8080, "dev", "")
			if err != nil {
				return err
			}
			_, err = dag.Oci().ScanImage(gctx, ctr)
			return err
		})
	}
	return g.Wait()
}

// Builds a production-hardened OCI container (uses Dockerfile if present, otherwise zero-Dockerfile language image).
func (m *SingleRepo) Image(
	ctx context.Context,
	// +optional
	// +default=8080
	port int,
	// +optional
	version string,
	// +optional
	revision string,
) (*dagger.Container, error) {
	entries, err := m.Source.Entries(ctx)
	if err != nil {
		return nil, err
	}
	if slices.Contains(entries, "Dockerfile") {
		variants, err := dag.Oci().Build(ctx, dagger.OciBuildOpts{
			Source:   m.Source,
			Version:  version,
			Revision: revision,
		})
		if err != nil {
			return nil, err
		}
		return &variants[0], nil
	}

	stack, err := m.DetectStack(ctx)
	if err != nil {
		return nil, err
	}
	var ctr *dagger.Container
	switch stack {
	case "go":
		ctr = dag.Golang(dagger.GolangOpts{Source: m.Source}).Image(dagger.GolangImageOpts{
			Port:     port,
			Version:  version,
			Revision: revision,
		})
	case "python":
		ctr = dag.Python(dagger.PythonOpts{Source: m.Source}).Image(dagger.PythonImageOpts{Port: port})
	case "rust":
		ctr = dag.Rust(dagger.RustOpts{Source: m.Source}).Image(dagger.RustImageOpts{Port: port})
	case "frontend":
		ctr = dag.Frontend(dagger.FrontendOpts{Source: m.Source}).Image(dagger.FrontendImageOpts{Port: port})
	default:
		return nil, fmt.Errorf("unsupported stack %q", stack)
	}
	return dag.Oci().Annotate(ctr, dagger.OciAnnotateOpts{
		Version:  version,
		Revision: revision,
	}), nil
}

// Generates an SPDX-JSON or CycloneDX-JSON SBOM for the built production OCI container.
func (m *SingleRepo) Sbom(
	ctx context.Context,
	// +optional
	// +default="spdx-json"
	format string,
) (*dagger.File, error) {
	img, err := m.Image(ctx, 8080, "", "")
	if err != nil {
		return nil, err
	}
	return dag.Oci().Sbom(img, dagger.OciSbomOpts{Format: format}), nil
}

// Builds multi-arch/production OCI image, runs Trivy CVE gate, publishes Zstd manifest, signs with Cosign, and attests SBOM.
// +cache="never"
func (m *SingleRepo) Release(
	ctx context.Context,
	address string,
	// +optional
	platforms []dagger.Platform,
	// +optional
	// +default=8080
	port int,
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
	entries, err := m.Source.Entries(ctx)
	if err != nil {
		return "", err
	}
	if slices.Contains(entries, "Dockerfile") {
		return dag.Oci().ReleaseDockerfile(ctx, address, dagger.OciReleaseDockerfileOpts{
			Source:         m.Source,
			Platforms:      platforms,
			Version:        version,
			Revision:       revision,
			SourceURL:      sourceUrl,
			RegistryUser:   registryUser,
			RegistrySecret: registrySecret,
			CosignKey:      cosignKey,
			CosignPassword: cosignPassword,
			OidcToken:      oidcToken,
			SkipScan:       skipScan,
			AttachSbom:     attachSbom,
		})
	}

	stack, err := m.DetectStack(ctx)
	if err != nil {
		return "", err
	}

	var ptrVariants []*dagger.Container
	if stack == "go" {
		vals, err := dag.Golang(dagger.GolangOpts{Source: m.Source}).ImageVariants(ctx, dagger.GolangImageVariantsOpts{
			Port:      port,
			Platforms: platforms,
			Version:   version,
			Revision:  revision,
		})
		if err != nil {
			return "", err
		}
		ptrVariants = make([]*dagger.Container, len(vals))
		for i := range vals {
			ptrVariants[i] = dag.Oci().Annotate(&vals[i], dagger.OciAnnotateOpts{SourceURL: sourceUrl})
		}
	} else {
		img, err := m.Image(ctx, port, version, revision)
		if err != nil {
			return "", err
		}
		img = dag.Oci().Annotate(img, dagger.OciAnnotateOpts{SourceURL: sourceUrl})
		ptrVariants = []*dagger.Container{img}
	}

	return dag.Oci().Release(ctx, ptrVariants[0], address, dagger.OciReleaseOpts{
		Variants:       ptrVariants,
		RegistryUser:   registryUser,
		RegistrySecret: registrySecret,
		CosignKey:      cosignKey,
		CosignPassword: cosignPassword,
		OidcToken:      oidcToken,
		SkipScan:       skipScan,
		AttachSbom:     attachSbom,
	})
}

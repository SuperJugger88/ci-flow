// Go backend toolchain: manifest-cached builds, golangci-lint, shuffled unit/race tests,
// govulncheck CVE scanning, QEMU-free multi-arch cross-compilation, and Wolfi distroless OCI images.
package main

import (
	"context"
	"dagger/golang/internal/dagger"
	"fmt"
	"strings"
)

type Golang struct {
	Source      *dagger.Directory
	Version     string
	LintVersion string
	Cgo         bool
}

func New(
	// +optional
	// +defaultPath="/"
	// +ignore=[".git", "**/vendor", "**/bin", "**/dist", "**/node_modules", "**/.venv"]
	source *dagger.Directory,
	// +optional
	// +default="1.26"
	version string,
	// +optional
	// +default="latest"
	lintVersion string,
	// +optional
	// +default=false
	cgo bool,
) *Golang {
	return &Golang{
		Source:      source,
		Version:     version,
		LintVersion: lintVersion,
		Cgo:         cgo,
	}
}

func (m *Golang) modAndBuildCaches(ctr *dagger.Container) *dagger.Container {
	return ctr.
		WithMountedCache("/go/pkg/mod", dag.CacheVolume("go-mod-"+m.Version)).
		WithMountedCache("/root/.cache/go-build", dag.CacheVolume("go-build-"+m.Version))
}

func (m *Golang) base(withCompiler bool) *dagger.Container {
	pkgs := []string{"apk", "add", "--no-cache", "git", "ca-certificates", "tzdata"}
	if withCompiler {
		pkgs = append(pkgs, "gcc", "musl-dev")
	}
	manifests := m.Source.Filter(dagger.DirectoryFilterOpts{
		Include: []string{"go.mod", "go.sum", "go.work", "go.work.sum", "**/go.mod", "**/go.sum"},
	})
	ctr := dag.Container().
		From(fmt.Sprintf("golang:%s-alpine", m.Version)).
		WithExec(pkgs).
		WithWorkdir("/src")
	ctr = m.modAndBuildCaches(ctr).
		WithDirectory("/src", manifests).
		WithExec([]string{"go", "mod", "download"}).
		WithMountedDirectory("/src", m.Source)
	return ctr
}

// Runs golangci-lint with persistent module, build, and linter caches.
// +check
func (m *Golang) Lint(ctx context.Context) error {
	ctr := dag.Container().
		From(fmt.Sprintf("golangci/golangci-lint:%s-alpine", m.LintVersion)).
		WithWorkdir("/src")
	_, err := m.modAndBuildCaches(ctr).
		WithMountedCache("/root/.cache/golangci-lint", dag.CacheVolume("golangci-lint-"+m.LintVersion)).
		WithMountedDirectory("/src", m.Source).
		WithExec([]string{"golangci-lint", "run", "--timeout=5m", "./..."}).
		Sync(ctx)
	return err
}

// Runs Go unit tests with randomized execution order and optional race detector.
// +check
func (m *Golang) Test(
	ctx context.Context,
	// +optional
	// +default="./..."
	pkg string,
	// +optional
	// +default=false
	race bool,
) error {
	cgo := "0"
	args := []string{"go", "test", "-shuffle=on", "-count=1"}
	if race {
		cgo = "1"
		args = append(args, "-race")
	}
	args = append(args, pkg)
	_, err := m.base(race).
		WithEnvVariable("CGO_ENABLED", cgo).
		WithExec(args).
		Sync(ctx)
	return err
}

// Scans Go call-graph against the official Go Vulnerability Database via govulncheck.
// +check
// +cache="12h"
func (m *Golang) Vulncheck(ctx context.Context) error {
	_, err := m.base(false).
		WithEnvVariable("GOTOOLCHAIN", "auto").
		WithExec([]string{"go", "run", "golang.org/x/vuln/cmd/govulncheck@latest", "./..."}).
		Sync(ctx)
	return err
}

// Cross-compiles a stripped static Go binary natively without QEMU emulation overhead.
func (m *Golang) Binary(
	ctx context.Context,
	// +optional
	// +default="."
	pkg string,
	// +optional
	// +default="app"
	name string,
	// +optional
	platform dagger.Platform,
	// +optional
	// +default="-s -w"
	ldflags string,
) (*dagger.File, error) {
	if platform == "" {
		defPlat, err := dag.DefaultPlatform(ctx)
		if err != nil {
			return nil, err
		}
		platform = defPlat
	}
	goos, goarch := parsePlatform(string(platform))
	cgo := "0"
	if m.Cgo {
		cgo = "1"
	}
	outPath := "/out/" + name
	ctr := m.base(m.Cgo).
		WithEnvVariable("CGO_ENABLED", cgo).
		WithEnvVariable("GOOS", goos).
		WithEnvVariable("GOARCH", goarch).
		WithExec([]string{"go", "build", "-trimpath", "-ldflags=" + ldflags, "-o", outPath, pkg})
	return ctr.File(outPath), nil
}

// Packages the compiled Go binary into a minimal non-root Wolfi distroless OCI container.
func (m *Golang) Image(
	ctx context.Context,
	// +optional
	// +default="."
	pkg string,
	// +optional
	// +default="app"
	name string,
	// +optional
	// +default=8080
	port int,
	// +optional
	platform dagger.Platform,
	// +optional
	version string,
	// +optional
	revision string,
) (*dagger.Container, error) {
	if platform == "" {
		defPlat, err := dag.DefaultPlatform(ctx)
		if err != nil {
			return nil, err
		}
		platform = defPlat
	}
	bin, err := m.Binary(ctx, pkg, name, platform, fmt.Sprintf("-s -w -X main.version=%s -X main.commit=%s", version, revision))
	if err != nil {
		return nil, err
	}
	baseImg := "cgr.dev/chainguard/static:latest"
	if m.Cgo {
		baseImg = "cgr.dev/chainguard/glibc-dynamic:latest"
	}
	ctr := dag.Container(dagger.ContainerOpts{Platform: platform}).
		From(baseImg).
		WithFile("/app/"+name, bin).
		WithWorkdir("/app").
		WithUser("65532:65532").
		WithEntrypoint([]string{"/app/" + name}).
		WithExposedPort(port)
	if version != "" {
		ctr = ctr.WithLabel("org.opencontainers.image.version", version).WithAnnotation("org.opencontainers.image.version", version)
	}
	if revision != "" {
		ctr = ctr.WithLabel("org.opencontainers.image.revision", revision).WithAnnotation("org.opencontainers.image.revision", revision)
	}
	return ctr, nil
}

// Builds multi-platform OCI container variants (e.g. linux/amd64,linux/arm64) ready for oci.Release.
func (m *Golang) ImageVariants(
	ctx context.Context,
	// +optional
	// +default="."
	pkg string,
	// +optional
	// +default="app"
	name string,
	// +optional
	// +default=8080
	port int,
	// +optional
	platforms []dagger.Platform,
	// +optional
	version string,
	// +optional
	revision string,
) ([]*dagger.Container, error) {
	if len(platforms) == 0 {
		platforms = []dagger.Platform{"linux/amd64", "linux/arm64"}
	}
	variants := make([]*dagger.Container, len(platforms))
	for i, p := range platforms {
		ctr, err := m.Image(ctx, pkg, name, port, p, version, revision)
		if err != nil {
			return nil, err
		}
		variants[i] = ctr
	}
	return variants, nil
}

func parsePlatform(p string) (string, string) {
	parts := strings.Split(p, "/")
	if len(parts) >= 2 {
		return parts[0], parts[1]
	}
	return "linux", "amd64"
}

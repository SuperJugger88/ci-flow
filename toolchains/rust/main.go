// Rust backend toolchain: manifest-prefetched Cargo registry/git/target caches, rustfmt + clippy,
// workspace unit tests, lockfile CVE audits, and Wolfi glibc-dynamic non-root OCI images.
package main

import (
	"context"
	"dagger/rust/internal/dagger"
	"fmt"
)

type Rust struct {
	Source  *dagger.Directory
	Version string
}

func New(
	// +optional
	// +defaultPath="/"
	// +ignore=[".git", "**/target", "**/node_modules", "**/.venv", "**/dist"]
	source *dagger.Directory,
	// +optional
	// +default="1.85"
	version string,
) *Rust {
	return &Rust{
		Source:  source,
		Version: version,
	}
}

func (m *Rust) base() *dagger.Container {
	manifests := m.Source.Filter(dagger.DirectoryFilterOpts{
		Include: []string{"Cargo.toml", "Cargo.lock", "**/Cargo.toml", ".cargo/**"},
	})
	return dag.Container().
		From(fmt.Sprintf("rust:%s-bookworm", m.Version)).
		WithExec([]string{"rustup", "component", "add", "rustfmt", "clippy"}).
		WithMountedCache("/usr/local/cargo/registry", dag.CacheVolume("cargo-registry-v1")).
		WithMountedCache("/usr/local/cargo/git", dag.CacheVolume("cargo-git-v1")).
		WithMountedCache("/src/target", dag.CacheVolume("cargo-target-"+m.Version), dagger.ContainerWithMountedCacheOpts{
			Sharing: dagger.CacheSharingModeLocked,
		}).
		WithWorkdir("/src").
		WithDirectory("/src", manifests).
		WithExec([]string{"sh", "-ec", "cargo fetch --locked 2>/dev/null || cargo fetch || true"}).
		WithMountedDirectory("/src", m.Source)
}

// Runs rustfmt check and clippy with warnings denied.
// +check
func (m *Rust) Lint(ctx context.Context) error {
	_, err := m.base().
		WithExec([]string{"sh", "-ec", "cargo fmt --all -- --check && cargo clippy --workspace --all-targets -- -D warnings"}).
		Sync(ctx)
	return err
}

// Runs workspace unit and integration tests using cached Cargo target artifacts.
// +check
func (m *Rust) Test(ctx context.Context) error {
	_, err := m.base().
		WithExec([]string{"cargo", "test", "--workspace"}).
		Sync(ctx)
	return err
}

// Audits Cargo.lock and source tree for HIGH/CRITICAL CVEs and leaked secrets via Trivy.
// +check
// +cache="12h"
func (m *Rust) Audit(ctx context.Context) error {
	_, err := dag.Container().
		From("aquasec/trivy:0.59.1").
		WithoutEntrypoint().
		WithMountedCache("/root/.cache/trivy", dag.CacheVolume("trivy-db-v1"), dagger.ContainerWithMountedCacheOpts{
			Sharing: dagger.CacheSharingModeLocked,
		}).
		WithMountedDirectory("/src", m.Source).
		WithExec([]string{"trivy", "fs", "--scanners", "vuln,secret", "--exit-code", "1", "--no-progress", "--ignore-unfixed", "--severity", "HIGH,CRITICAL", "/src"}).
		Sync(ctx)
	return err
}

// Compiles a release Rust binary and copies it out of the locked Cargo target CacheVolume.
func (m *Rust) Binary(
	// +optional
	// +default="app"
	bin string,
) *dagger.File {
	outPath := "/out/" + bin
	cmd := fmt.Sprintf("mkdir -p /out && cargo build --release --bin %s && cp /src/target/release/%s %s", bin, bin, outPath)
	return m.base().
		WithExec([]string{"sh", "-ec", cmd}).
		File(outPath)
}

// Packages the release Rust binary into a minimal non-root Wolfi glibc-dynamic OCI image.
func (m *Rust) Image(
	// +optional
	// +default="app"
	bin string,
	// +optional
	// +default=8080
	port int,
) *dagger.Container {
	return dag.Container().
		From("cgr.dev/chainguard/glibc-dynamic:latest").
		WithFile("/app/"+bin, m.Binary(bin)).
		WithWorkdir("/app").
		WithUser("65532:65532").
		WithEntrypoint([]string{"/app/" + bin}).
		WithExposedPort(port)
}

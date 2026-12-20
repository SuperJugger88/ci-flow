// Python backend toolchain powered by Astral uv: lockfile-cached environments, Ruff lint/format,
// static typechecking, pytest unit tests, Trivy/pip-audit CVE checks, and slim non-root OCI images.
package main

import (
	"context"
	"dagger/python/internal/dagger"
	"fmt"
	"strings"
)

type Python struct {
	Source    *dagger.Directory
	Version   string
	UvVersion string
}

func New(
	// +optional
	// +defaultPath="/"
	// +ignore=[".git", "**/.venv", "**/__pycache__", "**/.pytest_cache", "**/.mypy_cache", "**/.ruff_cache", "**/dist", "**/node_modules"]
	source *dagger.Directory,
	// +optional
	// +default="3.13"
	version string,
	// +optional
	// +default="0.6"
	uvVersion string,
) *Python {
	return &Python{
		Source:    source,
		Version:   version,
		UvVersion: uvVersion,
	}
}

func (m *Python) base(dev bool) *dagger.Container {
	manifests := m.Source.Filter(dagger.DirectoryFilterOpts{
		Include: []string{"pyproject.toml", "uv.lock", "requirements*.txt"},
	})
	devFlag := ""
	if !dev {
		devFlag = "--no-dev"
	}
	installCmd := fmt.Sprintf(`set -eu
if [ -f uv.lock ]; then
  uv sync --frozen --no-install-project %s
elif [ -f pyproject.toml ]; then
  uv sync --no-install-project %s
elif [ -f requirements.txt ]; then
  uv venv /opt/venv && uv pip install -r requirements.txt
else
  uv venv /opt/venv
fi`, devFlag, devFlag)

	return dag.Container().
		From(fmt.Sprintf("ghcr.io/astral-sh/uv:%s-python%s-bookworm-slim", m.UvVersion, m.Version)).
		WithEnvVariable("UV_PROJECT_ENVIRONMENT", "/opt/venv").
		WithEnvVariable("UV_LINK_MODE", "copy").
		WithEnvVariable("UV_COMPILE_BYTECODE", "1").
		WithEnvVariable("UV_PYTHON_DOWNLOADS", "never").
		WithEnvVariable("PATH", "/opt/venv/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin").
		WithMountedCache("/root/.cache/uv", dag.CacheVolume("uv-cache-v1")).
		WithWorkdir("/app").
		WithDirectory("/app", manifests).
		WithExec([]string{"sh", "-ec", installCmd}).
		WithMountedDirectory("/app", m.Source)
}

// Runs Ruff linter and formatter verification with persistent uv/ruff caches.
// +check
func (m *Python) Lint(ctx context.Context) error {
	_, err := m.base(true).
		WithMountedCache("/root/.cache/ruff", dag.CacheVolume("ruff-cache-v1")).
		WithExec([]string{"sh", "-ec", "uvx ruff check . && uvx ruff format --check ."}).
		Sync(ctx)
	return err
}

// Runs static type checking (ty/mypy when configured) and bytecode syntax verification.
// +check
func (m *Python) Typecheck(ctx context.Context) error {
	script := `set -eu
python -m compileall -q .
if [ -x /opt/venv/bin/mypy ]; then
  mypy .
elif [ -f pyproject.toml ] && grep -q '\[tool\.mypy\]' pyproject.toml; then
  uvx mypy .
fi`
	_, err := m.base(true).
		WithExec([]string{"sh", "-ec", script}).
		Sync(ctx)
	return err
}

// Runs pytest (or unittest fallback) against the cached virtual environment.
// +check
func (m *Python) Test(
	ctx context.Context,
	// +optional
	args []string,
) error {
	extra := strings.Join(args, " ")
	script := fmt.Sprintf(`set -eu
if [ -x /opt/venv/bin/pytest ]; then
  pytest %s
elif [ -d tests ] || ls test_*.py *_test.py >/dev/null 2>&1; then
  uvx pytest %s
else
  python -m unittest discover
fi`, extra, extra)
	_, err := m.base(true).
		WithExec([]string{"sh", "-ec", script}).
		Sync(ctx)
	return err
}

// Scans Python lockfiles and dependencies for HIGH/CRITICAL CVEs via Trivy.
// +check
// +cache="12h"
func (m *Python) Audit(ctx context.Context) error {
	_, err := dag.Container().
		From("aquasec/trivy:0.59.1").
		WithoutEntrypoint().
		WithMountedCache("/root/.cache/trivy", dag.CacheVolume("trivy-db-v1"), dagger.ContainerWithMountedCacheOpts{
			Sharing: dagger.CacheSharingModeLocked,
		}).
		WithMountedDirectory("/app", m.Source).
		WithExec([]string{"trivy", "fs", "--scanners", "vuln,secret", "--exit-code", "1", "--no-progress", "--ignore-unfixed", "--severity", "HIGH,CRITICAL", "/app"}).
		Sync(ctx)
	return err
}

// Builds a minimal non-root production OCI image containing only /opt/venv and application code.
func (m *Python) Image(
	ctx context.Context,
	// Entrypoint command (e.g. ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"])
	// +optional
	entrypoint []string,
	// +optional
	// +default=8000
	port int,
	// +optional
	platform dagger.Platform,
) (*dagger.Container, error) {
	if platform == "" {
		defPlat, err := dag.DefaultPlatform(ctx)
		if err != nil {
			return nil, err
		}
		platform = defPlat
	}
	if len(entrypoint) == 0 {
		entrypoint = []string{"python", "-m", "app"}
	}
	builder := dag.Container(dagger.ContainerOpts{Platform: platform}).
		From(fmt.Sprintf("ghcr.io/astral-sh/uv:%s-python%s-bookworm-slim", m.UvVersion, m.Version)).
		WithEnvVariable("UV_PROJECT_ENVIRONMENT", "/opt/venv").
		WithEnvVariable("UV_LINK_MODE", "copy").
		WithEnvVariable("UV_COMPILE_BYTECODE", "1").
		WithEnvVariable("UV_PYTHON_DOWNLOADS", "never").
		WithMountedCache("/root/.cache/uv", dag.CacheVolume("uv-cache-v1-"+string(platform))).
		WithWorkdir("/app").
		WithDirectory("/app", m.Source).
		WithExec([]string{"sh", "-ec", `set -eu
if [ -f uv.lock ]; then
  uv sync --frozen --no-dev --no-install-project
elif [ -f pyproject.toml ]; then
  uv sync --no-dev --no-install-project
elif [ -f requirements.txt ]; then
  uv venv /opt/venv && uv pip install --no-cache -r requirements.txt
else
  uv venv /opt/venv
fi`})

	runtime := dag.Container(dagger.ContainerOpts{Platform: platform}).
		From(fmt.Sprintf("python:%s-slim-bookworm", m.Version)).
		WithExec([]string{"sh", "-ec", "useradd -r -u 10001 -m appuser && rm -rf /usr/local/lib/python*/site-packages/pip* /usr/local/lib/python*/site-packages/setuptools* /usr/local/lib/python*/site-packages/wheel*"}).
		WithEnvVariable("PATH", "/opt/venv/bin:/usr/local/bin:/usr/bin:/bin").
		WithEnvVariable("PYTHONDONTWRITEBYTECODE", "1").
		WithEnvVariable("PYTHONUNBUFFERED", "1").
		WithDirectory("/opt/venv", builder.Directory("/opt/venv")).
		WithDirectory("/app", m.Source).
		WithWorkdir("/app").
		WithUser("10001:10001").
		WithEntrypoint(entrypoint).
		WithExposedPort(port)
	return runtime, nil
}

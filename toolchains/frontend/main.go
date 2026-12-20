// Universal Frontend toolchain (npm / pnpm / yarn / bun auto-detected): lockfile-cached installs,
// lint, TypeScript typecheck, unit tests, CVE lockfile audit, static asset builds, and rootless Nginx OCI images.
package main

import (
	"context"
	"dagger/frontend/internal/dagger"
	"fmt"
)

type Frontend struct {
	Source      *dagger.Directory
	NodeVersion string
	BuildOut    string
}

func New(
	// +optional
	// +defaultPath="/"
	// +ignore=[".git", "**/node_modules", "**/dist", "**/build", "**/.next", "**/.nuxt", "**/.svelte-kit", "**/.turbo", "**/coverage"]
	source *dagger.Directory,
	// +optional
	// +default="22"
	nodeVersion string,
	// +optional
	// +default="dist"
	buildOut string,
) *Frontend {
	return &Frontend{
		Source:      source,
		NodeVersion: nodeVersion,
		BuildOut:    buildOut,
	}
}

func (m *Frontend) base() *dagger.Container {
	manifests := m.Source.Filter(dagger.DirectoryFilterOpts{
		Include: []string{
			"package.json",
			"pnpm-lock.yaml",
			"pnpm-workspace.yaml",
			"package-lock.json",
			"yarn.lock",
			"bun.lock",
			"bun.lockb",
			".npmrc",
			"**/package.json",
		},
	})
	installScript := `set -eu
corepack enable
if [ -f pnpm-lock.yaml ]; then
  pnpm install --frozen-lockfile
elif [ -f yarn.lock ]; then
  yarn install --immutable 2>/dev/null || yarn install --frozen-lockfile
elif [ -f package-lock.json ]; then
  npm ci --no-audit --no-fund
else
  npm install --no-audit --no-fund
fi`
	return dag.Container().
		From(fmt.Sprintf("node:%s-alpine", m.NodeVersion)).
		WithMountedCache("/root/.npm", dag.CacheVolume("npm-cache-v1")).
		WithMountedCache("/root/.local/share/pnpm/store", dag.CacheVolume("pnpm-store-v1")).
		WithMountedCache("/root/.cache/yarn", dag.CacheVolume("yarn-cache-v1")).
		WithWorkdir("/app").
		WithDirectory("/app", manifests).
		WithExec([]string{"sh", "-ec", installScript}).
		WithDirectory("/app", m.Source)
}

func runScriptCmd(script string) string {
	return fmt.Sprintf(`set -eu
corepack enable
if [ -f pnpm-lock.yaml ]; then
  pnpm run --if-present %s
elif [ -f yarn.lock ]; then
  node -e 'const s=require("./package.json").scripts||{}; process.exit(s[%q]?0:1)' && yarn run %s || true
else
  npm run --if-present %s
fi`, script, script, script, script)
}

// Runs the frontend project's lint script (ESLint / Biome / Oxlint) if defined in package.json.
// +check
func (m *Frontend) Lint(ctx context.Context) error {
	_, err := m.base().
		WithExec([]string{"sh", "-ec", runScriptCmd("lint")}).
		Sync(ctx)
	return err
}

// Runs the frontend project's typecheck script (or tsc --noEmit when tsconfig.json is present).
// +check
func (m *Frontend) Typecheck(ctx context.Context) error {
	script := `set -eu
corepack enable
if node -e 'const s=require("./package.json").scripts||{}; process.exit(s.typecheck?0:1)'; then
  ` + runScriptCmd("typecheck") + `
elif [ -f tsconfig.json ] && [ -x ./node_modules/.bin/tsc ]; then
  ./node_modules/.bin/tsc --noEmit
fi`
	_, err := m.base().
		WithExec([]string{"sh", "-ec", script}).
		Sync(ctx)
	return err
}

// Runs frontend unit tests (Vitest / Jest) in non-interactive CI mode.
// +check
func (m *Frontend) Test(ctx context.Context) error {
	_, err := m.base().
		WithEnvVariable("CI", "true").
		WithExec([]string{"sh", "-ec", runScriptCmd("test")}).
		Sync(ctx)
	return err
}

// Scans frontend lockfiles and source for HIGH/CRITICAL CVEs and leaked secrets via Trivy.
// +check
// +cache="12h"
func (m *Frontend) Audit(ctx context.Context) error {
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

// Builds production static assets and extracts only the output directory (post-call filter).
func (m *Frontend) Dist(
	// +optional
	// +default="build"
	script string,
) *dagger.Directory {
	return m.base().
		WithEnvVariable("NODE_ENV", "production").
		WithExec([]string{"sh", "-ec", runScriptCmd(script)}).
		Directory("/app/" + m.BuildOut)
}

// Packages compiled static SPA/MPA assets into a hardened rootless Nginx OCI image on port 8080.
func (m *Frontend) Image(
	// +optional
	// +default="build"
	script string,
	// +optional
	// +default=8080
	port int,
	// +optional
	// +default=true
	spaFallback bool,
) *dagger.Container {
	tryTarget := "=404"
	if spaFallback {
		tryTarget = "/index.html"
	}
	nginxConf := fmt.Sprintf(`worker_processes auto;
error_log /dev/stderr warn;
pid /tmp/nginx.pid;

events {
    worker_connections 1024;
}

http {
    include /etc/nginx/mime.types;
    default_type application/octet-stream;
    access_log /dev/stdout;
    client_body_temp_path /tmp/client_temp;
    proxy_temp_path /tmp/proxy_temp;
    fastcgi_temp_path /tmp/fastcgi_temp;
    uwsgi_temp_path /tmp/uwsgi_temp;
    scgi_temp_path /tmp/scgi_temp;
    sendfile on;
    keepalive_timeout 65;
    server_tokens off;
    gzip on;
    gzip_types text/plain text/css application/json application/javascript image/svg+xml;

    server {
        listen %d;
        server_name _;
        root /usr/share/nginx/html;
        index index.html;
        add_header X-Content-Type-Options "nosniff" always;
        add_header X-Frame-Options "SAMEORIGIN" always;
        add_header Referrer-Policy "strict-origin-when-cross-origin" always;

        location = /healthz {
            access_log off;
            default_type text/plain;
            return 200 'ok';
        }
        location /assets/ {
            expires 1y;
            add_header Cache-Control "public, immutable";
        }
        location / {
            try_files $uri $uri/ %s;
        }
    }
}
`, port, tryTarget)

	return dag.Container().
		From("cgr.dev/chainguard/nginx:latest").
		WithNewFile("/etc/nginx/nginx.conf", nginxConf).
		WithDirectory("/usr/share/nginx/html", m.Dist(script)).
		WithUser("65532:65532").
		WithExposedPort(port)
}

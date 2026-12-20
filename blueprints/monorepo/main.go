// Polyglot Monorepo CI/CD orchestrator: discovers or reads ci.services.json across frontend & polyglot backends
// (Go, Python, Rust, Frontend, Dockerfile), computes git-diff affected units, and runs checks/releases in parallel.
package main

import (
	"context"
	"dagger/monorepo/internal/dagger"
	"encoding/json"
	"fmt"
	"path"
	"slices"
	"strings"
	"sync"

	"golang.org/x/sync/errgroup"
)

type ServiceSpec struct {
	Name       string   `json:"name"`
	Path       string   `json:"path"`
	Stack      string   `json:"stack"` // go | python | rust | frontend | dockerfile
	Port       int      `json:"port,omitempty"`
	Bin        string   `json:"bin,omitempty"`
	Entrypoint []string `json:"entrypoint,omitempty"`
	DependsOn  []string `json:"dependsOn,omitempty"` // shared paths e.g. ["packages/ui", "proto"]
}

type Monorepo struct {
	Source     *dagger.Directory
	ConfigPath string
}

func New(
	// +optional
	// +defaultPath="."
	// +ignore=[".git", "**/node_modules", "**/.venv", "**/target", "**/dist", "**/build", "**/.next", "**/vendor"]
	source *dagger.Directory,
	// Optional JSON manifest path; auto-discovers apps/* and services/* when absent.
	// +optional
	// +default="ci.services.json"
	configPath string,
) *Monorepo {
	return &Monorepo{
		Source:     source,
		ConfigPath: configPath,
	}
}

func (m *Monorepo) loadSpecs(ctx context.Context) ([]ServiceSpec, error) {
	entries, err := m.Source.Entries(ctx)
	if err != nil {
		return nil, err
	}
	if slices.Contains(entries, m.ConfigPath) {
		raw, err := m.Source.File(m.ConfigPath).Contents(ctx)
		if err != nil {
			return nil, err
		}
		var specs []ServiceSpec
		if err := json.Unmarshal([]byte(raw), &specs); err != nil {
			return nil, fmt.Errorf("parse %s: %w", m.ConfigPath, err)
		}
		for i := range specs {
			if specs[i].Port == 0 {
				specs[i].Port = 8080
			}
		}
		return specs, nil
	}

	var specs []ServiceSpec
	for _, rootDir := range []string{"apps", "services"} {
		if !slices.Contains(entries, rootDir) && !slices.Contains(entries, rootDir+"/") {
			continue
		}
		children, err := m.Source.Directory(rootDir).Entries(ctx)
		if err != nil {
			continue
		}
		for _, child := range children {
			name := strings.TrimSuffix(child, "/")
			relPath := path.Join(rootDir, name)
			subEntries, err := m.Source.Directory(relPath).Entries(ctx)
			if err != nil {
				continue
			}
			stack := detectEntriesStack(subEntries)
			if stack == "" {
				continue
			}
			specs = append(specs, ServiceSpec{
				Name:  name,
				Path:  relPath,
				Stack: stack,
				Port:  8080,
				Bin:   name,
			})
		}
	}
	return specs, nil
}

func detectEntriesStack(entries []string) string {
	switch {
	case slices.Contains(entries, "go.mod"):
		return "go"
	case slices.Contains(entries, "Cargo.toml"):
		return "rust"
	case slices.Contains(entries, "pyproject.toml") || slices.Contains(entries, "requirements.txt"):
		return "python"
	case slices.Contains(entries, "package.json"):
		return "frontend"
	case slices.Contains(entries, "Dockerfile"):
		return "dockerfile"
	default:
		return ""
	}
}

// Lists all configured or auto-discovered monorepo services as JSON.
func (m *Monorepo) Discover(ctx context.Context) (string, error) {
	specs, err := m.loadSpecs(ctx)
	if err != nil {
		return "", err
	}
	out, err := json.MarshalIndent(specs, "", "  ")
	return string(out), err
}

// Computes affected service names from git-changed file paths (handles root CI configs & shared dependsOn paths).
func (m *Monorepo) Affected(
	ctx context.Context,
	changedFiles []string,
) ([]string, error) {
	specs, err := m.loadSpecs(ctx)
	if err != nil {
		return nil, err
	}
	if len(changedFiles) == 0 {
		names := make([]string, len(specs))
		for i, s := range specs {
			names[i] = s.Name
		}
		return names, nil
	}
	for _, f := range changedFiles {
		if f == "dagger.json" || f == m.ConfigPath || strings.HasPrefix(f, ".github/") || strings.HasPrefix(f, ".gitlab") {
			names := make([]string, len(specs))
			for i, s := range specs {
				names[i] = s.Name
			}
			return names, nil
		}
	}
	var affected []string
	for _, s := range specs {
		prefixes := append([]string{strings.TrimSuffix(s.Path, "/") + "/"}, s.DependsOn...)
		for _, f := range changedFiles {
			matched := false
			for _, p := range prefixes {
				norm := strings.TrimSuffix(p, "/") + "/"
				if strings.HasPrefix(f, norm) || f == strings.TrimSuffix(p, "/") {
					matched = true
					break
				}
			}
			if matched {
				affected = append(affected, s.Name)
				break
			}
		}
	}
	return affected, nil
}

func (m *Monorepo) selectSpecs(ctx context.Context, services []string, changedFiles []string) ([]ServiceSpec, error) {
	specs, err := m.loadSpecs(ctx)
	if err != nil {
		return nil, err
	}
	if len(services) == 0 && len(changedFiles) > 0 {
		services, err = m.Affected(ctx, changedFiles)
		if err != nil {
			return nil, err
		}
		if len(services) == 0 {
			return nil, nil
		}
	}
	if len(services) == 0 {
		return specs, nil
	}
	var out []ServiceSpec
	for _, s := range specs {
		if slices.Contains(services, s.Name) {
			out = append(out, s)
		}
	}
	return out, nil
}

// Runs root Trivy security scan and all checks across every (or selected/affected) monorepo service concurrently.
// +check
func (m *Monorepo) Check(
	ctx context.Context,
	// Optional service name filter (e.g. web,auth-api)
	// +optional
	services []string,
	// Optional git diff --name-only list to check only affected services
	// +optional
	changedFiles []string,
) error {
	selected, err := m.selectSpecs(ctx, services, changedFiles)
	if err != nil {
		return err
	}
	g, gctx := errgroup.WithContext(ctx)
	g.Go(func() error {
		return dag.Oci().ScanFS(gctx, dagger.OciScanFSOpts{Source: m.Source})
	})

	for _, svc := range selected {
		svc := svc
		svcDir := m.Source.Directory(svc.Path)
		switch svc.Stack {
		case "go":
			tc := dag.Golang(dagger.GolangOpts{Source: svcDir})
			g.Go(func() error { return wrapErr(svc.Name, "lint", tc.Lint(gctx)) })
			g.Go(func() error { return wrapErr(svc.Name, "test", tc.Test(gctx)) })
			g.Go(func() error { return wrapErr(svc.Name, "vulncheck", tc.Vulncheck(gctx)) })
		case "python":
			tc := dag.Python(dagger.PythonOpts{Source: svcDir})
			g.Go(func() error { return wrapErr(svc.Name, "lint", tc.Lint(gctx)) })
			g.Go(func() error { return wrapErr(svc.Name, "typecheck", tc.Typecheck(gctx)) })
			g.Go(func() error { return wrapErr(svc.Name, "test", tc.Test(gctx)) })
		case "rust":
			tc := dag.Rust(dagger.RustOpts{Source: svcDir})
			g.Go(func() error { return wrapErr(svc.Name, "lint", tc.Lint(gctx)) })
			g.Go(func() error { return wrapErr(svc.Name, "test", tc.Test(gctx)) })
		case "frontend":
			tc := dag.Frontend(dagger.FrontendOpts{Source: svcDir})
			g.Go(func() error { return wrapErr(svc.Name, "lint", tc.Lint(gctx)) })
			g.Go(func() error { return wrapErr(svc.Name, "typecheck", tc.Typecheck(gctx)) })
			g.Go(func() error { return wrapErr(svc.Name, "test", tc.Test(gctx)) })
		case "dockerfile":
			g.Go(func() error {
				img, err := m.serviceImage(gctx, svc, "dev", "")
				if err != nil {
					return wrapErr(svc.Name, "build", err)
				}
				_, err = dag.Oci().ScanImage(gctx, img)
				return wrapErr(svc.Name, "scan-image", err)
			})
		default:
			return fmt.Errorf("service %s: unknown stack %q", svc.Name, svc.Stack)
		}
	}
	return g.Wait()
}

func (m *Monorepo) serviceImage(ctx context.Context, svc ServiceSpec, version, revision string) (*dagger.Container, error) {
	svcDir := m.Source.Directory(svc.Path)
	entries, err := svcDir.Entries(ctx)
	if err != nil {
		return nil, err
	}
	if svc.Stack == "dockerfile" || slices.Contains(entries, "Dockerfile") {
		variants, err := dag.Oci().Build(ctx, dagger.OciBuildOpts{
			Source:   svcDir,
			Version:  version,
			Revision: revision,
		})
		if err != nil {
			return nil, err
		}
		return &variants[0], nil
	}

	bin := svc.Bin
	if bin == "" {
		bin = svc.Name
	}
	var ctr *dagger.Container
	switch svc.Stack {
	case "go":
		ctr = dag.Golang(dagger.GolangOpts{Source: svcDir}).Image(dagger.GolangImageOpts{
			Name:     bin,
			Port:     svc.Port,
			Version:  version,
			Revision: revision,
		})
	case "python":
		ctr = dag.Python(dagger.PythonOpts{Source: svcDir}).Image(dagger.PythonImageOpts{
			Entrypoint: svc.Entrypoint,
			Port:       svc.Port,
		})
	case "rust":
		ctr = dag.Rust(dagger.RustOpts{Source: svcDir}).Image(dagger.RustImageOpts{
			Bin:  bin,
			Port: svc.Port,
		})
	case "frontend":
		ctr = dag.Frontend(dagger.FrontendOpts{Source: svcDir}).Image(dagger.FrontendImageOpts{
			Port: svc.Port,
		})
	default:
		return nil, fmt.Errorf("service %s: unsupported stack %q", svc.Name, svc.Stack)
	}
	return dag.Oci().Annotate(ctr, dagger.OciAnnotateOpts{
		Title:    svc.Name,
		Version:  version,
		Revision: revision,
	}), nil
}

// Builds and Trivy-scans OCI images for all (or selected/affected) monorepo services in parallel.
func (m *Monorepo) BuildVerify(
	ctx context.Context,
	// +optional
	services []string,
	// +optional
	changedFiles []string,
	// +optional
	// +default="dev"
	version string,
	// +optional
	revision string,
) (string, error) {
	selected, err := m.selectSpecs(ctx, services, changedFiles)
	if err != nil {
		return "", err
	}
	var mu sync.Mutex
	built := make([]string, 0, len(selected))
	g, gctx := errgroup.WithContext(ctx)
	for _, svc := range selected {
		svc := svc
		g.Go(func() error {
			img, err := m.serviceImage(gctx, svc, version, revision)
			if err != nil {
				return wrapErr(svc.Name, "image", err)
			}
			if _, err := dag.Oci().ScanImage(gctx, img); err != nil {
				return wrapErr(svc.Name, "scan-image", err)
			}
			mu.Lock()
			built = append(built, fmt.Sprintf("%s (%s)", svc.Name, svc.Stack))
			mu.Unlock()
			return nil
		})
	}
	if err := g.Wait(); err != nil {
		return "", err
	}
	slices.Sort(built)
	return "verified OCI images: " + strings.Join(built, ", "), nil
}

// Builds, CVE-scans, publishes Zstd OCI images (<registryPrefix>/<service>:<tag>), signs with Cosign, and attests SPDX SBOMs concurrently.
// +cache="never"
func (m *Monorepo) ReleaseAll(
	ctx context.Context,
	// Registry namespace prefix (e.g. ghcr.io/myorg/platform or registry.homelab.lan/apps)
	registryPrefix string,
	// +optional
	// +default="latest"
	tag string,
	// +optional
	services []string,
	// +optional
	changedFiles []string,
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
	selected, err := m.selectSpecs(ctx, services, changedFiles)
	if err != nil {
		return "", err
	}
	results := make(map[string]string, len(selected))
	var mu sync.Mutex
	g, gctx := errgroup.WithContext(ctx)

	for _, svc := range selected {
		svc := svc
		g.Go(func() error {
			img, err := m.serviceImage(gctx, svc, tag, revision)
			if err != nil {
				return wrapErr(svc.Name, "image", err)
			}
			img = dag.Oci().Annotate(img, dagger.OciAnnotateOpts{SourceURL: sourceUrl})
			addr := fmt.Sprintf("%s/%s:%s", strings.TrimSuffix(registryPrefix, "/"), svc.Name, tag)
			digestRef, err := dag.Oci().Release(gctx, img, addr, dagger.OciReleaseOpts{
				RegistryUser:   registryUser,
				RegistrySecret: registrySecret,
				CosignKey:      cosignKey,
				CosignPassword: cosignPassword,
				OidcToken:      oidcToken,
				SkipScan:       skipScan,
				AttachSbom:     attachSbom,
			})
			if err != nil {
				return wrapErr(svc.Name, "release", err)
			}
			mu.Lock()
			results[svc.Name] = digestRef
			mu.Unlock()
			return nil
		})
	}
	if err := g.Wait(); err != nil {
		return "", err
	}
	out, err := json.MarshalIndent(results, "", "  ")
	return string(out), err
}

func wrapErr(svc, step string, err error) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("[%s:%s] %w", svc, step, err)
}

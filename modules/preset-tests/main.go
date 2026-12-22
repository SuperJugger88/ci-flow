// Tests the preset against the example consumers, each checked as its own repository
//
// Runs every example the way a downstream repository would see it: the example
// directory becomes the workspace root (dagger/rust reads Cargo.toml from there),
// with the preset, `modules/ci-flow` and `dagger.lock` from this checkout.
// An `[[include]]` cannot leave the workspace root, so `-W examples/<name>` alone cannot do this.
package preset_tests

import (
	"context"
	"fmt"
	"regexp"
	"strings"

	"dagger.io/dagger/core"
	"golang.org/x/sync/errgroup"
)

type PresetTests struct {
	// Workspace config environment for the consumers' checks, e.g. `ci`.
	Environment string
}

func New(
	// +default=""
	environment string,
) *PresetTests {
	return &PresetTests{Environment: environment}
}

// Consumers: every directory under `examples/` with a `dagger.toml`.
func (m *PresetTests) Consumers(ctx context.Context, ws *core.Workspace) (*Consumers, error) {
	roots, err := ws.FindRoots(ctx, []string{"dagger.toml"}, core.WorkspaceFindRootsOpts{Start: "examples"})
	if err != nil {
		return nil, err
	}
	paths := roots[:0]
	for _, p := range roots {
		if strings.HasPrefix(p, "examples/") {
			paths = append(paths, p)
		}
	}
	return &Consumers{Paths: paths, Tool: m}, nil
}

// Consumers of the preset, keyed by directory.
//
// +collection
type Consumers struct {
	// Consumer directories relative to the workspace root.
	//
	// +keys
	Paths []string

	// +private
	Tool *PresetTests
}

// The consumer in this directory.
//
// +get
func (c *Consumers) Consumer(path string) *Consumer {
	return &Consumer{Path: path, Tool: c.Tool}
}

// One example consumer, checked as a standalone repository.
type Consumer struct {
	// Consumer directory relative to the workspace root.
	Path string

	// +private
	Tool *PresetTests
}

var baseInclude = regexp.MustCompile(`"(\.\./)+_base"`)

// The consumer as a repository root: its own files, plus only the preset and module it includes,
// so its own checks see nothing else of this repository.
func (c *Consumer) Workspace(ctx context.Context, ws *core.Workspace) (*core.Workspace, error) {
	config, err := ws.File(c.Path + "/dagger.toml").Contents(ctx)
	if err != nil {
		return nil, err
	}
	repo := ws.Directory(c.Path, core.WorkspaceDirectoryOpts{Gitignore: true}).
		WithFile(".ci-flow/_base/dagger.toml", ws.File("_base/dagger.toml")).
		WithDirectory(".ci-flow/modules/ci-flow", ws.Directory("modules/ci-flow")).
		WithFile("dagger.lock", ws.File("dagger.lock")).
		WithNewFile("dagger.toml", baseInclude.ReplaceAllString(config, `".ci-flow/_base"`)).
		AsWorkspace()
	if c.Tool.Environment != "" {
		repo = repo.WithConfigEnvironment(c.Tool.Environment)
	}
	return repo, nil
}

// Run every check of the consumer's workspace.
//
// +check
func (c *Consumer) Check(ctx context.Context, ws *core.Workspace) error {
	repo, err := c.Workspace(ctx, ws)
	if err != nil {
		return err
	}
	checks, err := repo.Artifacts().FilterTypes([]string{"Check"}).AsChecks(ctx)
	if err != nil {
		return err
	}
	failures := make([]string, len(checks))
	g, ctx := errgroup.WithContext(ctx)
	for n := range checks {
		g.Go(func() error {
			check := &checks[n]
			pass, err := check.Pass(ctx)
			if err != nil || pass {
				return err
			}
			assertion, _ := check.Assertion(ctx)
			if assertion == "" {
				assertion = "check"
			}
			message := "failed"
			if e, err := check.Error(ctx); err == nil && e != nil {
				if m, err := e.Message(ctx); err == nil && m != "" {
					message = m
				}
			}
			failures[n] = assertion + ": " + message
			return nil
		})
	}
	if err := g.Wait(); err != nil {
		return err
	}
	var failed []string
	for _, f := range failures {
		if f != "" {
			failed = append(failed, f)
		}
	}
	if len(failed) > 0 {
		return fmt.Errorf("%s: %s", c.Path, strings.Join(failed, "\n"))
	}
	return nil
}

# AGENTS.md

Dagger **1.0** (beta) workspace. 0.x concepts are gone: no `dagger.json`, blueprints,
toolchains or `dagger call` — use `dagger.toml`, modules, `[[include]]`, `dagger api call`.

## Rules

- Prefer an official module (`https://dagger.io/modules.json`) over writing one. Add it to
  `_base/dagger.toml` pinned to a tag: `source = "github.com/dagger/<repo>[/<dir>]@vX.Y.Z"`.
- In-house modules live in `modules/<name>/` as native Dang: `dagger-module.toml`
  (`[entrypoint] kind = "native"`), `dang.toml` (engine + module dependencies), `main.dang`.
- Module behaviour is configured through constructor fields (they become settings), never
  hardcoded in CI files. CI adapters only map events to `dagger check` / `dagger api call`.
- Pin every container image by tag **and** digest; Renovate keeps both fresh.
- Discover projects with `ws.findRoots(markers: [...])` and expose them as `@collection`s, so
  checks scope to the cwd and fan out per project.
- `@check` functions return `Void` (end with `null`); side-effecting functions use
  `@cache(policy: FunctionCachePolicy.NEVER)`.

## Verify

```sh
dagger check -l                                   # every module loads
(cd examples/single-go && dagger check)
(cd examples/polyglot-monorepo && dagger check)
cd examples/single-go && OCI_REPOSITORY=ttl.sh/ci-templates-$RANDOM \
  dagger api call oci images publish --ref 1h     # throwaway registry
```

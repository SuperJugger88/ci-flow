#!/usr/bin/env bash
# Check one example as its own repository, with this checkout's preset and modules.
# Needed for Rust: dagger/rust reads Cargo.toml from the git root, not from `-W`.
#
#   scripts/check-standalone.sh examples/rust-service --env ci
set -euo pipefail

example=${1:?usage: $0 <example-dir> [dagger check args...]}
shift
root=$(git rev-parse --show-toplevel)
dest="$(mktemp -d)/$(basename "$example")"
trap 'rm -rf "$(dirname "$dest")"' EXIT

cp -R "$root/$example" "$dest"
cp -R "$root/_base" "$root/modules" "$root/dagger.lock" "$dest/"
sed -i.orig 's#"\.\./\.\./_base"#"_base"#' "$dest/dagger.toml"
rm "$dest/dagger.toml.orig"
git -C "$dest" init -q

dagger --progress=plain -W "$dest" check "$@"

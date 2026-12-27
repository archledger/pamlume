#!/bin/sh
# SPDX-License-Identifier: MIT OR Apache-2.0
set -eu

if [ "$#" -ne 1 ] || [ -z "$1" ]; then
    printf 'Usage: sh %s NEW-DIRECTORY\n' "$0" >&2
    exit 2
fi

starter=$(dirname -- "$0")
dest=$1

# A plain mkdir rejects existing paths, including dangling symlinks.
mkdir -- "$dest"
mkdir -- "$dest/src"
cp -- "$starter/Cargo.toml.in" "$dest/Cargo.toml"
cp -- "$starter/Cargo.lock.in" "$dest/Cargo.lock"
cp -- "$starter/src/lib.rs" "$dest/src/"
cp -- "$starter/../LICENSE-APACHE" "$starter/../LICENSE-MIT" "$dest/"
printf '/target/\n' > "$dest/.gitignore"

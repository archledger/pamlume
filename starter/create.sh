#!/bin/sh
# SPDX-License-Identifier: MIT OR Apache-2.0
set -eu

starter=$(dirname -- "$0")
templates=$starter
entry=lib.rs
source_file=$starter/src/lib.rs
if [ "${1-}" = "--identity" ]; then
    templates=$starter/identity
    source_file=$starter/../tests/identity_policy.rs
    shift
elif [ "${1-}" = "--scripted" ]; then
    templates=$starter/scripted
    source_file=$templates/src/lib.rs
    shift
elif [ "${1-}" = "--client" ]; then
    templates=$starter/client
    entry=main.rs
    source_file=$templates/src/main.rs
    shift
elif [ "${1-}" = "--password" ]; then
    templates=$starter/password
    source_file=$templates/src/lib.rs
    shift
fi

if [ "$#" -ne 1 ] || [ -z "$1" ] || [ "$1" = "--identity" ] ||
    [ "$1" = "--scripted" ] || [ "$1" = "--client" ] || [ "$1" = "--password" ]; then
    printf 'Usage: sh %s [--identity|--scripted|--client|--password] NEW-DIRECTORY\n' "$0" >&2
    exit 2
fi

dest=$1

# A plain mkdir rejects existing paths, including dangling symlinks.
mkdir -- "$dest"
mkdir -- "$dest/src"
cp -- "$templates/Cargo.toml.in" "$dest/Cargo.toml"
cp -- "$templates/Cargo.lock.in" "$dest/Cargo.lock"
cp -- "$source_file" "$dest/src/$entry"
cp -- "$starter/../LICENSE-APACHE" "$starter/../LICENSE-MIT" "$dest/"
printf '/target/\n' > "$dest/.gitignore"

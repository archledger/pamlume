#!/bin/sh
# SPDX-License-Identifier: MIT OR Apache-2.0
set -eu

usage() {
    printf 'Usage: sh %s [--identity|--scripted|--client|--password] NEW-DIRECTORY\n' "$0"
}

if [ "$#" -eq 1 ] && { [ "$1" = "-h" ] || [ "$1" = "--help" ]; }; then
    usage
    printf '       sh %s (-h | --help)\n' "$0"
    printf '%s\n' '
Create a Rust starter project in a new directory.

  default     Session module that checks module arguments
  --identity  Account and session module that checks user names
  --scripted  Authentication module with a resumable conversation
  --client    Binary that tests a conversation handler
  --password  Password module that checks phase flags

Example from the checkout root
  sh starter/create.sh --client ../pam-client

Synthetic tests only. Never install or load these modules or supply credentials.
See starter/README.md for fetching dependencies and running tests.'
    exit 0
fi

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

if [ "$#" -ne 1 ] || [ -z "$1" ] || [ "$1" = "-h" ] || [ "$1" = "--help" ] ||
    [ "$1" = "--identity" ] ||
    [ "$1" = "--scripted" ] || [ "$1" = "--client" ] || [ "$1" = "--password" ]; then
    usage >&2
    printf 'Run the generator with --help alone for starter choices.\n' >&2
    exit 2
fi

dest=$1

# A plain mkdir rejects existing paths, including dangling symlinks.
mkdir -- "$dest"
mkdir -- "$dest/src"
cp -- "$templates/Cargo.toml.in" "$dest/Cargo.toml"
cp -- "$templates/Cargo.lock.in" "$dest/Cargo.lock"
cp -- "$templates/README.md.in" "$dest/README.md"
cp -- "$source_file" "$dest/src/$entry"
cp -- "$starter/../LICENSE-APACHE" "$starter/../LICENSE-MIT" "$dest/"
printf '/target/\n' > "$dest/.gitignore"

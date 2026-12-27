# Start a Rust session module

Create a standalone Linux-PAM `cdylib` and test its session rule with
synthetic arguments. Never install or load this module, change PAM
policy or supply credentials.

Use an unprivileged shell on Linux with Git, Rust 1.88.0 or later, Cargo,
a C linker and the Linux-PAM development headers and library (`libpam.so`).
Start at the root of a
[clean, verified GitHub checkout](../docs/choosing-a-revision.md#pin-a-development-commit).
The script creates `../pam-session` beside the checkout and refuses any
existing path. A failed copy can leave a partial directory. Fix the cause
and retry with a fresh path in both `create.sh` and `cd`.

```sh
(
    set -eu
    sh starter/create.sh ../pam-session
    cd ../pam-session
    cargo fetch --locked
    cargo test --lib --locked --offline
    cargo build --locked --offline
)
```

If the fetch fails after project creation, skip `create.sh`. Run
`cd ../pam-session`, retry `cargo fetch --locked`, then run both
offline commands above.

The one-time fetch caches Pamlume from GitHub. Expect `3 passed`. The
tests call `decide` in `../pam-session/src/lib.rs` directly. Opening a
session returns `IGNORE` for no arguments, `SESSION_ERR` for `maintenance`
alone and `SERVICE_ERR` for any other list. Closing always returns `IGNORE`.
Change the rule and its tests together, then repeat the two offline
commands from `../pam-session`.

## Inspect the exports (optional)

With Cargo's default target directory, Python 3.10 or later and GNU
`readelf` at `/usr/bin/readelf`, run this from the Pamlume checkout.

```sh
python3 -B tests/check_exports.py ../pam-session/target/debug/libpam_session_demo.so Session
```

The [static checker](../README.md#checking-module-exports) should match
only `pam_sm_open_session` and `pam_sm_close_session`.

## Update the Git pin

The starter's only Cargo dependency is Pamlume at
[`e2957b9d746d04855aac106c14a64b1ea13499d8`](https://github.com/archledger/pamlume/tree/e2957b9d746d04855aac106c14a64b1ea13499d8)
(MIT or Apache-2.0). Pamlume itself has no Cargo dependencies. This
development commit shares version `0.2.0` with the GPL-3.0-or-later
preview. Both are for synthetic tests only.

To switch commits,
[verify the new revision and license](../docs/choosing-a-revision.md#pin-a-development-commit).
In a copy of your project, replace `rev` in `Cargo.toml` with the full
commit and run `cargo fetch` online without `--locked` to update
`Cargo.lock`. Check that both `?rev=` and `#` record that commit. Repeat
the locked offline checks and keep the manifest and lockfile together.

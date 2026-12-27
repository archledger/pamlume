# Start a Rust module

Choose the default [session starter](#session-starter) for a rule based on
module arguments, the [account and session starter](#account-and-session-starter)
for target and requester names, or the [scripted authentication starter](#scripted-authentication-starter)
for a username request that can resume. Each creates a standalone
Linux-PAM `cdylib` for synthetic tests. Never install or load these modules,
change PAM policy or supply credentials.

Use an unprivileged shell on Linux with Git, Rust 1.88.0 or later, Cargo,
a C linker and the Linux-PAM development headers and library (`libpam.so`).
Start at the root of a
[clean, verified GitHub checkout](../docs/choosing-a-revision.md#pin-a-development-commit).
Use a new destination for each project. The script refuses any existing
path and copies the source, manifest, lockfile and both license texts
into the new directory. A failed copy can leave a partial directory.
Fix the cause and retry with a fresh path in both `create.sh` and `cd`.
In any mode, to create a directory literally named `--identity` or
`--scripted` in the current directory, pass `./--identity` or
`./--scripted` as the destination.

## Session starter

With the [Linux prerequisites above](#start-a-rust-module), pass just the
destination from the verified checkout.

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

## Account and session starter

With the [Linux prerequisites above](#start-a-rust-module), run this from
the verified checkout. Pass `--identity` before the destination. The flag
alone prints usage and exits with status 2 without creating a project.

```sh
(
    set -eu
    sh starter/create.sh --identity ../pam-identity
    cd ../pam-identity
    cargo fetch --locked
    cargo test --lib --locked --offline
    cargo build --locked --offline
)
```

If the fetch fails, run `cd ../pam-identity` from the checkout. Retry
`cargo fetch --locked`, then run the two offline commands above.

Expect `3 passed`. Your `../pam-identity/src/lib.rs` is a copy of the
[tested policy](../tests/identity_policy.rs). Edit your rules and their
tests there. The tests call the decision functions directly with synthetic
values. They never invoke a PAM callback.

Lookup errors take precedence in both rules. When both lookups succeed
and the target is present, the account rule compares target and requester
names as separate byte strings. A target of `suspended` or a requester with the bytes
`b"listed\xff"` yields `PERM_DENIED`. A target of `maintenance` blocks
session opening with `SESSION_ERR`. For an ordinary target, a missing
requester leaves both rules at `IGNORE`, deferring the decision.
Closing always returns `IGNORE`. Neither policy grants access.

## Scripted authentication starter

With the [Linux prerequisites above](#start-a-rust-module), run this from
the verified development checkout containing `--scripted`. The generated
project includes an ordered username fixture for synthetic tests only.
Never install or load the module.

```sh
(
    set -eu
    sh starter/create.sh --scripted ../pam-scripted
    cd ../pam-scripted
    cargo fetch --locked
    cargo test --lib --locked --offline
    cargo build --locked --offline
)
```

If the fetch fails, run `cd ../pam-scripted` from the checkout. Retry
`cargo fetch --locked`, then run the two offline commands above.

Expect `4 passed`. Edit the policy and tests in `../pam-scripted/src/lib.rs`.
Only the test module imports `Script` and `Step`. The pending test checks that
the first call consumes one step and returns `INCOMPLETE`. It explicitly calls
the policy again with the same script and prompt. A returned name or silent
cache miss yields `AUTH_ERR`. Any lookup error, including a raw `INCOMPLETE`
error, yields `SERVICE_ERR`. Credential deletion returns `IGNORE`. Establish,
reinitialize and refresh return `CRED_UNAVAIL`. These tests exercise the
policy directly without starting a PAM transaction.

## Inspect the exports (optional)

After a successful starter build, use Python 3.10 or later and GNU
`readelf` at `/usr/bin/readelf`. From the verified development checkout,
[copy and verify the standalone checker](../README.md#checking-module-exports)
in a fresh `../pam-tools` directory. With Cargo's default target directory, run the
command for your starter from the checkout root.

```sh
(cd ../pam-session && python3 -I -B ../pam-tools/check_exports.py target/debug/libpam_session_demo.so Session)
```

The session starter should export only `pam_sm_open_session` and
`pam_sm_close_session`.

```sh
(cd ../pam-identity && python3 -I -B ../pam-tools/check_exports.py target/debug/libpam_identity_demo.so Account Session)
```

The identity build exports the same two session callbacks plus
`pam_sm_acct_mgmt`.

```sh
(cd ../pam-scripted && python3 -I -B ../pam-tools/check_exports.py target/debug/libpam_scripted_demo.so Authentication)
```

The scripted build exports `pam_sm_authenticate` and `pam_sm_setcred`.
The checker reads the symbol table without loading the module. From the
checkout root, you can also run `tests/check_exports.py` directly with
Python and pass the generated module path and the same groups.

## Update the Git pin

Each project's only Cargo dependency is Pamlume. The session starter pins
[`e2957b9d746d04855aac106c14a64b1ea13499d8`](https://github.com/archledger/pamlume/tree/e2957b9d746d04855aac106c14a64b1ea13499d8)
and the identity starter pins
[`ac3050b7e1f3cfed506d99e37c9b50b4f9445063`](https://github.com/archledger/pamlume/tree/ac3050b7e1f3cfed506d99e37c9b50b4f9445063)
for `requesting_user()`. The scripted starter pins
[`2210031a3df1cee5efe251127fc723f89272492c`](https://github.com/archledger/pamlume/tree/2210031a3df1cee5efe251127fc723f89272492c)
for `test-support`. Pamlume itself has no Cargo dependencies. All three
development commits offer MIT or Apache-2.0 and share version `0.2.0`
with the GPL-3.0-or-later preview. All are for synthetic tests only.

To switch commits,
[verify the new revision and license](../docs/choosing-a-revision.md#pin-a-development-commit).
In a copy of your project, replace `rev` in `Cargo.toml` with the full
commit. In a scripted project, update both the dependency and dev-dependency
to the same revision and keep `test-support` on the dev entry only.
Run `cargo fetch` online without `--locked` to update
`Cargo.lock`. Check that both `?rev=` and `#` record that commit. Repeat
the locked offline checks and keep the manifest and lockfile together.

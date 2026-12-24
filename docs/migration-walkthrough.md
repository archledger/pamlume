# Catch a changed close-session result during a port

Suppose your module checked accounts, opened sessions and inherited
[`PamHooks::sm_close_session` from pam-bindings 0.4.0](https://docs.rs/pam-bindings/0.4.0/src/pam/module.rs.html#255-257).
That method returned `PAM_IGNORE`. Copying the default from
[`PamServiceModule::close_session` in pamsm 0.5.5](https://docs.rs/pamsm/0.5.5/src/pamsm/pam.rs.html#165-167)
would give you `SERVICE_ERR`. Can an export comparison catch the mistake?

## Write down the contract

Use [maintenance.rs](../examples/maintenance.rs) as a stand-in for the
intended behavior. Both builds use this Pamlume checkout. This exercise
neither builds a third-party module nor assumes which symbols it exports.

Pamlume requires all three methods when you register
`export_module!(Maintenance: Account, Session)`. Implement each explicitly
and preserve these `Status` values.

| Pamlume method | PAM entry point | No arguments | Only `maintenance` | Any other argument list |
| --- | --- | --- | --- | --- |
| `Account::check_account` | `pam_sm_acct_mgmt` | `IGNORE` | `PERM_DENIED` | `SERVICE_ERR` |
| `Session::open_session` | `pam_sm_open_session` | `IGNORE` | `SESSION_ERR` | `SERVICE_ERR` |
| `Session::close_session` | `pam_sm_close_session` | `IGNORE` | `IGNORE` | `IGNORE` |

Malformed options include an empty string, non-UTF-8 bytes, an unknown
option and duplicate or extra arguments. Close returns `Status::IGNORE`
even then because this example acquires no session resources. If your
module acquires resources, skipping cleanup could leave them in use.
Stack controls determine the final result.

## Build a port with the wrong default

Start at the root of a clean checkout. The v0.1.0 tag predates both the
maintenance example and the [export checker](../README.md#checking-module-exports).
Use an unprivileged Bash shell on x86-64 glibc Linux with Rust 1.88.0 or
stable, Cargo, a C linker, Linux-PAM development files, GNU coreutils,
GNU sed, Python 3.10+ and GNU readelf at `/usr/bin/readelf` already installed.
Use default Cargo settings and an executable temporary directory outside
the checkout and any Cargo workspace.

Run each block separately in the same Bash session without `set -e`.
Stop on any error except the specific test failure below. Never install
or load these builds. The tests call only the example's policy function
with synthetic arguments.

Build and test the reference first. Copy the crate, including the two
documents embedded by `src/lib.rs`, into a private directory. Change only
the close decision in the copy. Compare the baseline first and the port
second.

```bash
compare_port() {
    cargo build --example maintenance --locked --offline \
        --manifest-path "${scratch:?}/Cargo.toml" --target-dir "$scratch/$1" &&
    python3 -B tests/check_exports.py --compare \
        "$scratch/base/debug/examples/libmaintenance.so" \
        "$scratch/$1/debug/examples/libmaintenance.so"
}

scratch=$(mktemp -d) && (
    set -eu
    cargo build --example maintenance --locked --offline --target-dir "$scratch/base"
    cargo test --example maintenance --locked --offline --target-dir "$scratch/base"
    cp -R Cargo.toml Cargo.lock src examples "$scratch/"
    mkdir "$scratch/docs"
    cp docs/support.md docs/testing.md "$scratch/docs/"
    sed -i '/Operation::CloseSession => return/s/IGNORE/SERVICE_ERR/' \
        "$scratch/examples/maintenance.rs"
    compare_port wrong
)
```

Expect three passing reference tests and exit status 0 from the checker.
It prints `Matched PAM exports` followed by all three names in the table.
That checks names only. If inspection fails, read stderr and check the
build paths and `readelf` before continuing.

## Reproduce the failure

```bash
cargo test --example maintenance --locked --offline \
    --manifest-path "${scratch:?}/Cargo.toml" --target-dir "$scratch/wrong"
```

Expect **three failed tests**. Each close assertion reports
`left: Status(3)` (`SERVICE_ERR`) and `right: Status(25)` (`IGNORE`).
Stop if the tests pass, compilation fails or you see a different failure.

## Restore the close decision

Copy back the reference and use a fresh target directory for the rebuild.

```bash
cp examples/maintenance.rs "${scratch:?}/examples/maintenance.rs" &&
compare_port fixed &&
cargo test --example maintenance --locked --offline \
    --manifest-path "$scratch/Cargo.toml" --target-dir "$scratch/fixed"
```

The same three exports should match again. This time all three tests pass.

## Apply this to your module

Check the defaults in your exact dependency or fork. [Compare the exports](migration.md#compare-the-exports)
of your actual uninstalled builds and investigate every added, missing or
unexpected hook. Check the ABI separately. Test statuses, prompts, cleanup
and fallback behavior, including malformed options. Reserve native stack
checks for disposable offline guests with private policies. If behavior
drifts, [restore the prior source, pin and lockfile](migration.md#upgrade-and-roll-back)
together and repeat the checks against the known-good build.

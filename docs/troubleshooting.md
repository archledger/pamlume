# Troubleshooting a PAM module

Use these checks on an uninstalled Linux `cdylib`.

## Unresolved import after renaming Pamlume

If the [session demo](getting-started.md#create-the-consumer) reports
`E0432` (unresolved import `pamlume`) after a Cargo rename, use the new
dependency key in Rust.

In `Cargo.toml`, edit the existing `[dependencies]` entry. Change the key
from `pamlume` to `renamed` and add `package = "pamlume"` inside the braces.
Keep the GitHub URL and exact `rev`. No second dependency is needed.

In `src/lib.rs`, replace the Pamlume import with this line.

```rust
use renamed::{export_module, Arguments, Context, Session, SessionFlags, Status};
```

Leave `export_module!(Maintenance: Session);` unchanged, with `Session`
unqualified. [Build and check the exports offline](getting-started.md#build-inspect-and-test-offline).

## Borrowed data escapes the callback

If `rustc` reports `E0521`, check whether you're passing `ctx`, `args` or
an argument string to code that requires `'static`. Keep the `Context`,
`Arguments` and borrowed strings inside the callback. You receive
`Arguments` by value, but it borrows the strings.
`args.as_slice().first().copied()` copies only the `&CStr` reference
without extending its lifetime.

If you need the result later, call `maintenance_requested(&args)` in the
callback and keep the owned `bool`. It is true only when `maintenance` is
the sole argument.

```rust
pub fn maintenance_requested(args: &pamlume::Arguments<'_>) -> bool {
    args.as_slice() == [c"maintenance"]
}
```

The [registration tests](../tests/test_registration.py) check that a
function requiring `T: 'static` accepts this `bool` and rejects all three
borrowed inputs in Rust editions 2021 and 2024. They run `rustc` without
linking or loading a module. From the root of a current Pamlume checkout,
use Python 3.10 or later and `rustc` 1.88.0 or later on `PATH`.

```sh
python3 -B -m unittest discover -s tests -p 'test_registration.py'
```

## Borrowed data escapes a reader closure

If `E0521` points to an assignment inside a token, password or reply
reader, check what you're saving in an outer variable. The view and its
byte slice are valid only for that reader call, even if the variable
stays inside the PAM callback.

For example, `saved = Some(view.expose_bytes())` saves a borrowed slice.
Run the check inside the reader and save only its owned, nonsensitive
outcome. The borrow checker allows byte copies, so take care to keep
secret bytes out of logs and saved results. See
`test_reader_borrows_cannot_escape` in the [registration tests](../tests/test_registration.py).

## A reader tries to borrow the same context again

If `rustc` reports `E0500` or `E0501`, check for a call like
`ctx.service()` inside a token, password or reply reader. The reader
call needs exclusive access to that `Context`. Call `ctx.service()`
after the reader returns. The [password example](../examples/password.rs)
handles the result of `ctx.password()` with `let`-`else` because the
callback returns `Status`. Finish all calls on the returned `PasswordAccess`
first: it keeps the exclusive borrow until its last use.

## A password reader gets the wrong view type

If `E0308` names both password types, check the type your helper or
local variable expects. Match it to the method that calls the reader.

- `with_cached_old` and `acquire_old` pass `OldPassword`.
- `with_cached_new` and `acquire_new` pass `NewPassword`.

Rust checks the view type at compile time. Check the
[password changes table](../README.md#password-changes) separately
to see which methods the current phase permits.

## A reader view fails a trait bound

If `rustc` reports `E0277`, look for a trait your helper requires
when formatting, copying or sharing a value across threads. The
[registration tests](../tests/test_registration.py) check each bound
separately.

- `AuthToken`, `OldPassword`, `NewPassword` and `Reply` lack `Clone`,
  `Copy`, `Debug`, `Display`, `Send` and `Sync`.
- The `Replies` batch also lacks `Send` and `Sync`.
- The callback's `Context` lacks `Clone`, `Send` and `Sync`.

Keep the view on the callback thread. Perform the check inside the
reader and return only an owned, nonsensitive result. Never print or
retain the [exposed bytes](../README.md#current-authentication-token).
Their presence or length alone cannot verify identity.

## A name or symbol is already defined

- If `E0428` names a `pam_sm_*` function, check `export_module!` for
  repeated groups. Listing `Account` twice defines `pam_sm_acct_mgmt`
  twice. Keep just one `Account`.
- If the build reports a duplicate `pamlume_module_registration` symbol,
  look for a second `export_module!` call, including in nested Rust modules.
  Even calls with no groups in common define the same marker. Combine
  the groups in one call per `cdylib`.
- If a duplicate symbol remains with just one call, check Rust code and
  linked native objects and libraries. Remove or rename any other
  definition of the marker or a selected `pam_sm_*` hook.

The [maintenance example](../examples/maintenance.rs) implements both
`Account` and `Session` on one type.

```rust
export_module!(Maintenance: Account, Session);
```

If Rust cannot find your type in a module named
`pamlume_module_registration`, qualify its path in the macro. Use
`crate::pamlume_module_registration::Maintenance` for a module at the
crate root or prefix the path with `self::` for a local module.

## `cargo check` passes but the build fails or produces no `.so`

`cargo check` skips code generation and can miss duplicate symbols.
In your module's `Cargo.toml`, set `crate-type = ["cdylib"]` under
`[lib]`. Run `cargo build --lib` in that package. From a workspace
root, use `-p` with the module's package name.

If the linker cannot find `-lpam`, check that the target's Linux-PAM
development files provide `libpam.so` on the linker search path.
The runtime file `libpam.so.0` alone won't satisfy `-lpam`.

## Check the maintenance example offline

If Cargo reports `` no example target named `maintenance` ``, check
which package you're testing. The generated session starter depends on
Pamlume, but it's a separate package with no examples. Pamlume v0.1.0
predates both the example and the export checker.

Change to the root of a current Pamlume checkout containing
`examples/maintenance.rs`. Run
`cargo test --example maintenance --locked --offline` to
[check all three tests](multi-group-testing.md#check-all-three-tests).

To build the example as a shared library (`cdylib`) and check its
exports, use Cargo's default target and output directory.
You need Rust 1.88.0 or later, Cargo, a C linker, Linux-PAM development
files, Python 3.10 or later and GNU `readelf` at `/usr/bin/readelf`.
Never install or load the example.

```sh
cargo build --example maintenance --locked --offline &&
  python3 -B tests/check_exports.py target/debug/examples/libmaintenance.so Account Session
```

Expect `Matched PAM exports` with `pam_sm_acct_mgmt`, `pam_sm_open_session`
and `pam_sm_close_session`. A match does not verify callback signatures
or behavior.

## Missing file or unexpected exports

A failed build can leave an old `.so` behind. Inspect only after a
successful build. If the path is unclear, repeat the same build with
`--message-format=json`. In the module target's `compiler-artifact`
message, use the `.so` path in `filenames`. This accounts for the
workspace, profile, target, output directory and library name.

From the Pamlume checkout, pass that path to the
[export checker](../README.md#checking-module-exports). Give each group
in `export_module!` once as a separate argument. Passing just `Session`
for maintenance leaves `pam_sm_acct_mgmt` out of the expected list.
[Reproduce and fix this mismatch](multi-group-testing.md#find-a-missing-group-in-the-export-check)
without changing the module.

## Inspect a module error's cause

On a [development pin with error support](compatibility.md#module-error-traits-on-development-pins),
`Display` describes the operation that failed. For `EnvError::Native`
and the `Access` variants of `TokenError`, `PasswordError` and
`ConversationError`, `source()` borrows the underlying `pamlume::Error`.
The other variants have no source. This example formats both layers of a
synthetic error once each.

```rust
use pamlume::{EnvError, Error};
use std::error::Error as _;

fn main() {
    let err = EnvError::Native(Error::UnknownStatus(-42));
    let cause = err.source().expect("Native wraps a module error");
    println!("{err}: {cause}");
}
```

`Error::Pam` and `Error::UnknownStatus` display the signed numeric status.
Message wording can change. Match on the typed variants when deciding which
`Status` your callback should return.

# Build a session module with Pamlume v0.1.0

This exercise builds a shared library, inspects its two PAM entry points
and tests a decision with synthetic arguments. It never installs or loads
the module. Do not change PAM policy or use credentials.

To try two prompts or replay the preview, [choose a revision](choosing-a-revision.md)
before creating the project.

This exercise pins [v0.1.0 under GPL-3.0-or-later](https://github.com/archledger/pamlume/blob/v0.1.0/COPYING).
For MIT or Apache-2.0, [choose a development commit](choosing-a-revision.md#pin-a-development-commit).
Pamlume is distributed only through GitHub. Pin the exact Git commit and keep
`publish = false` in this example project.

Use an unprivileged shell in a prepared x86-64 glibc Linux guest. You need
Bash, Git, GnuPG, rustup with Rust 1.88.0 (the minimum), Cargo, a C linker,
the system C runtime, Linux-PAM development files including the libpam
linker library, GNU readelf, awk, sort and diff. Check the
[support table](support.md#v010) before choosing a build. Use default
Cargo settings, without target overrides or an enclosing workspace.

## Verify and prepare once

On a connected preparation machine with an independently trusted release
key, fetch the annotated tag into a fresh directory. Compare the signing
fingerprint with your trusted copy. Stop if verification, the signer or
the commit differs. A valid signature from an unknown key is insufficient.

```bash
set -eu
git clone --no-checkout --branch v0.1.0 https://github.com/archledger/pamlume release-check
git -C release-check verify-tag v0.1.0
test "$(git -C release-check rev-parse 'v0.1.0^{commit}')" = 8982f74df8257ec09bfb69dad43fed0da1899627
```

For an offline exercise, the preparer first creates the files below in
a scratch project and runs `cargo +1.88.0 fetch` there once. This creates
a lockfile and caches the Git source. Prepare the guest with the same
tools and a copy of this clean Cargo Git cache (`$CARGO_HOME/git`, by
default `~/.cargo/git`). Keep credentials and configuration out of it.
The reader starts in a separate empty directory with that cache.

## Create the consumer

Save this complete manifest as `Cargo.toml`. The Git revision is the
release commit, independent of any local Pamlume checkout.

```toml
[package]
name = "session_demo"
version = "0.1.0"
edition = "2021"
rust-version = "1.88"
publish = false

[lib]
crate-type = ["cdylib"]

[dependencies]
pamlume = { git = "https://github.com/archledger/pamlume", rev = "8982f74df8257ec09bfb69dad43fed0da1899627" }
```

Run `mkdir src` and save this as `src/lib.rs`. With exactly one
`maintenance` argument, the opening callback reports a session error.
Otherwise it defers. The closing callback always defers. PAM stack
controls determine the final outcome.

```rust
use pamlume::{export_module, Arguments, Context, Session, SessionFlags, Status};
use std::ffi::CStr;

struct Maintenance;

fn opening(args: &[&CStr]) -> Status {
    if args == [c"maintenance"] {
        Status::SESSION_ERR
    } else {
        Status::IGNORE
    }
}

impl Session for Maintenance {
    fn open_session(_: &mut Context<'_>, _: SessionFlags, args: Arguments<'_>) -> Status {
        opening(args.as_slice())
    }

    fn close_session(_: &mut Context<'_>, _: SessionFlags, _: Arguments<'_>) -> Status {
        Status::IGNORE
    }
}

export_module!(Maintenance: Session);

#[test]
fn synthetic_opening() {
    assert_eq!(opening(&[c"maintenance"]), Status::SESSION_ERR);
    assert_eq!(opening(&[]), Status::IGNORE);
    assert_eq!(opening(&[c"\xff"]), Status::IGNORE);
}
```

## Build, inspect and test offline

Run these commands from the directory containing `Cargo.toml`. The first
command after shell setup creates `Cargo.lock` from the primed cache.
Keep it with your manifest. For repeat builds skip lockfile generation
and retain `--locked --offline`.

```bash
set -euo pipefail
cargo +1.88.0 generate-lockfile --offline
cargo +1.88.0 build --release --locked --offline
readelf --wide --dyn-syms target/release/libsession_demo.so |
    awk '$7 != "UND" && $8 ~ /^pam_sm_/ { print $4, $5, $6, $8 }' |
    LC_ALL=C sort > actual.txt
printf '%s\n' 'FUNC GLOBAL DEFAULT pam_sm_close_session' 'FUNC GLOBAL DEFAULT pam_sm_open_session' |
    diff -u - actual.txt
cargo +1.88.0 test --lib --locked --offline
```

Expect an empty diff and one passing test named `synthetic_opening`.
The test runs ordinary Rust code in a test executable. It does not call
PAM or prove that the module works in a stack. Reserve native trials for
disposable offline VMs with private policies. See [migration](migration.md)
for upgrades and rollback.

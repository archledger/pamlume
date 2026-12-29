# Replay the v0.2.0 preview with a session module

Build the same module twice and add a scripted policy test to the second
copy. This historical exercise uses the earlier snapshot at `c61a908`.
Both manifests say `0.1.0`, so identify Pamlume by the full GitHub
revision. For the tagged v0.2.0 preview, see the [module API freeze](compatibility.md)
and [upgrade steps](migration.md#upgrade-and-roll-back). To try two prompts,
use the [fixed 0.2.0-rc.1 example](choosing-a-revision.md#try-the-candidate).

| Pin | What you can try |
| --- | --- |
| v0.1.0 (`8982f74`) | All four service groups, including the password callback and phase flags. The [session exercise](getting-started.md) works on both pins. |
| Preview (`c61a908`) | Adds `UserSource`, `DisplaySink`, the test script, single prompts, bounded text conversations and phase-specific password access. The [session, account, authentication and password examples](https://github.com/archledger/pamlume/tree/c61a908a2d69adceeb275abcc4bc48938f0ad92e/examples) ship in this snapshot. The password example needs the new `Context::password`. |

Leave the preview's optional [synthetic client](client-consumer.md) off.
Neither pin provides a general login client, binary conversations or
environment enumeration. [Support evidence](support.md) applies only to
the listed builds and operations. Never install or load these modules,
change PAM policy or supply credentials.

## Verify both pins online

Start in an empty directory outside any workspace. Use the unprivileged
[Getting started](getting-started.md) environment plus sed and grep.
Install both Rust 1.88.0 and stable in the guest before disconnecting.
Use an isolated keyring and check each signing fingerprint against the
independently trusted signer for that pin. Stop on any mismatch or failed
command.

```bash
set -euo pipefail
url=https://github.com/archledger/pamlume
release=8982f74df8257ec09bfb69dad43fed0da1899627
preview=c61a908a2d69adceeb275abcc4bc48938f0ad92e
git clone --no-checkout "$url" source
git -C source verify-tag refs/tags/v0.1.0
test "$(git -C source rev-parse 'refs/tags/v0.1.0^{commit}')" = "$release"
git -C source verify-commit "$preview"
test "$(git -C source rev-parse --verify "$preview^{commit}")" = "$preview"
```

## Prepare the two consumers and cache

In the same shell, extract the manifest and session source from the
snapshot's v0.1.0 guide. Change only the dependency revision in the
second copy. Take the [downstream test](testing.md) and its helper from
that exact snapshot too. Later examples may differ.

```bash
block() {
    git -C source show "$preview:docs/$1.md" |
        awk -v kind="$2" '/^```/ { show = ($0 == "```" kind); next } show'
}
mkdir baseline preview cache
export CARGO_HOME="$PWD/cache"
mkdir -p baseline/src preview/tests/support
block getting-started toml > baseline/Cargo.toml
block getting-started rust > baseline/src/lib.rs
cargo +1.88.0 fetch --manifest-path baseline/Cargo.toml
cp -R baseline/src baseline/Cargo.lock preview/
sed "s/$release/$preview/" baseline/Cargo.toml > preview/Cargo.toml
block testing rust,test_harness > preview/tests/downstream.rs
git -C source show "$preview:tests/support/script.rs" > preview/tests/support/script.rs
cargo +1.88.0 fetch --manifest-path preview/Cargo.toml
grep -Fx "source = \"git+$url?rev=$release#$release\"" baseline/Cargo.lock
grep -Fx "source = \"git+$url?rev=$preview#$preview\"" preview/Cargo.lock
```

Review both lockfiles. Only Pamlume's Git source should change. Keep each
lockfile with its manifest and source. Take `baseline/`, `preview/` and the
clean `cache/git/` directory to the offline guest in the same layout. Leave
credentials and configuration behind.

## Check the exports and tests offline

From the parent of both copies, run the checks with Rust 1.88.0. Repeat
with `T=stable` to compare toolchains. Keep both lockfiles unchanged.

```bash
set -euo pipefail
export CARGO_HOME="$PWD/cache"
T=1.88.0
check_session() (
    cd "$1"
    cargo +"$T" build --release --locked --offline
    readelf --wide --dyn-syms "${CARGO_TARGET_DIR:-target}/release/libsession_demo.so" |
        awk '$7 != "UND" && $8 ~ /^pam_sm_/ { print $4, $5, $6, $8 }' |
        LC_ALL=C sort > actual.txt
    printf '%s\n' 'FUNC GLOBAL DEFAULT pam_sm_close_session' 'FUNC GLOBAL DEFAULT pam_sm_open_session' |
        diff -u - actual.txt
    cargo +"$T" test --lib --locked --offline
)
check_session baseline
check_session preview
cargo +"$T" test --manifest-path preview/Cargo.toml --test downstream --locked --offline
```

Expect two empty diffs and a passing `synthetic_opening` on each pin.
Only the preview runs `pending_input_requires_explicit_resumption`. It
checks a separate decision with scripted input and display outcomes.
These tests never start a PAM transaction or establish stack behavior.

## Return to v0.1.0

Run `check_session baseline` again in the same shell and resume work in
`baseline/`. That copy retains the original source, manifest and lockfile
together, without the preview-only tests. Keep the preview copy intact
for comparison. For an existing project, preserve its own known-good
revision and cache before trying the [migration](migration.md#upgrade-and-roll-back).

## Optional compatibility check

Bring [compatibility.rs](../tests/compatibility.rs) from this guide's
revision to the offline guest alongside `baseline/` and `preview/`.
Neither dependency pin contains the test. From that directory, use a
fresh copy of each consumer for each Rust edition.

```bash
set -euo pipefail
export CARGO_HOME="$PWD/cache"
for pin in baseline preview; do
    for edition in 2021 2024; do
        copy="$pin-$edition"
        mkdir "$copy" "$copy/tests"
        cp -R "$pin/src" "$pin/Cargo.lock" "$copy/"
        sed "s/^edition = \"2021\"$/edition = \"$edition\"/" "$pin/Cargo.toml" > "$copy/Cargo.toml"
        cp compatibility.rs "$copy/tests/"
        for T in 1.88.0 stable; do
            cargo +"$T" test --manifest-path "$copy/Cargo.toml" --test compatibility --locked --offline
        done
    done
done
```

Expect three passing tests per run. The consumer registers all four
service groups and calls its extension as `NamePrompt::prompt(ctx)` so the
preview's `Context::prompt` cannot shadow it. Only synthetic user, notice
and token outcomes reach the tests. No exported callback runs.

## Test prompt and password decisions

The [prompt and password consumer](../tests/prompt_password.rs) comes
from this guide's revision. It builds against `c61a908` and requires
`Context::prompt` and `Context::password`, both absent from v0.1.0.
Neither dependency pin includes this test. The preparation script
extracts the earlier `docs/testing.md` from `c61a908` for the downstream test.

From the root of the Pamlume checkout containing this guide, run
`cargo test --locked --offline --test prompt_password`. Expect six
passing [policy tests](testing.md#test-prompt-and-password-decisions)
including a pending label request replayed with synthetic reply bytes.
No PAM callback runs.

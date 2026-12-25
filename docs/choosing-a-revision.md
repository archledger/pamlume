# Choose a Pamlume revision

**0.2.0 is unreleased and untagged.** The proposed second candidate
awaits [nomination of an exact commit](releasing.md#compare-the-public-interface).
If you already use v0.1.0, [review the upgrade steps](migration.md#upgrade-and-roll-back).

- **Write a session rule.** Start with the [session demo](getting-started.md).
  It builds against the release and rollback point, [v0.1.0](https://github.com/archledger/pamlume/tree/8982f74df8257ec09bfb69dad43fed0da1899627)
  (`8982f74df8257ec09bfb69dad43fed0da1899627`). The guide came after the tag.
- **Try two prompts in one conversation.** Use the
  [fixed 0.2.0-rc.1 example](#try-the-candidate).
  The release predates `Context::converse`.
- **Replay the earlier comparison.** Follow the [historical walkthrough](preview.md)
  with its original [preview](https://github.com/archledger/pamlume/tree/c61a908a2d69adceeb275abcc4bc48938f0ad92e)
  (`c61a908a2d69adceeb275abcc4bc48938f0ad92e`). Its manifest also says
  `0.1.0`. It has `Context::converse` but predates the two-prompt test.

## Try the candidate

The [candidate comparison](releasing.md#compare-the-public-interface)
uses `17791b2` for the first candidate. This exercise uses a later
[untagged snapshot at `b882576`](https://github.com/archledger/pamlume/tree/b88257669f782d52f97d2a53c8bbd4aab9f129ac).
Both say `0.2.0-rc.1`. Keep the example's full GitHub revision even if
`main` moves. Use only synthetic inputs. Never install or load a module,
change PAM policy or supply credentials.

### Prepare online

Use the [session demo prerequisites](getting-started.md) including Rust
1.88.0 and the Linux-PAM development library. Start in an empty directory
outside any workspace. Keep your working v0.1.0 demo and cache separate.

GitHub signed `b882576` with its
[`web-flow` key](https://docs.github.com/en/authentication/managing-commit-signature-verification/about-commit-signature-verification).
The v0.1.0 tag has a different signer. Export `GNUPGHOME` pointing to a new,
private GnuPG directory for this shell and import GitHub's public key there.

```bash
set -eu
pin=b88257669f782d52f97d2a53c8bbd4aab9f129ac
git clone --no-checkout https://github.com/archledger/pamlume source
git -C source verify-commit "$pin"
```

Compare the signing fingerprint and full commit with the independently
trusted fingerprint and reviewed revision. Stop on any mismatch or failed
command. Continue in the same shell.

```bash
git -C source checkout --detach "$pin"
test "$(git -C source rev-parse HEAD)" = "$pin"
```

Confirm that `source/Cargo.toml` and `source/Cargo.lock` both name Pamlume
`0.2.0-rc.1`. For just the two prompts, [skip to the offline test](#test-the-two-prompts-offline).

### Optional scripted consumer

To test a separate project against the same pin, run
`mkdir -p demo/src demo/tests/support cache` beside `source/`. Take all
four files from the verified checkout.

1. Copy the manifest and Rust blocks from
   [docs/getting-started.md](https://github.com/archledger/pamlume/blob/b88257669f782d52f97d2a53c8bbd4aab9f129ac/docs/getting-started.md#create-the-consumer)
   into `demo/Cargo.toml` and `demo/src/lib.rs`. Change only Pamlume's
   `rev` to `b88257669f782d52f97d2a53c8bbd4aab9f129ac`.
2. Save the first Rust block from
   [docs/testing.md](https://github.com/archledger/pamlume/blob/b88257669f782d52f97d2a53c8bbd4aab9f129ac/docs/testing.md)
   as `demo/tests/downstream.rs`. Copy
   [tests/support/script.rs](https://github.com/archledger/pamlume/blob/b88257669f782d52f97d2a53c8bbd4aab9f129ac/tests/support/script.rs)
   to `demo/tests/support/script.rs`.

From the parent directory, fetch into the empty cache.

```bash
CARGO_HOME="$PWD/cache" cargo +1.88.0 fetch --manifest-path demo/Cargo.toml
```

Check the Pamlume entry in the new `demo/Cargo.lock` for `0.2.0-rc.1`,
`https://github.com/archledger/pamlume` and the full pin after both
`?rev=` and `#`. Keep each project's own lockfile.

### Test the two prompts offline

Bring the verified `source/` files to the offline guest. If you prepared
the consumer, bring `demo/` and the clean `cache/git/` alongside them.
Leave credentials and configuration behind. Run the test from the parent
directory.

```bash
(cd source && cargo +1.88.0 test --locked --offline --test batch_conversation)
```

Expect five passing tests and no interactive prompts. The
[two-prompt example](https://github.com/archledger/pamlume/blob/b88257669f782d52f97d2a53c8bbd4aab9f129ac/tests/batch_conversation.rs)
requests visible input for a label and hidden input for a code. The tests
check positions and policy without calling PAM. Even two nonempty replies
yield `CRED_INSUFFICIENT`.

### Test the optional consumer offline

Use the consumer's cache and lockfile from the same parent directory.

```bash
(
    set -eu
    export CARGO_HOME="$PWD/cache"
    cd demo
    cargo +1.88.0 test --locked --offline --lib
    cargo +1.88.0 test --locked --offline --test downstream
)
```

Expect one pass each for `synthetic_opening` and
`pending_input_requires_explicit_resumption`. The second test scripts
user and display outcomes independently of the two-prompt form.

### Return to v0.1.0

Switch back to the saved release project and its Cargo cache. Restore
source, manifest, lockfile and any matching test helpers together.
Leave the example's downstream test and helper in `demo/`. Repeat the
[release checks](getting-started.md#build-inspect-and-test-offline) with
the saved lockfile, skipping lockfile generation.

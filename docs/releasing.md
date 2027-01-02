# Release checks and rollback

Pamlume uses exact GitHub commits, with `publish = false`. This procedure
does not authorize a release, consumer change, installation or device trial.
Keep the [support table](support.md) scoped to the recorded builds.

The [v0.2.0 developer preview](https://github.com/archledger/pamlume/releases/tag/v0.2.0)
is for synthetic tests only. Preserve its tag and the v0.1.0 rollback
point. Keep F5 paused until the owner nominates another exact reviewed
GitHub commit. A branch, merge or version label cannot nominate a candidate.
Each new nomination requires fresh checks and evidence. Use the
[F5 decision table](#when-to-rerun-f5) to assess other changes.

## Freeze the inputs

Use a trusted, clean, full-history Pamlume checkout at the exact candidate
commit. Keep the Git configuration, index and files static. Include untracked files in the cleanliness check.
Inspect ignored inputs separately. Record the repository, branch, version, commit, tree,
lockfile hash and signer. From that checkout, with an isolated keyring
containing independently trusted public keys, check the candidate and the
v0.1.0 rollback point. Compare **both** signing fingerprints with the
authorized fingerprints before using either revision.

```sh
set -eu
git verify-commit HEAD
git rev-parse HEAD 'HEAD^{tree}'
git verify-tag refs/tags/v0.1.0
test "$(git rev-parse refs/tags/v0.1.0)" = 328fc71c3bdbb8dadd44b8d6baba80874e6f175b
test "$(git rev-parse 'refs/tags/v0.1.0^{commit}')" = 8982f74df8257ec09bfb69dad43fed0da1899627
```

For each candidate, match the full HEAD commit to the independently
reviewed GitHub revision in the [comparison](#compare-the-public-interface).
Require the exact commit the owner nominated for that candidate.
Check that `Cargo.toml` and the sole package
in `Cargo.lock` both name `pamlume` at the expected version. Run
`cargo +1.88.0 metadata --format-version 1 --locked --offline --all-features`
and confirm a single local package at that version with no dependencies.

Keep the original [session demo](getting-started.md) and lock for rollback.
In a fresh copy per candidate, change only Pamlume's `rev` to the full
verified commit. Run `cargo +1.88.0 fetch` on the preparation machine.
Check the Pamlume entry in the consumer lock for the expected version
and source `git+https://github.com/archledger/pamlume?rev=<commit>#<commit>`,
with that same full commit in both places. Stop on any mismatch.
Use this lock without regenerating it for the demo's locked offline
build, export check and test.

Preserve the signed tag, Git history, toolchains, verified guest inputs,
consumer source, manifests, locks, clean source caches and signed installed
packages with independent backups. Keep sanitized evidence outside Git.
Record image and file hashes, exact tools, commands, exit codes, counts,
failures, reviewers and exclusions. Freeze the inputs for each nominated
candidate. Stop on stale, missing or mixed evidence.

## Compare the public interface

Compare each candidate with the [frozen default module API](compatibility.md).
These were the three inputs for the v0.2.0 developer preview.

| Input | Cargo version | GitHub commit |
| --- | --- | --- |
| Stable release and rollback point, v0.1.0 | `0.1.0` | `8982f74df8257ec09bfb69dad43fed0da1899627` |
| First candidate, untagged | `0.2.0-rc.1` | `17791b26f0eee8dd5fbad4bd9e1fdbe18c909d79` |
| Second candidate, v0.2.0 developer preview | `0.2.0` | `980f2d0354d0a08b9a28063fa705fd0a08d98067` |

The first candidate and its branch commit
`f0ef28adbb2f0ef6df8bb2629a33af71af001366` share tree
`56f9ed3bff02fff1072996c00e20547903e8c571`. Count them once and keep
each commit's evidence separate. Exclude the earlier `0.1.0` snapshots, including the
[two-pin exercise](preview.md), and the later
[two-prompt example](choosing-a-revision.md#try-the-candidate) from the
candidate count.

Compare v0.1.0 and two consecutive candidates using the same compiler,
target and features. Save rustdoc declarations, methods, variants, trait
implementations and macro expansion checks. Compare default builds first.
Check the optional client separately between candidates that include it.

- The default interface retains the four service traits, six callback
  signatures, flags, statuses, errors, arguments and `export_module!`.
  Recheck generated exports and ABI, including the new type assertions.
  Keep using the macro instead of its hidden `__private` helpers.
- `UserSource` and `DisplaySink` delegate to existing `Context` operations.
  New `Context::prompt` and `converse` use `Echo`, `PromptOutcome`, `Reply`,
  `Message`, `Replies` and `ConversationError`. Check [reply ownership](ownership.md).
  A batch needs null display replies even where the legacy `info` and
  `error` helpers accept strings. Recheck allocation and cleanup obligations.
- `Context::password` adds `PasswordAccess`, `OldPassword`, `NewPassword`
  and `PasswordError`. Respect the [phase limits](../README.md#password-changes).
  Existing token methods remain authentication-only. The optional
  [client module](client-consumer.md) is absent from v0.1.0.

[Cargo's compatibility rules](https://doc.rust-lang.org/cargo/reference/semver.html)
treat new inherent methods as potentially breaking. They can shadow
extension methods. New names can conflict with glob imports. Use explicit
imports and fully qualified trait calls. Check changed bounds, lifetimes,
unsafe preconditions and behavior even when signatures match. Record every
break, replacement, version decision and migration. Keep pre-1.0 pins exact.
An additive inventory alone cannot establish compatibility.

## Choose the Irlume reference for F5

Use [Irlume v0.22.0](https://github.com/archledger/irlume/releases/tag/v0.22.0)
for future gate 3 comparisons only after independent approval and merge
of this reference change. Until then, v0.20.0 remains the approved reference.
The signed annotated v0.22.0 tag object
`5c83e70f8ed82073218281189f8aa7026dd83cab` peels to commit
`6823ad6f592fd8a5943d6059cd331297e8ce151f`. New releases never advance
the reference automatically. Keep F5 paused until the owner nominates
an exact Pamlume commit for release.

Irlume v0.22.0 retains the supported Pamlume v0.1.0 pin in its
[manifest](https://github.com/archledger/irlume/blob/6823ad6f592fd8a5943d6059cd331297e8ce151f/Cargo.toml)
and [lockfile](https://github.com/archledger/irlume/blob/6823ad6f592fd8a5943d6059cd331297e8ce151f/Cargo.lock).
It includes the [Debian size correction](https://github.com/archledger/irlume/pull/1747).
The published `irlume_0.22.0_amd64.deb` (SHA-256
`e70706a99b5beed68a6e62c3d01c890b1b31470ca9931e4e7793726c857cbcb4`)
declares `Installed-Size: 426593`.
Recomputing the estimate from 52 regular files, two symlinks and 36
directories gives the same KiB total. This checks only the published
standard package. **Gate 3 remains open.**

The [changes since v0.20.0](https://github.com/archledger/irlume/compare/df2620910a6e6af53a21627cce1b230d5379c835...6823ad6f592fd8a5943d6059cd331297e8ce151f)
affect both PAM modules. The wrapper changes wait deadlines, low-light
prompts and session handling. The view module adds diagnostics for failures
detaching the private PAM view. Both crates keep their direct dependencies.
`irlume-auth` and `irlume-vision` now depend directly on `subtle`. The
workspace enables `zeroize` on several dependencies and updates `libc`
and `x509-cert` in the lockfile.
Debian packaging now selects an explicit Cargo target, sets file modes
and changes service hooks. Freeze the test inventory from the tagged source.

Preserve both failed strict audits and the hold against
[Irlume v0.20.0](https://github.com/archledger/irlume/releases/tag/v0.20.0),
tag object `74849bbf6fb92b27d1274729856203b59b7063cd` and peeled commit
`df2620910a6e6af53a21627cce1b230d5379c835`. Its
[nFPM 2.47.0](https://github.com/goreleaser/nfpm/blob/v2.47.0/deb/deb.go)
recipe rounded the combined regular-file bytes down to KiB. Both pins
understated the absolute package estimates. Keep those decisions tied
to the original inputs. Never substitute patched packages or later results.

Preserve the original gate 3 failure and hold against signed
[Irlume v0.19.0](https://github.com/archledger/irlume/tree/91e5346396db82354e63d35207b537bc5b234a45),
tag object `514dcde467e40db5ace53bb8c5761e8a357b0f0f` and peeled commit
`91e5346396db82354e63d35207b537bc5b234a45`. Keep comparisons at the
[#1654 merge](https://github.com/archledger/irlume/commit/8e45bec6959d8471d886bae5c2373fce67b9107d)
or other exact snapshots separate. These supplemental results cannot
satisfy gate 3. No later comparison clears a v0.19.0 failure.

At the next nomination, repeat the full [gate 3 comparison and rollback](#apply-the-six-gates).
Use the tagged fixtures, which include [Irlume #1654](https://github.com/archledger/irlume/pull/1654).
Retest the earlier failures and the new wrapper cases on both pins
with each compiler under matching conditions.

- Run the paired BRIO hot-reopen test in the workspace and in isolation.
  The fixture now holds the first synthetic IR frame until RGB starts its
  trailing drain. Check that both probe rings clear.
- Run TUI mouse parity and the key sweep separately and together. Check
  the buffered mouse disable and enable bytes, match the exact test
  inventory and reject control sequences in result lines.
- Rerun the token-lock suite. Verify that Irlume refuses `disable` after
  token publication and leaves the PAM stack unchanged. The new simulated
  `systemctl` timings are diagnostic only.
- Exercise synthetic lockouts directly through PAM and compare return codes.
- Run the tagged `pamwrap` tests for slow replies, soft-lighting prompts,
  remote sessions and nested attempts. Check that the view module reports
  each detach failure and stays quiet on success.

Use the [v0.22.0 offline builder](https://github.com/archledger/irlume/blob/6823ad6f592fd8a5943d6059cd331297e8ce151f/packaging/debian/build-deb.sh)
on Debian 12 amd64 with Rust 1.88.0. It requires the signed
[v0.21.0](https://github.com/archledger/irlume/releases/tag/v0.21.0)
donor `irlume_0.21.0_amd64.deb` (SHA-256
`78de47a17a419e90ab8d92f7f33247e94e7bf682b49fc9a798ea0ad08f0372bb`).
Use it only for runtime files and model weights. The donor still understates
its own `Installed-Size`; never copy that field into a new package.
Verify all seven model hashes, including the quantized `models-v2` weight
for `liveness_vit.onnx`.
The [donor update to v0.22.0](https://github.com/archledger/irlume/pull/1795)
landed after the tag.

For each pin, build fresh standard and LiteRT-capable packages and the
matching private add-on. Check runtime digests and file modes. Verify that
the add-on records the SHA-256 of the final capable archive after size
correction. Recompute `Installed-Size` for all six archives and repeat the
strict comparison, crossed-pair checks and rollback under the
[gate 3 rules](#decide-gate-3).

To change the reference, open a Pamlume GitHub pull request updating this
section with the next proposed Irlume release, its signed annotated tag
object ID and full peeled commit. Explain why it represents the supported
consumer. Review changes to the wrapper, dependencies, tests and packaging.
Describe how to retest each outstanding failure. Require independent
approval and merge before qualifying against the new reference. The
decision applies only to future comparisons. Production migration still
requires gate 6.

Verify the approved release tag and its commit against independently
trusted signing fingerprints. For supplemental runs, verify the exact
signed commit. Record the object IDs and signers, tree, manifest hash
and lockfile hash. Confirm that the manifest and lock both pin the
verified Pamlume v0.1.0 GitHub commit above.
Freeze these inputs before testing and stop on any mismatch.

## When to rerun F5

| Change | Required action |
| --- | --- |
| Ordinary merge to `main` in either project | Run normal CI and checks for the risks introduced. A merge alone requires no full F5 rerun and extends no qualification claim. The Irlume reference stays frozen. |
| New Pamlume commit nominated for release, including a docs-only change or a squash with the same tree | Repeat all candidate checks for that commit, including the paired gate 3 comparison, rollback and independent review. Produce fresh receipts for each scope. Never relabel earlier evidence. |
| Newly approved Irlume reference | At the next Pamlume release nomination, run a fresh gate 3 comparison and rollback. Retest the failures recorded against the earlier reference. |
| Same candidate and approved Irlume reference | Reuse a complete paired result only for its original scope after the independent checks below. |
| Changed qualification inputs, including dependencies, locks, fixtures, packages, integration, environment or target | Reopen each affected claim and rerun its checks. If the consumer comparison is affected, repeat both sides and rollback under matching conditions. |

A [receipt](../tests/check_release.py) binds both the commit and the tree.
Even a documentation edit can change the [packaged files](../Cargo.toml).
Before reuse, independently verify the signed manifest, exact revisions,
trees, artifact hashes and origin. Match the toolchain, target, profiles,
features, runtime, test harness and coverage. Confirm the result still
applies to the claimed operations. If you cannot bound the impact of a
change, repeat full qualification. Failed or skipped required cases
keep their gates open. Keep runtime, installed and hardware evidence
separate. All gates and separate approvals still apply.

For each qualification decision, record the revisions, changes, affected
scopes, checks repeated or reused, reasons, open cases and reviewer.
Cover this note with the new evidence manifest. Reference earlier signed
manifests by digest and keep them unchanged. Keep the note outside the
[v1 receipt and reports](#assemble-a-receipt).

## Apply the six gates

Record a disposition and evidence for each gate. A missing required case
stays open. Use only synthetic inputs in disposable offline guests for
native tests. Keep live policy and credentials out of the lab.

1. **Design.** Review all six callbacks against Linux-PAM, including flags,
   status conversion, item lifetimes, silent and pending input, panic paths,
   replacement and teardown. Keep access decisions in the consumer.
2. **Library.** Run [common checks](../README.md#reproducing-the-checks),
   [CI checks](../.github/workflows/ci.yml), [module matrix](qualification.md)
   and [client checks](client-consumer.md#reproducing-the-checks) where
   applicable. Cover Rust 1.88.0 and stable, debug and release, consumer
   editions 2021 and 2024, all 15 group sets, renamed imports, negative
   fixtures, loaded object identity, concurrency and output privacy.
3. **Consumer.** Compare two fresh, isolated copies of the
   [approved Irlume reference](#choose-the-irlume-reference-for-f5) under
   identical conditions. Keep v0.1.0 in one. Change only the Pamlume pin
   and necessary lock resolution in the other to test the exact candidate.
   Run wrapper, shared-greeter and workspace checks on Rust 1.88.0 and
   stable. Run packaging checks with the prescribed packaging compiler
   and apply the [gate 3 decision procedure](#decide-gate-3). Compare
   grant, refusal, cancellation, password fallback, credential delivery,
   sessions, both intentional aborts, prompts, retries and lockouts.
   For rollback on each compiler, restore the changed copy's source,
   manifest and lock together. Compare them byte for byte with the frozen
   originals.
   Rebuild with the same compiler and build inputs, verify the module
   hash matches the v0.1.0 build and rerun the focused release PAM checks.
   A failure on either side or during rollback keeps the gate open.
   Preserve the failure against its original inputs and investigate the
   cause. After a fix or reference change, repeat the full comparison
   with two fresh copies and the focused rollback above.
4. **Independent acceptance.** Resolve all findings and require independent
   review of API, ABI, failure handling, provenance, advisories and evidence,
   plus all applicable hosted checks on the exact revision. With separate
   approval, exercise installed upgrade, rollback, re-upgrade and removal
   in full OS guests before hardware trials.
5. **Hardware.** Require explicit approval of devices, build, recovery access
   and rollback. Compare login, unlock, unavailable-device fallback and
   timings. Verify recovery and restore the baseline. Retain no personal data.
6. **Migration.** After the previous gates pass, review a separate consumer
   change covering pin, locks, source and license policy, Nix hashes,
   packaging, decision record and recovery. Require explicit rollout approval.
   Preserve the historical pam_sm_rust fallback at
   `5cd182d42076bd4fd0a8c4367f042c6d641a2457` for its original integration.

Before 1.0, obtain separate authorization for an external assessment of
unsafe ownership, ABI contracts, panic handling and cleanup. Require its
completion, resolution and independent retest of actionable findings and
two independent readers each completing the [consumer exercise](getting-started.md)
within 15 minutes. Record outstanding checks explicitly.

## Decide gate 3

Apply this procedure only to future nominations. Before collecting results,
freeze the input identities and hashes, build flags, environment, packaging
tools and compression settings. Independently review and freeze the written
classification below and the versioned comparison controls by digest.
Keep all strict checks, parser bounds and negative tests. Any change to
these rules, controls or comparison inputs requires a fresh full pair,
both compiler lanes, both package sets, focused rollback and independent
review under the [F5 rerun rules](#when-to-rerun-f5).

1. **Check each pin separately.** Bind every build output and final archive
   to its inputs by SHA-256. Both bases must contain the exact main module
   from that pin's build. Verify variant contents, activation capability,
   models, runtime digests, modes, file separation and add-on dependencies.
   Require each add-on to identify its own final capable archive. Test both
   matching pairs and require both crossed pairs to fail.
2. **Check all six packages individually.** Recompute
   [Installed-Size](https://www.debian.org/doc/debian-policy/ch-controlfields.html#installed-size)
   from each final data archive. Round each regular file's byte length and
   each symlink target's encoded byte length up separately to whole KiB,
   then add 1 KiB per explicit directory. Reject other types in this profile.
   Require exactly one field with the correct value. Reject even a shared
   error. Compare the two full estimates for each variant; rounding the
   module's byte difference alone can give the wrong answer.
3. **Compare like variants across pins.** Only the main base payload
   `usr/lib/x86_64-linux-gnu/security/pam_irlume.so` may change; require
   its digest to change. Keep the view module and other base files identical.
   Require the total regular-file byte change in each base to equal the
   module's change. Account for every byte in file-backed ELF loads, zero
   gaps and trailing data. Check bounds, overlap, alignment, section geometry
   and digests, including same-length changes. Review code and data changes
   against the pin change and behavior results. Verify exact exports, ABI,
   loader dependencies, symbol version floors, hardening, main module
   retention and view unloading. Loader checks cannot replace consumer tests.
4. **Reconstruct each complete archive.** Verify member lengths and digests.
   Require identical order, paths, types, ownership, modes, links and
   timestamps across pins. Reproduce control text from frozen templates
   and each calculated estimate. Keep hooks, dependencies and all unrelated
   fields identical. In the add-on, only the fixed-width capable archive
   SHA-256 in `PROVENANCE` may change among the data files. The add-on's
   estimate must stay fixed. Reproduce checksum files exactly,
   changing only the affected rows. Reproduce compressed streams and final
   archive bytes with the frozen settings. Allow only resulting changes to
   header lengths, checksums, offsets, padding, compressed sizes and digests.

**Hold** on missing evidence, an audit execution error, a skipped or
failed required check, or any unexplained difference. Always run the
strict equality audit and preserve the report, exit status and findings.
For future nominations, a completed comparison that reports only the
preclassified module length change and its derived size differences
awaits independent review, even if the comparison exits nonzero.
No byte or percentage tolerance applies.

Review the linked module even at equal length. The independent reviewer
must account for every finding and may close only the preclassified size
differences. Record reasons, limits and exact module and archive hashes
outside the v1 receipts. Never filter failures by name, omit fields, pad
binaries or replace a failed receipt.

**Pass** only when all findings are resolved under those rules, both pins
pass every required identity, package and behavior check, and the
[consumer rollback](#apply-the-six-gates) restores the exact baseline bytes
and module hash and passes the focused checks on both compilers. This
decision covers only the reviewed pair and grants no release approval.

## Rehearse the library rollback

Use the [reference guest](qualification.md) for `arch-x86_64-gnu` with
Python 3.11+, full Git including `git-upload-pack` on the system path,
`/bin/sh`, both installed toolchains, a visible hypervisor CPU flag and
loopback only. As the unprivileged checkout owner, start in the candidate
root under a private trusted parent with all output names unused. Set
`stable_home` if stable uses a separate Rustup home. For a nonstandard
minimum-toolchain home, set `msrv_home` too. Both default to `$HOME/.rustup`.

```sh
set -euC
RUSTUP_HOME="${msrv_home:-$HOME/.rustup}" \
  python3 -B tests/rollback.py --toolchain 1.88.0 --output ../msrv > ../msrv.json
RUSTUP_HOME="${stable_home:-$HOME/.rustup}" \
  python3 -B tests/rollback.py --toolchain stable --output ../stable > ../stable.json
```

Keep each stdout file with its corresponding directory. Discard incomplete
results. Compare the reported pins and hashes independently. Archive bytes
can differ by toolchain even with identical locks. The [rehearsal](../tests/rollback.py)
uses fresh detached clones, Cargo homes and targets for v0.1.0, candidate
and restored v0.1.0. It checks [package](https://doc.rust-lang.org/cargo/commands/cargo-package.html)
inputs, VCS metadata, selected normalized manifest fields and path resolution.
Restoration reuses the previous probe lock and requires identical pin, lock
and regenerated archive. The locked offline status probe builds from the
checkout. Packaging uses `--no-verify`. This does not test an extracted
archive, remote Git resolution, installed PAM, other profiles or the client.

## Assemble a receipt

Use a separate directory per commit, compiler, profile and feature set.
Start with the two retained files from that exact rehearsal. Never relabel
a default Arch run for another scope. Leave scopes without a matching
rollback exercise open. Use regular nonempty files without symlinks or
hard links. Write UTF-8 JSON objects of at most 1 MiB each with unique
keys and exactly the fields below. Hash final bytes, including whitespace,
with SHA-256 in lowercase hex.

1. Build `scope` from the nine rehearsal fields below plus `limitations`.
   Exclude the raw `result` and `candidate_package_sha256` from `scope`.
   - `commit`, `tree` and `predecessor` are full lowercase Git IDs for
     HEAD, its tree and the distinct verified ancestor commit.
   - `rustc` is the numeric release string (e.g. `"1.88.0"`, minimum
     1.88.0, three components without leading zeroes).
   - `profile_id` and `profile_sha256` identify the exact approved
     [profile](../tests/native/profiles.py) including target and packages.
     `features` accepts `[]` for approved profiles or `["client"]` only
     for `arch-x86_64-gnu`.
   - `package_sha256` hashes `predecessor.crate`. `lock_sha256` hashes
     `predecessor.lock`, the distinct synthetic consumer lock. A path
     lock alone cannot identify a revision.
   - `limitations` states exclusions and untested behavior.
2. Write `tests.json`, `compatibility.json`, `rollback.json` and `review.json`
   from the actual results. Each needs `kind` (filename without `.json`),
   the entire identical `scope`, `result` equal to `"pass"` and a `summary`
   pointing to retained evidence. Use printable nonblank single-line
   strings for summaries and limitations. Review also requires `reviewer`
   matching `[A-Za-z0-9][A-Za-z0-9_.-]*`, `independent` set to boolean
   `true` and `disposition` equal to `"approve"`. Never manufacture a pass.
3. Write `receipt.json` with `schema` equal to `"pamlume-qualification-v1"`,
   the same `scope` and `evidence` mapping all four report filenames to
   their digests. See the [synthetic example](../tests/test_release.py).
   From the candidate root, compute the digests before writing each receipt.

```sh
set -eu
for dir in ../msrv ../stable
do
    (cd "$dir" && sha256sum tests.json compatibility.json rollback.json review.json)
done
```

After writing the receipts, run the checker from the same candidate root.
Use physical paths without `..` or symbolic links. `pwd -P` below gives
the physical path to the parent directory.

```sh
set -eu
parent=$(cd .. && pwd -P)
python3 -B tests/check_release.py "$parent/msrv/receipt.json"
python3 -B tests/check_release.py "$parent/stable/receipt.json"
```

Exit status 0 indicates internal consistency against the clean checkout and
approved profile bytes. Independently verify the runtime, artifact origin,
report substance, reviewer identity, independence, approvals, signatures
and matrix coverage. Sign and retain a manifest covering the receipts and
underlying evidence. Digests alone cannot authenticate any of these claims.

## Publish only with separate approval

After approval for the exact version and commit, verify the signed annotated
tag with [git verify-tag](https://git-scm.com/docs/git-verify-tag) as above.
Record its object ID, signer and peeled commit. Require the reviewed HEAD.
Never retarget a published tag. Build [rustdoc](https://doc.rust-lang.org/cargo/commands/cargo-doc.html)
from that checkout in the offline guest using separate fresh target
directories for default and client where applicable. For example, from
the approved checkout root with unused sibling paths and default features,
require the signed tag for the reviewed Cargo version.

```sh
set -eu
tag=$(python3 -B -c 'import tomllib; print("v" + tomllib.load(open("Cargo.toml", "rb"))["package"]["version"])')
git verify-tag "refs/tags/$tag"
test "$(git rev-parse "refs/tags/$tag^{commit}")" = "$(git rev-parse HEAD)"
RUSTDOCFLAGS="-D warnings -D missing_docs" cargo +1.88.0 doc \
    --no-deps --locked --offline --target-dir ../default
tar -czf "../pamlume-$tag-default-doc.tar.gz" -C ../default doc
```

For client docs add `--features client` and change both the target path and
archive label from `default` to `client`. Check the tag against the approved
version and open the extracted `doc/pamlume/index.html` offline. Attach versioned docs, sanitized release
evidence, migration notes, a SHA-256 manifest and its detached signature
to the [GitHub Release](https://docs.github.com/en/repositories/releasing-projects-on-github/about-releases).
Download all assets anew. In the download directory check the exact asset
list and run `gpg --verify SHA256SUMS.asc SHA256SUMS` with the isolated
keyring. Match the trusted signing fingerprint, then run `sha256sum -c SHA256SUMS`.
Compare bytes with the retained originals and verify the public tag again.
For the [fresh consumer build](getting-started.md), verify the approved
tag separately. Then set `rev` to its full peeled commit in the [Git dependency](https://doc.rust-lang.org/cargo/reference/specifying-dependencies.html#specifying-dependencies-from-git-repositories).
Confirm the resolved Git source and commit in the lock, exports and tests.

## Recover after failure

Stop promotion, identify the affected revision and direct users to the
previous verified pin. For a failed download use an independently retained,
signature-checked copy. Request approval for a corrected version.

For an authorized library restore, recover the complete known-good consumer
source, manifest and its own lock together. Restore its verified Cargo cache
and toolchain. For the [session demo](getting-started.md), verify the v0.1.0
tag as above and confirm both manifest and lock name the full commit.
In a fresh offline guest start in a private directory holding a verified
`session_demo` source backup (including `Cargo.lock`, excluding build
outputs) and a clean saved `cargo-home/git` cache. Both destination paths must be unused.

```sh
set -eu
mkdir restored
cp -R session_demo/. restored/
cp -R cargo-home restored-cache
export CARGO_HOME="$PWD/restored-cache"
cd restored
cargo +1.88.0 build --release --locked --offline
cargo +1.88.0 test --lib --locked --offline
```

Repeat the demo's exact export comparison. Never regenerate a missing lock
or substitute the probe lock. If restoration fails, keep the candidate out
of use and recover from the independent verified backup. If none verifies,
stop and escalate to the maintainer.

A source revert leaves installed modules and running processes unchanged.
Under separate authorization use the integration's tested recovery access
and procedure to restore its signed package set, policy and service state.
Verify package integrity, restart affected processes as planned and recheck
fallback and recovery access before closing the recovery session. On failure
retain that access, halt rollout and use the approved system backup or
escalate to the operator.

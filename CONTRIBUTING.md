# Contributing to Pamlume

A clearer explanation or one new test makes a good first pull request.
Browse [open issues labeled `good first issue`](https://github.com/archledger/pamlume/issues?q=is%3Aissue%20is%3Aopen%20label%3A%22good%20first%20issue%22)
or [propose a change](https://github.com/archledger/pamlume/issues/new/choose).
Describe where you got stuck and what would help.

[Report suspected vulnerabilities privately](SECURITY.md#reporting-a-vulnerability).
Use synthetic data only. Never share credentials, secrets, biometric data
or live PAM logs, even in private reports. Skip native tests. Never install
development builds, load modules or change live PAM policy.

## Start from main

You'll need Git and GnuPG. To verify a GitHub-signed commit locally,
import [GitHub's public `web-flow` key](https://docs.github.com/en/authentication/managing-commit-signature-verification/about-commit-signature-verification)
into your GnuPG keyring if it's missing.

Select **Fork** on [archledger/pamlume](https://github.com/archledger/pamlume).
Start in a directory with no `pamlume` entry. Replace `YOUR-USER` with your
GitHub username. Stop if any command or check fails.

```sh
git clone --branch main https://github.com/archledger/pamlume.git &&
cd pamlume &&
git remote add fork https://github.com/YOUR-USER/pamlume.git &&
git status --short &&
git rev-parse HEAD
```

Expect no output from `git status --short`. Check that the full commit ID
matches the latest [commit on main](https://github.com/archledger/pamlume/commits/main/).
Follow the [development commit checks](docs/choosing-a-revision.md#pin-a-development-commit)
through the first code block only. Verify the signer against a fingerprint
you trust independently. Return here and run `git switch -c first-change`.

## Make and check one change

Keep distribution GitHub-only and preserve zero Cargo dependencies,
including build and dev dependencies.

**Prose only.** Clarify a step in the
[module cookbook](docs/module-cookbook.md). Preview the Markdown and follow
the links you changed. You can do this without Rust.

**Synthetic test.** Add a case to the
[maintenance example](examples/maintenance.rs). For instance, what should
happen if the argument has a leading space (`c" maintenance"`)? Compare your
expectations with the [policy table](docs/module-cookbook.md#block-new-sessions-during-maintenance).
On Linux, use Rust 1.88.0 or later, Cargo, rustfmt, a C linker and runtime,
and Linux-PAM development files. Run these checks from the repository root
as an unprivileged user and confirm your case runs.

```sh
cargo fmt --all -- --check
cargo test --example maintenance --locked --offline
```

## Send a pull request

Read the [contribution terms](README.md#license) and the
[Developer Certificate of Origin (DCO)](https://developercertificate.org/).
Use your own name and email in Git and
[set up commit signing](https://docs.github.com/en/authentication/managing-commit-signature-verification/signing-commits).

- `-S` signs your commit cryptographically. The `main` branch requires
  signed commits.
- `-s` adds your DCO sign-off, certifying your right to submit the work.
  Your name and email become public.
  [CI](.github/workflows/ci.yml) checks for exactly one `Signed-off-by`
  trailer on each non-merge commit.

Stage your file and review the diff. This example uses a cookbook edit.

```sh
git add docs/module-cookbook.md &&
git diff --cached --check &&
git diff --cached
```

Describe your change in the commit message and push to your fork.

```sh
git commit -S -s -m "Clarify the maintenance example" &&
git push -u fork first-change
```

On GitHub, [open a pull request from your fork](https://docs.github.com/en/pull-requests/how-tos/create-pull-requests/creating-a-pull-request-from-a-fork)
with `first-change` as the compare branch and `archledger/pamlume:main` as
the base. Link any related issue, explain why the change helps and list
the checks you ran and their results.

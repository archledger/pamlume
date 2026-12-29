# Pamlume guides

- [Compare Linux-PAM module and client libraries for Rust](comparison.md).
- [Test the maintenance example offline](multi-group-testing.md) in this checkout.
- Start a separate Rust project for a [session rule](../starter/README.md#session-starter),
  [account and session rules](../starter/README.md#account-and-session-starter),
  [scripted authentication](../starter/README.md#scripted-authentication-starter),
  or [password phases](../starter/README.md#password-phase-starter).
- [Test callback decisions with the module cookbook](module-cookbook.md).
- [Port a module to v0.1.0](migration.md) or
  [catch a changed close-session result](migration-walkthrough.md).
- [Troubleshoot build errors and missing exports](troubleshooting.md).

Use development builds and the v0.2.0 preview for synthetic tests only.
Never install them, change live PAM policy or use them for login or unlock.
[Report vulnerabilities privately](../SECURITY.md#reporting-a-vulnerability).

## Choose a revision

[Pin an exact GitHub commit](choosing-a-revision.md#pin-a-development-commit) and
[check its license](provenance.md#license-and-dependencies).
Current `main` offers MIT or Apache-2.0. The v0.1.0 and v0.2.0 tags
retain GPL-3.0-or-later.

- [Build a session module against v0.1.0](getting-started.md).
- [Review the v0.2.0 module API freeze](compatibility.md) or
  [replay the earlier preview snapshot](preview.md).
- [Check platform limits](support.md) and [PAM backend decisions](backends.md).

## Module reference

- [Register callback groups](../README.md#writing-a-module) and
  [check exported symbols](../README.md#checking-module-exports).
- [Script policy tests without a PAM transaction](testing.md).
- [Review the proposed severity levels for module diagnostics](module-diagnostics.md).
- [Check who owns each reply](ownership.md) and
  [review native safety limits](../README.md#native-safety-and-failure-limits).

## Experimental client

[Try a conversation offline](client-consumer.md#try-a-conversation-offline)
in the checkout or [generate a client starter](../starter/README.md#client-starter)
to test your own handler. Both use synthetic messages and make no PAM calls.

The `client` feature is off by default. Its scope is one
[synthetic service](client-consumer.md) in a disposable offline Arch guest
with Linux-PAM 1.7.3. Read the [unsafe start contract](client-design.md#ownership).

## Evidence and maintenance

- [Review past interface checks](evidence.md) and [synthetic benchmarks](benchmarks.md).
- [Read the changelog](../CHANGELOG.md).
- [Review offline guest requirements](qualification.md) and
  [release checks and rollback](releasing.md).

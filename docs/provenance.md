# Provenance, licensing and advisory record

## Authorship and independence

Pamlume is authored independently from official Linux-PAM specifications,
public headers (`pam_modules.h`, `_pam_types.h`, `pam_ext.h`), manual pages
and upstream source behavior. No source code, tests, generated artifacts or
Git history were imported from any third-party Rust PAM binding.

Because prior maintenance work involved inspecting an existing Rust PAM fork,
this record makes **no formal clean-room claim**. This document records origin,
dependencies and upstream references; it does not constitute legal clearance.

## License and dependencies

- **This revision:** `MIT OR Apache-2.0`. Choose the [MIT License](../LICENSE-MIT)
  or the [Apache License, Version 2.0](../LICENSE-APACHE). This choice covers
  Pamlume's own code, examples, tests and documentation. See the
  [contribution terms](../README.md#license).
- **Earlier tags:** [v0.1.0](https://github.com/archledger/pamlume/blob/v0.1.0/COPYING)
  and [v0.2.0](https://github.com/archledger/pamlume/blob/v0.2.0/COPYING)
  retain `GPL-3.0-or-later`. Check the manifest and license files at the
  Git commit in the consumer lockfile. A license change here does not
  change the terms of an existing pin or of Linux-PAM.
- **Rust dependencies:** None (`std` only). `Cargo.lock` contains only the
  local `pamlume` package.
- **Native runtime dependencies:** A compiled `cdylib` using `pamlume` on
  Linux x86-64 glibc links dynamically against the target system's C runtime
  and `libpam.so.0` (observed `DT_NEEDED`: `ld-linux-x86-64.so.2`,
  `libc.so.6`, `libgcc_s.so.1`, `libpam.so.0`). No Linux-PAM source code is
  vendored in Pamlume. Upstream Linux-PAM
  [`v1.7.4/COPYING`](https://github.com/linux-pam/linux-pam/blob/v1.7.4/COPYING)
  applies "unless otherwise explicitly stated" (individual headers and guides
  carry separate notices) and offers a three-condition BSD-style notice or,
  alternatively, unversioned GNU General Public License terms; it states
  neither an SPDX identifier nor a linking exception.
- **Test tooling:** The dependency policy check uses Git and Python 3.11 or
  newer. The disposable VM harness uses `libmd`
  (solely for in-guest SHA-256 verification of staged test artifacts),
  Bubblewrap, Python 3, a C11 compiler/driver, `readelf` and `pkgconf`. None
  of these test tools are runtime dependencies of `pamlume`. During offline
  VM qualification, the target runtime libraries (`libpam.so.0`, glibc and
  loader) are staged from signed distribution packages rather than installed
  on the host.

## Cargo and GitHub distribution checks

Pamlume is distributed through GitHub. Keep `[package] publish = false` to
disable Cargo registry publication. Downstream projects can still use an
exact Git commit, and `cargo package` can still assemble a local archive.
[Cargo manifest reference](https://doc.rust-lang.org/cargo/reference/manifest.html#the-publish-field)

From a Git checkout, run `python3 -B tests/policy.py` and
`python3 -B -m unittest discover -s tests -p 'test_policy.py'`. The check reads
tracked manifests, Cargo configuration and the lockfile before invoking Cargo.
It rejects dependency declarations even when a feature or target is inactive,
and rejects config patches, path overrides and config includes. Offline
metadata with all features enabled corroborates the result by requiring one
local package and zero dependency edges. The check applies to Pamlume's own
checkout. A downstream project lives outside that tree and may pin Pamlume as a
dependency.
[Cargo configuration reference](https://doc.rust-lang.org/cargo/reference/config.html),
[Cargo metadata reference](https://doc.rust-lang.org/cargo/commands/cargo-metadata.html)

CI runs these checks on Rust 1.88.0 and stable. It builds with an empty Cargo
home and a fresh target directory, lists the archive contents with
`cargo package --list --locked --offline` and verifies the packaged crate
with `cargo package --locked --offline --all-features`. The separate
[rollback rehearsal](releasing.md#rehearse-the-library-rollback) uses
`--no-verify` and builds its probe from the checkout. For native runtime
qualification, follow the [guest procedure](qualification.md).
[Cargo package reference](https://doc.rust-lang.org/cargo/commands/cargo-package.html)

Review workflow changes and any actions or scripts they call for registry
publishing, write permissions and credentials, full-length action SHA pins,
and undeclared downloads. Keep the actionlint and zizmor checks enabled. The
policy's text scan flags common literal registry commands, actions and tokens.
Computed commands and behavior delegated to scripts or reusable workflows
require review.
[GitHub Actions secure use reference](https://docs.github.com/en/actions/reference/security/secure-use)

## Upstream Linux-PAM interface audit (`v1.7.0` through `v1.7.4`)

The primary reference implementation is Linux-PAM `1.7.3`. Comparing upstream
tags `v1.7.0..v1.7.3` across `libpam/pam_data.c`, `libpam/pam_end.c`,
`libpam/pam_dispatch.c`, `libpam/pam_item.c` and `libpam/pam_handlers.c`
confirmed zero changes to `pam_data.c`, `pam_end.c` and `pam_dispatch.c`
(only `PAM_FALLTHROUGH` in `pam_item.c` and `pam_asprintf` refactoring in
`pam_handlers.c`).

Comparing `v1.7.3..v1.7.4` (`2026-12-01`) across `libpam/` and `libpam_internal/`
confirmed zero changes to the files Pamlume calls or depends on:
`pam_modules.h`, `_pam_types.h`, `pam_ext.h`, `pam_item.c`, `pam_data.c`,
`pam_end.c`, `pam_dispatch.c`, `pam_auth.c`, `pam_env.c`, `pam_syslog.c`,
`pam_get_authtok.c`, `pam_vprompt.c`, `pam_start.c` and `pam_password.c`.

The `libpam/` and `libpam_internal/` delta between `v1.7.3` and `v1.7.4`
consists of:

- `libpam_internal/pam_econf.c` (linked into `libpam`): fixes
  `CVE-2026-137898` so `libeconf` lookups without a configured vendor
  directory do not search relative to the current working directory.
- `libpam/include/security/_pam_macros.h`: debug log path updated from
  `/var/run/pam-debug.log` to `/run/pam-debug.log` (unused by Pamlume).
- `libpam/pam_handlers.c`, `libpam/pam_misc.c`, `libpam/pam_private.h`:
  internal `argv` const-correctness (`char **` to `const char **`), matching
  Pamlume's const-safe FFI declarations.
- `libpam/include/security/pam_modutil.h`, `libpam/libpam.map`,
  `libpam/meson.build`, `libpam/pam_modutil_getlogin.c`,
  `libpam/pam_modutil_ingroup.c`: modutil helpers and build detection not
  called by Pamlume.

### Conversation ownership

The [ownership contract](ownership.md) distinguishes PAM's borrowed
[authentication tokens](https://man7.org/linux/man-pages/man3/pam_get_authtok.3.html)
from responses transferred by the
[application conversation](https://man7.org/linux/man-pages/man3/pam_conv.3.html).
Linux-PAM [v1.7.3 pam_vprompt.c](https://github.com/linux-pam/linux-pam/blob/v1.7.3/libpam/pam_vprompt.c)
shows how the helper releases the array and handles the string according
to whether the caller provided an output slot. Its status alone cannot
repair a conversation that violates the failure contract.

The owned reply guard relies on the preconditions of
[`CStr::from_ptr`](https://doc.rust-lang.org/std/ffi/struct.CStr.html#method.from_ptr),
[Rust volatile writes](https://doc.rust-lang.org/std/ptr/fn.write_volatile.html)
and [C allocation and release](https://man7.org/linux/man-pages/man3/free.3.html).
The unit tests use synthetic C allocations without a PAM transaction.
The [native comparison](../tests/native/reply.h) belongs only in the
disposable offline guest.

### Excluded Ubuntu LTS builds (verified 2026-12-21 UTC)

Tested vendor runtime builds require Linux-PAM `>= 1.7.0`. Live Launchpad
queries on `2026-12-21` confirmed Ubuntu 22.04 (`1.4.0-11ubuntu2.8`, Updates
and Security pockets) and Ubuntu 24.04 (`1.5.3-5ubuntu5.7`, Updates and
Security pockets) remain on the affected `libpam` releases observed in earlier
C-only and Rust lifecycle checks:

- Ubuntu 22.04 (`1.4.0-11ubuntu2.8`) predates both upstream
  [`50ab1eda259f`](https://github.com/linux-pam/linux-pam/commit/50ab1eda259ff039922b2774895f09bf0a57e078)
  (`pam_end.c` private confdir cleanup, first in `v1.5.0`) and
  [`4e8af9027dab`](https://github.com/linux-pam/linux-pam/commit/4e8af9027dab25ebff3fa1b6e5542640611778c9)
  (`pam_start.c` handler cleanup on init failure, first in `v1.6.0`).
- Ubuntu 24.04 (`1.5.3-5ubuntu5.7`) includes `50ab1eda259f` (`v1.5.0`) but
  still predates `4e8af9027dab` (`v1.6.0`).

Both Ubuntu LTS builds remain excluded until vendor fixes ship and are
re-verified.

## Published security advisory review (checked 2026-12-21 UTC)

Checked `RustSec/advisory-db` (`6fe4086e32f6`, `2026-12-20T22:22:42Z`) and
upstream `linux-pam` security advisories / release notes:

| Record / alias | Component & upstream status | Preventive rule, test coverage and explicit gaps |
|---|---|---|
| [RUSTSEC-2025-0173](https://rustsec.org/advisories/RUSTSEC-2025-0173.html) | `pam-bindings` `< 0.1.2` (fixed `0.1.2`); absent from Pamlume | Pamlume supplies writable username output storage, checks native status before reading output and returns `Error::InvalidOutput` on success with null. Covered by `acquired_name_is_required_and_owned` and native `user_stack` denial tests. |
| [CVE-2024-10963](https://github.com/linux-pam/linux-pam/releases/tag/v1.7.1) | Linux-PAM `pam_access` (fixed `v1.7.1`) | Keep `remote_host()`, `tty()` and `x_display()` distinct without cross-field fallback; treat missing `PAM_RHOST` as unknown origin. Covered by passive item snapshot/swap checks (`item_snapshots`, `stack-repeat`/`stack-parallel`); consumer locality policy remains outside Pamlume. |
| [CVE-2025-6020](https://github.com/linux-pam/linux-pam/security/advisories/GHSA-f9p8-gjr4-j9gx) (`GHSA-f9p8-gjr4-j9gx`) | Linux-PAM `pam_namespace` (`<= 1.7.0`, fixed `v1.7.1`) | Separate PAM module not used by Pamlume. Native tests run unprivileged inside isolated Bubblewrap namespaces; `pam_namespace` itself is not tested. |
| [GHSA-wf43-3v2m-pjqx](https://github.com/linux-pam/linux-pam/security/advisories/GHSA-wf43-3v2m-pjqx) (no CVE listed at review) | Linux-PAM `pam_setquota` (`<= 1.7.3`, patched `> 1.7.3` / `v1.7.4`) | Separate PAM module not used or tested by Pamlume. |
| [GHSA-xffv-9hp2-9526](https://github.com/linux-pam/linux-pam/security/advisories/GHSA-xffv-9hp2-9526) (no CVE listed at review) | Linux-PAM `pam_wheel` (reported on Alpine `3.24.4` / Linux-PAM `1.7.3`; no patched version recorded at review) | Do not treat process environment as identity authority; `env_var()`, `set_env()` and `remove_env()` stay strictly transaction-local. Covered by `environment::tests` and native `stack-env` tests; `pam_wheel` and musl libc remain unqualified. |
| [CVE-2026-137898](https://github.com/linux-pam/linux-pam/releases/tag/v1.7.4) | Linux-PAM `libpam_internal/pam_econf.c` linked into `libpam` (fixed `v1.7.4`) | Build-dependent (`libeconf` without vendor directory). Native tests use explicit private policy directories; verify target distribution package applicability before installed acceptance. |

A Cargo dependency audit covers only Rust crates (`pamlume` has none) and does
not certify system `libpam`, vendor modules or consumer dependencies.

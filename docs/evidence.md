# Interface evidence

For new revisions, follow the [release procedure](releasing.md). Retain
run records and independent decisions outside the source tree, bound to
the final commit. The historical results below cannot close a new gate.

## 2026-12-20: Linux-PAM 1.7.3 status codes and callback flags

Which integer values can a module interpret, and which bits select an operation?

- [`_pam_types.h`](https://github.com/linux-pam/linux-pam/blob/v1.7.3/libpam/include/security/_pam_types.h)
  assigns all codes from `PAM_SUCCESS` (0) through `PAM_INCOMPLETE` (31).
  `_PAM_RETURN_VALUES` (32) is a count. Pamlume preserves any unrecognized
  code in `Error::UnknownStatus` so it cannot turn into success.
- [`pam_modules.h`](https://github.com/linux-pam/linux-pam/blob/v1.7.3/libpam/include/security/pam_modules.h)
  declares six callbacks with `int` flags and `int` results. Rust 1.88.0
  defines [`c_int`](https://github.com/rust-lang/rust/blob/1.88.0/library/core/src/ffi/primitives.rs)
  as `i32` on x86-64 Linux. Tests include the sign bit to detect truncation.
- The [authentication](https://github.com/linux-pam/linux-pam/blob/v1.7.3/doc/man/pam_sm_authenticate.3.xml)
  and [account](https://github.com/linux-pam/linux-pam/blob/v1.7.3/doc/man/pam_sm_acct_mgmt.3.xml)
  manuals both allow `PAM_DISALLOW_NULL_AUTHTOK` (`0x0001`) and `PAM_SILENT`
  (`0x8000`). The [open](https://github.com/linux-pam/linux-pam/blob/v1.7.3/doc/man/pam_sm_open_session.3.xml)
  and [close](https://github.com/linux-pam/linux-pam/blob/v1.7.3/doc/man/pam_sm_close_session.3.xml)
  session manuals specify zero or `PAM_SILENT`.
- [`pam_sm_setcred`](https://github.com/linux-pam/linux-pam/blob/v1.7.3/doc/man/pam_sm_setcred.3.xml)
  lists establish, delete, reinitialize and refresh (`0x0002`, `0x0004`,
  `0x0008`, `0x0010` in `_pam_types.h`), with optional silence.
- [`pam_sm_chauthtok`](https://github.com/linux-pam/linux-pam/blob/v1.7.3/doc/man/pam_sm_chauthtok.3.xml)
  describes mutually exclusive preliminary and update phases (`0x4000` and
  `0x2000` in `pam_modules.h`). Silence and expired-only (`0x0020`) are
  independent modifiers. The [rendered manual](https://man7.org/linux/man-pages/man3/pam_sm_chauthtok.3.html)
  agrees but identifies a later revision, `1.7.4.0.1.g5179235c`; the tagged
  sources above determine the baseline.

Pamlume requires exactly one credential operation or password phase to avoid
guessing the caller's intent. Returning `PAM_CRED_ERR` (17) or `PAM_SERVICE_ERR`
(3), respectively, for missing or conflicting selectors is a Pamlume policy.
The conversion preserves unknown bits without giving them any role in selection.
These checks cover integer values only. They establish no native stack behavior
or production failure policy.

## 2026-12-20: License text

The [original COPYING](https://github.com/archledger/pamlume/blob/v0.1.0/COPYING)
matched the [SPDX license list v3.27.0 GPL-3.0-or-later text](https://github.com/spdx/license-list-data/blob/v3.27.0/text/GPL-3.0-or-later.txt)
verbatim (SHA-256 `fb981668c18a279e285fc4d83fba1e836cc84dd4daa73c9697d3cfd2d8aca6e0`).
The source notices at that revision granted the option to use later versions.
See [current terms](provenance.md#license-and-dependencies).

## 2026-12-20: Callback arguments and passive item reads

What can a callback borrow, and when may it read or retain a PAM item?

- Linux-PAM 1.7.3 [`pam_modules.h`](https://github.com/linux-pam/linux-pam/blob/v1.7.3/libpam/include/security/pam_modules.h)
  gives each callback a `pam_handle_t *`, `int` flags, `int argc` and
  `const char **argv`. Pamlume reads exactly the counted entries. It accepts
  a null vector at zero and returns `PAM_SERVICE_ERR` (3) for malformed
  structure. These are Pamlume policies.
- Rust 1.88.0 [`NonNull`](https://doc.rust-lang.org/1.88.0/std/ptr/struct.NonNull.html)
  excludes null handles and implements neither `Send` nor `Sync`.
  [`PhantomData`](https://doc.rust-lang.org/1.88.0/std/marker/struct.PhantomData.html#unused-lifetime-parameters)
  ties the handle to an exclusive borrow. Dispatch must limit that borrow
  to one callback and the caller must exclude concurrent or recursive use.
- Rust 1.88.0 [`slice::from_raw_parts`](https://doc.rust-lang.org/1.88.0/std/slice/fn.from_raw_parts.html#safety)
  requires a non-null, aligned pointer even for an empty slice. Zero bypasses
  the vector entirely. For positive counts,
  [`Layout::array`](https://doc.rust-lang.org/1.88.0/std/alloc/struct.Layout.html#method.array)
  checks multiplication and the `isize::MAX` bound. The address range must
  also fit without wrapping. The caller still guarantees one initialized,
  readable vector and stable, terminated strings meeting
  [`CStr::from_ptr`](https://doc.rust-lang.org/1.88.0/std/ffi/struct.CStr.html#method.from_ptr).
- Linux-PAM 1.7.3 [`_pam_types.h`](https://github.com/linux-pam/linux-pam/blob/v1.7.3/libpam/include/security/_pam_types.h)
  declares `int pam_get_item(const pam_handle_t *, int, const void **)` and
  assigns `PAM_SERVICE` (1) and `PAM_USER` (2). The
  [manual](https://github.com/linux-pam/linux-pam/blob/v1.7.3/doc/man/pam_get_item.3.xml)
  grants access to PAM-owned storage on success. Pamlume checks the status
  before [reading the output slot](https://doc.rust-lang.org/1.88.0/std/mem/union.MaybeUninit.html#method.assume_init)
  and copies each present string before another call can change it.
- [`pam_start`](https://github.com/linux-pam/linux-pam/blob/v1.7.3/doc/man/pam_start.3.xml)
  sets the service and permits an absent user. In the tagged
  [`pam_get_item` implementation](https://github.com/linux-pam/linux-pam/blob/v1.7.3/libpam/pam_item.c),
  a null output argument yields `PAM_PERM_DENIED` (6), while a valid slot
  can receive a null user on success. Pamlume maps successful nulls to
  `None` for the user and `InvalidOutput` for the service, preserving empty
  strings for both. `cached_user()` avoids [`pam_get_user`](https://github.com/linux-pam/linux-pam/blob/v1.7.3/doc/man/pam_get_user.3.xml)
  because acquiring a missing name can prompt.

The local 1.7.3 development headers agree on these signatures and item numbers.
The Rust tests use allocated strings and synthetic output slots. They exercise
conversion only. Native callback and conversation behavior still require
isolated verification.

## 2026-12-20: Service groups and panic containment

Which callbacks belong together, and what can dispatch recover from?

- The Linux-PAM 1.7.3 [Module Writers' Guide](https://github.com/linux-pam/linux-pam/blob/v1.7.3/doc/mwg/Linux-PAM_MWG.xml#L110-L138)
  requires all functions in at least one group and allows the groups to run
  in any order. [`pam_modules.h`](https://github.com/linux-pam/linux-pam/blob/v1.7.3/libpam/include/security/pam_modules.h#L32-L53)
  pairs authentication with credential management and session open with
  close. Account and password each have one entry. The four Rust traits
  require every method in their group. Dispatch makes no prior-call check.
- Rust 1.88.0 [macro hygiene](https://doc.rust-lang.org/1.88.0/reference/macros-by-example.html#hygiene)
  preserves visibility checks even with `$crate`. The six bridge functions
  are public under a hidden module so downstream expansions can reach them.
  They remain unsafe: only the caller can guarantee exclusive use of a live
  handle and valid storage. Dispatch chooses the input lifetime inside one
  call. The [elided method lifetimes](https://doc.rust-lang.org/1.88.0/reference/lifetime-elision.html#lifetime-elision-in-functions)
  let it pass short borrows to the handler. Only a `Status` comes back.
- Rust 1.88.0 [`catch_unwind`](https://doc.rust-lang.org/1.88.0/std/panic/fn.catch_unwind.html#notes)
  can catch ordinary Rust unwinds. The panic hook runs first and dropping
  the returned payload can panic. Pamlume leaves the hook alone and guards
  conversion, invocation and normal cleanup together. It uses
  [`AssertUnwindSafe`](https://doc.rust-lang.org/1.88.0/std/panic/struct.AssertUnwindSafe.html)
  because it consumes the call once and never resumes it. There is no
  rollback of handler effects.
- Once the first unwind ends, dispatch drops the payload under a fresh
  guard. If that starts another unwind, [`forget`](https://doc.rust-lang.org/1.88.0/std/mem/fn.forget.html)
  suppresses the second payload's destructor and leaks its resources.
  A panic **during** active [unwinding in a destructor](https://doc.rust-lang.org/1.88.0/std/ops/trait.Drop.html#panics)
  can abort. Aborts, including [allocation aborts](https://doc.rust-lang.org/1.88.0/std/alloc/fn.handle_alloc_error.html),
  cannot be caught. A Rust panic reaching the [non-unwinding C ABI](https://doc.rust-lang.org/1.88.0/reference/items/functions.html#unwinding)
  aborts; foreign exceptions must never cross it.

Returning [`PAM_SYSTEM_ERR` (4)](https://github.com/linux-pam/linux-pam/blob/v1.7.3/libpam/include/security/_pam_types.h#L33-L34)
for a caught panic is isolated-test policy. The Rust tests check all codes
0 through 31, successful calls after panics and destructor counts using
synthetic [`panic_any`](https://doc.rust-lang.org/1.88.0/std/panic/fn.panic_any.html)
payloads. They type-check the six bridges without calling them. Validation
order at native entry, host survival across C calls and stack behavior still
require isolated tests.

## 2026-12-20: Selected exports and downstream builds

Which symbols does a registration define, and which shared object belongs to
the current build?

- Linux-PAM 1.7.3 [`pam_modules.h`](https://github.com/linux-pam/linux-pam/blob/v1.7.3/libpam/include/security/pam_modules.h#L32-L53)
  gives all six functions the same C signature. The macro forwards the
  opaque handle, two `c_int` values and `*mut *const c_char` unchanged to
  the corresponding unsafe bridge. Only the selected rows contribute PAM
  symbols:

  | Group | Defined C functions |
  | --- | --- |
  | Authentication | `pam_sm_authenticate`, `pam_sm_setcred` |
  | Account | `pam_sm_acct_mgmt` |
  | Session | `pam_sm_open_session`, `pam_sm_close_session` |
  | Password | `pam_sm_chauthtok` |

- The Rust 1.88.0 [ABI reference](https://doc.rust-lang.org/1.88.0/reference/abi.html#the-no_mangle-attribute)
  specifies public export for `no_mangle`. The [Edition Guide](https://doc.rust-lang.org/1.88.0/edition-guide/rust-2024/unsafe-attributes.html)
  requires `unsafe(...)` on `no_mangle` and `export_name` in edition 2024
  and permits it in 2021. Each registration also defines one read-only
  `c_int` object, `pamlume_module_registration`. Its fixed export name
  makes a second registration fail even across modules with disjoint
  groups. Module authors must still exclude collisions in the final binary.
- Rust 1.88.0 [macro hygiene](https://doc.rust-lang.org/1.88.0/reference/macros-by-example.html#hygiene)
  resolves `$crate` at the definition site. The macro uses it for the
  bridges, C types and diagnostics so a Cargo rename or disabled prelude
  cannot redirect them. [Parameter patterns cannot shadow constants](https://doc.rust-lang.org/1.88.0/reference/names/scopes.html#pattern-binding-shadowing).
  A separate module isolates those patterns while an associated type
  preserves the caller's handler path.
- Cargo 1.88.0 [metadata](https://doc.rust-lang.org/1.88.0/cargo/commands/cargo-metadata.html)
  supplies the expected package ID. The runner assigns each disposable
  package its own [target directory](https://doc.rust-lang.org/1.88.0/cargo/commands/cargo-build.html#output-options).
  It requires a successful exit, a terminal `build-finished` success and
  one matching `compiler-artifact` with the expected target, crate type
  and canonical `.so` path. In [Cargo's JSON events](https://doc.rust-lang.org/1.88.0/cargo/reference/external-tools.html#json-messages),
  `fresh: true` means Cargo reused a prior output. This suite requires
  `false`. A failed build counts as an expected rejection only with the
  corresponding consumer [compiler diagnostics](https://doc.rust-lang.org/1.88.0/rustc/json.html#diagnostics).

Unpublished consumers built with Rust and Cargo 1.88.0 and 1.100.1 in
debug and release profiles, including a renamed session-only dependency
in both editions. A separate GNU `readelf` 2.47 check of 64 Rust 1.88.0
builds covered every ordering of distinct, nonempty groups. Each dynamic
symbol table defined exactly the selected functions and the marker.
These are compile and static inspection results. They do not establish
which object a loader uses, callback behavior or stack outcomes.

## 2026-12-20: Direct calls in a private process

How can a C caller verify the consumer it invoked and detect a missed or
repeated callback, including after a panic?

- Linux-PAM 1.7.3 [`pam_modules.h`](https://github.com/linux-pam/linux-pam/blob/v1.7.3/libpam/include/security/pam_modules.h#L33-L64)
  and [`_pam_types.h`](https://github.com/linux-pam/linux-pam/blob/v1.7.3/libpam/include/security/_pam_types.h#L29-L124)
  supply the prototypes, 32 results, selectors, phases and other flag masks.
  The C driver type-checks the six prototypes and compares each named Rust
  result and flag observation with the installed headers. Each direct call
  gets a new [`pam_start_confdir`](https://github.com/linux-pam/linux-pam/blob/v1.7.3/doc/man/pam_start.3.xml#L98-L105)
  transaction and a matching [`pam_end`](https://github.com/linux-pam/linux-pam/blob/v1.7.3/doc/man/pam_end.3.xml#L29-L76).
  [Start initializes handlers](https://github.com/linux-pam/linux-pam/blob/v1.7.3/libpam/pam_start.c)
  so isolation and private service checks must precede start as well as `dlopen`.
- [Bubblewrap 0.13.1](https://github.com/containers/bubblewrap/blob/v0.13.1/bwrap.xml)
  copies the driver, module, service and check data into read-only mounts.
  The child compares [namespace inode numbers](https://man7.org/linux/man-pages/man7/namespaces.7.html)
  with the parent's for user, PID, IPC, network and mount isolation. It checks
  non-root IDs, dropped capabilities, private paths and the exact service.
  The only host mounts are seven individual read-only interpreter and runtime
  files identified from the program headers and recursive `DT_NEEDED` lists.
  The C driver uses the installed [libmd 1.3.0 `SHA256File`](https://github.com/guillemj/libmd/blob/1.3.0/include/sha2.h)
  to rehash the mounted module and policy before loading. This adds one
  test-only runtime file and leaves the Rust dependency list unchanged.
  The original [Python 3.14 `subprocess.run`](https://docs.python.org/3.14/library/subprocess.html#subprocess.run)
  launch had a 30-second timeout. The bounded reader below retains it.
  Each response must identify the current
  invocation, case and selected digest. There is no host execution fallback.
- [GNU `readelf` 2.47](https://www.sourceware.org/binutils/docs-2.47/binutils/readelf.html)
  checks the defined visible `pam_sm_*` functions. Linux man-pages 6.20
  describes how [`dlsym`](https://man7.org/linux/man-pages/man3/dlsym.3.html)
  also searches dependencies and why an x86-64 function reference can point
  at the caller's procedure linkage table in [`dladdr`](https://man7.org/linux/man-pages/man3/dladdr.3.html).
  The driver checks `dlerror` and compares the device and inode of the
  owner of each resolved address with the mounted module. A lookup of
  `free` through the same handle must have a different owner. The fixture's
  required driver import also checks an address inside the callback code.
  Events record the ownership check, operation, flags, comparison results,
  counts and status. They omit addresses and all item and argument bytes.
- Rust's [1.88.0](https://github.com/rust-lang/rust/blob/1.88.0/library/std/src/panicking.rs#L280-L307)
  and [1.100.1](https://github.com/rust-lang/rust/blob/1.100.1/library/std/src/panicking.rs#L270-L296)
  default panic hooks differ in their thread ID output. The runner permits
  only the observed hook formats, including the second panic on payload
  disposal. It checks the complete output, status 4 and one handler call,
  followed by status 25 and one call on a fresh transaction in that process.

On x86-64 Arch Linux (`pam` 1.7.3-1, glibc 2.44+r95+ga19add984c22-1),
both compilers passed 10 isolated cases per profile in debug and release.
Each run made 131 direct calls with 89 handler invocations, 42 pre-dispatch
rejections and no prompts. The renamed session-only consumer exposed two
PAM functions; its other four lookups failed. A failed launcher, a stale
digest or invocation, and near-match compiler identifiers all failed their
respective checks. These observations cover direct dispatch and ordinary
unwinds on this image. Stack controls, other platforms, abort recovery and
production use remain outside this evidence.

## 2026-12-20: Private Linux-PAM 1.7.3 stacks

Which callbacks actually run, in which object, and how do their return
values affect the application?

- [`pam_start_confdir`](https://github.com/linux-pam/linux-pam/blob/v1.7.3/doc/man/pam_start.3.xml#L42-L105)
  permits parallel transactions on separate handles. The driver creates
  one per synthetic identity, supplies `/policy` explicitly and passes the
  last application status to [`pam_end`](https://github.com/linux-pam/linux-pam/blob/v1.7.3/doc/man/pam_end.3.xml#L32-L65).
  Each handle stays on its creating thread until then. Two threads meet at
  a [POSIX barrier](https://pubs.opengroup.org/onlinepubs/9799919799/functions/pthread_barrier_wait.html)
  inside each parallel callback. Each observer checks its own user, flags,
  ordered events, results and final prompt count. Cross-thread line order
  is unrestricted. The [start implementation](https://github.com/linux-pam/linux-pam/blob/v1.7.3/libpam/pam_start.c#L65-L112)
  distinguishes a null user from a copied empty string. Both cases reach
  the handler without invoking the rejecting conversation. Tests for null
  service and failed lookups use synthetic output slots, never invalid handles.
- The [configuration reader](https://github.com/linux-pam/linux-pam/blob/v1.7.3/libpam/pam_handlers.c#L305-L335)
  uses the supplied directory and can also look for
  [the default service](https://github.com/linux-pam/linux-pam/blob/v1.7.3/libpam/pam_handlers.c#L515-L540).
  Each sandbox has exactly one service file, with a distinct lowercase name,
  no includes and only `/fixture.so`. Before starting PAM the driver checks
  the directory entries, exact policy bytes and both mounted file digests.
  The [pam_wrapper manual](https://manpages.debian.org/trixie/libpam-wrapper/pam_wrapper.1.en.html)
  also recommends private service files and absolute paths for custom modules.
  These tests use the native directory API with no wrapper or preload.
  Only libpam loads the stack fixture. Every callback must supply an address
  whose `dladdr` owner matches the verified device and inode. The direct
  caller additionally resolves each export itself.
- [`pam_setcred`](https://github.com/linux-pam/linux-pam/blob/v1.7.3/doc/man/pam_setcred.3.xml#L33-L45)
  places establishment after authentication and deletion after session close.
  The complete case observes application flags `0` becoming
  `PAM_ESTABLISH_CRED` (`2`) [inside this libpam](https://github.com/linux-pam/linux-pam/blob/v1.7.3/libpam/pam_auth.c#L63-L68).
  `PAM_DELETE_CRED` (`4`) reaches the handler unchanged. A direct zero
  selector still fails before dispatch. The [password module manual](https://github.com/linux-pam/linux-pam/blob/v1.7.3/doc/man/pam_sm_chauthtok.3.xml#L98-L109)
  describes preliminary and update callbacks. The
  [application implementation](https://github.com/linux-pam/linux-pam/blob/v1.7.3/libpam/pam_password.c#L26-L53)
  adds the phase bits. One expired-only call (`32`) produced `16416` then
  `8224`. A separate preliminary `PAM_TRY_AGAIN` (`24`) produced neither
  update nor retry. No token is requested or changed.
- The [control definitions](https://github.com/linux-pam/linux-pam/blob/v1.7.3/doc/man/pam.conf-syntax.xml#L343-L380)
  and [dispatcher](https://github.com/linux-pam/linux-pam/blob/v1.7.3/libpam/pam_dispatch.c)
  explain the following observed account calls. B is always required and
  scripted to succeed. Its absence is significant even on success.

  | A control and scripted return | Observed tags | Application result |
  | --- | --- | --- |
  | required, `PAM_PERM_DENIED` | A, B | `PAM_PERM_DENIED` |
  | sufficient, `PAM_SUCCESS` | A | `PAM_SUCCESS` |
  | optional, `PAM_IGNORE` | A, B | `PAM_SUCCESS` |

  No test resolves the conflicting null-token prescriptions:
  the [application manual](https://github.com/linux-pam/linux-pam/blob/v1.7.3/doc/man/pam_acct_mgmt.3.xml#L52-L56)
  names `PAM_NEW_AUTHTOK_REQD`, while the [module manual](https://github.com/linux-pam/linux-pam/blob/v1.7.3/doc/man/pam_sm_acct_mgmt.3.xml#L62-L67)
  names `PAM_AUTH_ERR`. Pamlume exposes the flag and leaves policy to the author.

The runner checks a complete transcript for each handle. Event rows contain
handle number, `event`, symbol, tag, native flags, decoded detail, cached-user
classification and handler status. User classes are missing (0), first
synthetic identity (1), empty (2) and second synthetic identity (3). Credential
detail 1–4 means establish, delete, reinitialize or refresh. Password detail
1 or 2 means preliminary or update, plus 4 for expired-only. `result` rows
give the application function, flags and status. `prompts` closes each
handle. The ten services require 24 events, 21 application calls and 11
zero-prompt handles, including a repeated account check after a denial and
the renamed session-only consumer. Driver scripts use synthetic outcomes
only. The required test imports are absent from normal PAM clients.

### Checks against false positives

- [Rust diagnostic JSON](https://doc.rust-lang.org/1.88.0/rustc/json.html#diagnostics)
  separates the primary message from child help and span labels.
  [trybuild issue 137](https://github.com/dtolnay/trybuild/issues/137)
  illustrates how secondary notes can change with the compiler. For `E0046`
  and duplicate registration, both tested compilers identify the method or
  symbol in the primary message. The checker requires the exact identifier
  there. Unrelated help cannot rescue a near match. The other negative
  builds retain their own diagnostic checks.
- Each non-authentication entry now also returns a scripted operation error
  in a valid direct call. A fixed `PAM_IGNORE` result fails that comparison.
  The [catch-unwind 0.3.0 documentation](https://docs.rs/catch-unwind/0.3.0/catch_unwind/)
  distinguishes aborting on a payload-drop panic from forgetting its second
  payload. The existing direct recovery checks exercise the latter policy
  and a fresh call in the same process. No new Rust dependency is needed.
- Python 3.14.10 [`communicate`](https://github.com/python/cpython/blob/v3.14.10/Doc/library/subprocess.rst)
  buffers output in memory. The runner uses a
  [selector](https://github.com/python/cpython/blob/v3.14.10/Doc/library/selectors.rst)
  and [bounded reads](https://docs.python.org/3.14/library/os.html#os.read)
  on both pipes, with one 30-second deadline through process exit. Each
  stream permits 16,384 bytes. One extra byte fails the run. Failure kills
  a running launcher and the context manager reaps it. Harmless writer
  processes test both boundaries independently of PAM.

### Native test prerequisites

The reference image uses Arch Linux x86-64, `pam` 1.7.3-1 (headers and
runtime), glibc 2.44+r95+ga19add984c22-1, `libmd` 1.3.0-1 (`sha2.h`,
`SHA256File` and `libmd.so.0`, test only), GCC and `gcc-libs`
16.2.1+r23+gd564253eb6c8-1, binutils 2.47-4, `audit` 4.2.2-1,
`libcap-ng` 1.0-1, Bubblewrap 0.13.1-1, Python 3.14.10-1 and `pkgconf`
3.0.11-1. Use `pacman`, `pkg-config`, `cc`, `readelf`, Git and the Rust
tools in the README. The C11 driver needs pthreads, libpam, libdl and
libmd. The [reference runtime file list](../tests/native/profiles/arch-x86_64-gnu.json)
is specific to this image. Require unprivileged user, PID, mount, IPC and network
namespaces, private procfs, tmpfs and read-only mounts. There is no
privileged or host fallback.

Logs record revision and worktree state, compiler and host target, build
options, package versions, header and runtime digests, selected artifacts,
invocation identities and observed cases. Every successful consumer build
must also define exactly the selected dynamic PAM functions. This catches
an empty example that still compiles as a Rust library. These checks trust the local
toolchain, launcher, test code and package database. They do not qualify
other platforms or Linux-PAM releases. A separate 1.5.3 comparison,
independent acceptance, rollback and consumer testing remain outstanding.

## 2026-12-20: Build inputs and rejection evidence

Can inherited settings change a fixture while the report still names
the original compiler or headers?

- The Cargo books for [1.88.0](https://doc.rust-lang.org/1.88.0/cargo/reference/config.html#hierarchical-structure)
  and [1.100.1](https://doc.rust-lang.org/1.100.1/cargo/reference/config.html#hierarchical-structure)
  describe configuration in the invocation directory, its ancestors and
  Cargo home. A private target directory alone leaves those inputs active.
  The runner rejects both `.cargo/config` and `.cargo/config.toml` along
  the generated consumer's directory hierarchy and gives it a new Cargo
  home. It passes an explicit environment to every Cargo command, excluding
  inherited [compiler and wrapper settings](https://doc.rust-lang.org/1.88.0/cargo/reference/environment-variables.html)
  and [profile, target and flag overrides](https://doc.rust-lang.org/1.100.1/cargo/reference/environment-variables.html).
- The trusted user Rustup installation resolves `cargo` and `rustc` for
  the explicit toolchain with `rustup which`. The runner uses these paths
  for version checks and builds, setting `RUSTC` explicitly. Only Rustup
  receives the home selection, with [automatic installation disabled](https://github.com/rust-lang/rustup/blob/1.29.3/doc/user-guide/src/environment-variables.md).
  System queries and the C build share `PATH=/usr/bin` and `LC_ALL=C`.
  [GCC 16.2](https://gcc.gnu.org/onlinedocs/gcc-16.2.0/gcc/Environment-Variables.html)
  accepts header paths through `CPATH` and `C_INCLUDE_PATH`; neither is
  passed. A sentinel compiler, an invalid replacement header, altered
  profiles, wrapper and target settings and both Cargo config names test
  these boundaries. The system installation and Rustup homes must still
  be trusted and stable for the run.
- The [1.88.0](https://doc.rust-lang.org/1.88.0/rustc/json.html#diagnostics)
  and [1.100.1](https://doc.rust-lang.org/1.100.1/rustc/json.html#diagnostics)
  JSON formats distinguish primary spans from related labels. Both
  compilers put the missing `Unimplemented: Account` bound in the primary
  message. For `Send` and `Sync`, the primary names the inner pointer;
  the primary source line must show the specific `Context` bound and
  the associated note must identify that bound. Escaping-borrow evidence
  must come from primary spans. Help mentioning the right name cannot
  repair a different error.
- A process can close both pipes and continue running. The additional
  [Python 3.14.10 wait test](https://github.com/python/cpython/blob/v3.14.10/Doc/library/subprocess.rst)
  requires timeout before the child's natural exit, then checks that
  [waitpid](https://github.com/python/cpython/blob/v3.14.10/Doc/library/os.rst)
  has no remaining child to reap. This uses only a Python sleeper.

## 2026-12-20: README formatting and test compiler selection

- Can a successful stdin check hide a formatting change? Rustfmt issues
  [#5376](https://github.com/rust-lang/rustfmt/issues/5376) and
  [#6789](https://github.com/rust-lang/rustfmt/issues/6789) report this
  difference. In [Rust 1.88.0](https://github.com/rust-lang/rust/blob/1.88.0/src/tools/rustfmt/src/bin/main.rs#L315-L388),
  [1.100.1](https://github.com/rust-lang/rust/blob/1.100.1/src/tools/rustfmt/src/bin/main.rs#L315-L388)
  and [upstream rustfmt](https://github.com/rust-lang/rustfmt/blob/79acf688f6ac68105a16cfe65d50a9db9274e460/src/bin/main.rs#L353-L426),
  the stdin exit code checks operational and parsing errors. File mode
  also checks for diffs with `--check`. Both tested versions printed a
  diff and exited zero for the original example under edition 2024.
  The import comparators in [1.88.0](https://github.com/rust-lang/rust/blob/1.88.0/src/tools/rustfmt/src/imports.rs#L942-L959)
  and [1.100.1](https://github.com/rust-lang/rust/blob/1.100.1/src/tools/rustfmt/src/imports.rs#L950-L963)
  switch to [version sorting](https://doc.rust-lang.org/edition-guide/rust-2024/rustfmt-version-sorting.html)
  in the 2024 style edition. Importing the macro separately keeps the
  example stable. Compare `rustfmt --edition <edition> --emit stdout`
  output byte for byte with the Rust fence contents, including the final
  newline, for 2021 and 2024. Compilation and export checks are separate.
- Can the synthetic export test find a different `cc`? On POSIX,
  [Python 3.14.10](https://github.com/python/cpython/blob/v3.14.10/Doc/library/subprocess.rst#L388-L397)
  uses the supplied environment's `PATH` for executable lookup. The test
  [temporarily restricts](https://github.com/python/cpython/blob/v3.14.10/Doc/library/unittest.mock.rst#L1714-L1728)
  the parent `PATH` to its scratch directory. Both objects must build
  with the runner's `PATH=/usr/bin` and `LC_ALL=C`. This checks compiler
  selection on the trusted test image. Neither object is executed.

## 2026-12-20: Remote host, terminal and X display

What can a module infer from a missing host or a display name in the terminal field?

- Linux-PAM 1.7.3 [`_pam_types.h`](https://github.com/linux-pam/linux-pam/blob/v1.7.3/libpam/include/security/_pam_types.h)
  assigns `PAM_TTY` (3), `PAM_RHOST` (4) and `PAM_XDISPLAY` (11).
  The [standard item descriptions](https://github.com/linux-pam/linux-pam/blob/v1.7.3/doc/man/pam_item_types_std.inc.xml)
  leave the request's origin unknown when `PAM_RHOST` is null. Pamlume
  performs no name resolution or locality check.
- Linux-PAM [issue #546](https://github.com/linux-pam/linux-pam/issues/546)
  and [merged clarification #547](https://github.com/linux-pam/linux-pam/pull/547)
  explain why older applications may set `PAM_TTY` to a display name.
  The [Linux-PAM extension](https://github.com/linux-pam/linux-pam/blob/v1.7.3/doc/man/pam_item_types_ext.inc.xml)
  defines `PAM_XDISPLAY` independently. Neither accessor falls back to
  the other item or reads the environment.
- The tagged [item implementation](https://github.com/linux-pam/linux-pam/blob/v1.7.3/libpam/pam_item.c)
  stores these strings separately. [`pam_get_item`](https://github.com/linux-pam/linux-pam/blob/v1.7.3/doc/man/pam_get_item.3.xml)
  returns PAM-owned storage. After checking success Pamlume maps null to
  `None` and [copies each present C string](https://doc.rust-lang.org/1.88.0/std/ffi/struct.CStr.html#impl-ToOwned-for-CStr)
  into a `CString`, preserving empty strings and non-UTF-8 bytes.

The private stack driver uses the C header constants and checks each
[`pam_set_item`](https://github.com/linux-pam/linux-pam/blob/v1.7.3/doc/man/pam_set_item.3.xml)
result. The consumer checks missing and empty items, distinct non-UTF-8
values, replacement and clearing after a denial, and two rounds on separate
simultaneous handles. A lookup error or mismatch invalidates the cached-user
classification, so the driver rejects the event without logging item bytes.
The existing per-handle transcript still requires zero prompts. These checks
require a disposable VM; compiling the fixture alone cannot verify them.

## 2026-12-20: Explicit username acquisition and pending input

Who owns the reply, and what must happen before a module can resume?

- Linux-PAM 1.7.3 [`pam_get_user`](https://github.com/linux-pam/linux-pam/blob/v1.7.3/doc/man/pam_get_user.3.xml)
  documents prompt precedence, cache updates and PAM ownership. The manual
  synopsis uses a const handle. Both the installed header and tagged
  [`pam_modules.h`](https://github.com/linux-pam/linux-pam/blob/v1.7.3/libpam/include/security/pam_modules.h)
  declare `int pam_get_user(pam_handle_t *, const char **, const char *)`.
  Pamlume follows that mutable-handle declaration and keeps a distinct
  `const char *` output slot. Only success permits reading the slot. A null
  success is `InvalidOutput`; otherwise the module gets an owned copy.
- The [helper implementation](https://github.com/linux-pam/linux-pam/blob/v1.7.3/libpam/pam_item.c#L279-L397)
  accepts even an empty cached name. On a miss it uses `PAM_PROMPT_ECHO_ON`
  with the first non-null prompt: the explicit literal, `PAM_USER_PROMPT`,
  then `login:` in the C locale (the manual shows a trailing space).
  Linux-PAM copies the prompt it needs while waiting. Pamlume borrows the
  prompt only for the call. The helper takes no flags, so dispatch records
  the actual `PAM_SILENT` bit in `Context`. Under silence Pamlume performs
  only passive inspection and maps a missing name to `Silent`.
- The [conversation contract](https://github.com/linux-pam/linux-pam/blob/v1.7.3/doc/man/pam_conv.3.xml)
  requires one response per message on success, with zero `resp_retcode`.
  The application transfers the allocated array and strings to the caller
  for `free`. On failure it cleans up its partial response. Only libpam
  handles that exchange for Pamlume. The application must keep its callback
  and data live, copy any message it needs beyond the call and keep state
  separate for each handle. [Issue #109](https://github.com/linux-pam/linux-pam/issues/109)
  discusses transaction ownership and conversation lifetime. It establishes
  no confirmed fix.
- Only `PAM_CONV_AGAIN` (30) from the helper becomes `Pending`. A raw
  `PAM_INCOMPLETE` (31) remains an error. The module can explicitly return
  31 to suspend a supported operation. See the [historical record](https://github.com/linux-pam/linux-pam/blob/v1.7.3/ChangeLog.old/CHANGELOG#L698-L709)
  and the tagged [dispatcher](https://github.com/linux-pam/linux-pam/blob/v1.7.3/libpam/pam_dispatch.c).
  The application waits, then repeats the same operation with the same
  flags on that handle. The module runs again and must repeat the prompt
  bytes. A changed prompt can abort resumption. The
  [password dispatcher](https://github.com/linux-pam/linux-pam/blob/v1.7.3/libpam/pam_password.c)
  tracks whether the update phase was pending so it can skip preliminary
  on resume. Pamlume saves no execution state and cannot undo side effects.

The private `stack-user` service now specifies ten synthetic transactions.

| Handle | Required behavior |
| --- | --- |
| 1 | Read a cached name, replace it with an empty name, read silently and actively. |
| 2 | Observe silent absence, prompt with literal `%s`, then read the non-UTF-8 reply silently. |
| 3 | Let `None` select the application's `PAM_USER_PROMPT`. |
| 4 | Use an explicit empty prompt and cache an empty reply. |
| 5 | Cancel the default prompt with `PAM_CONV_ERR`. |
| 6 | Resume authentication with the original prompt and supply the reply. |
| 7 | End the handle while input is pending. |
| 8 | Change the prompt on resume and require `PAM_ABORT` without another conversation. |
| 9 | Suspend password update and resume only that phase. No token is involved. |
| 10 | While 6 waits, return 99 from a separate conversation. Require `PAM_CONV_ERR` and no cached user. |

[Linux-PAM 1.7.3](https://github.com/linux-pam/linux-pam/blob/v1.7.3/libpam/pam_item.c)
maps unknown conversation codes to `PAM_CONV_ERR` before returning from
`pam_get_user`. The scripted tests also inject `Error::UnknownStatus`
directly to cover a helper that returns an unknown code to Pamlume.

The consumer compares each acquired name with the expected bytes and a
fresh `cached_user()` snapshot. The driver also checks `PAM_USER` after
each operation. Event class 4 denotes the synthetic non-UTF-8 name at
callback entry. Acquisition of a name yields `PAM_PERM_DENIED` in this
fixture; only the password preliminary check returns success. `visible`
counts simulated prompts shown to the user. The final `prompts` row counts
conversation callback invocations, including delivery of a pending reply.
The extended transcript expects 18 events, 17 operations, 11 invocations
and 9 visible prompts. These are test expectations. Native confirmation requires
the disposable VM and applies only to the tested operations and image.

## 2026-12-20: Display-only messages

How can a module submit literal bytes without taking ownership of a reply?

- Linux-PAM 1.7.3 [`pam_ext.h`](https://github.com/linux-pam/linux-pam/blob/v1.7.3/libpam/include/security/pam_ext.h)
  defines `pam_info` and `pam_error` as macros that pass a null `char **`
  to the variadic [`pam_prompt`](https://github.com/linux-pam/linux-pam/blob/v1.7.3/doc/man/pam_prompt.3.xml).
  [`_pam_types.h`](https://github.com/linux-pam/linux-pam/blob/v1.7.3/libpam/include/security/_pam_types.h)
  assigns `PAM_TEXT_INFO` (4) and `PAM_ERROR_MSG` (3). The installed headers
  agree. The [application guide](https://github.com/linux-pam/linux-pam/blob/v1.7.3/doc/adg/Linux-PAM_ADG.xml)
  instructs modules to suppress messages under `PAM_SILENT`. The helper
  takes no flags, so both methods check the current dispatch before calling it.
- [`pam_vprompt`](https://github.com/linux-pam/linux-pam/blob/v1.7.3/libpam/pam_vprompt.c)
  formats the message with `vasprintf`, invokes the conversation once and
  returns its code. A fixed `%s` takes one [borrowed C string](https://doc.rust-lang.org/1.88.0/std/ffi/struct.CStr.html#method.as_ptr).
  Neither the wrapper nor this helper clips the message to `PAM_MAX_MSG_SIZE`
  (512). Allocation can fail and applications may impose their own limits.
  Libpam can issue generic syslog diagnostics on conversation failure.
- The [`pam_conv` contract](https://github.com/linux-pam/linux-pam/blob/v1.7.3/doc/man/pam_conv.3.xml)
  requires an allocated response array on success. A display-only reply
  string may be null. With no output requested, this libpam overwrites and
  frees any supplied string and frees the array. Historical `pam_vprompt`
  leak fixes [a4f79c12525](https://github.com/linux-pam/linux-pam/commit/a4f79c12525ff134ef9bcd141f7b5223e9772b9b)
  and [cde46e48b82](https://github.com/linux-pam/linux-pam/commit/cde46e48b824a65d2697c20747167e40cf533c3a)
  concern that cleanup. [PR #2](https://github.com/linux-pam/linux-pam/pull/2)
  and [c8dc2b4](https://github.com/linux-pam/linux-pam/commit/c8dc2b4c2045bb44a038356751e0f0428afe1171)
  concern an input consumer in `pam_exec` that received success with a null
  reply. Pamlume never reads or retains a display response.

`stack-message` uses one required authentication rule and a fixed synthetic
user. The C application checks one message, its style and every byte without
printing it. Success supplies a zeroed one-entry array, with a disposable
string for the empty message only. Pending and failure supply no allocation.
`prompts` counts conversation calls, none of which asks for input. `visible`
counts simulated displays on acceptance or initial suspension; the application
counts a resumed request only once. This policy gives no presentation guarantee.

| Handle | Required sequence | Operations | `prompts` | `visible` |
| --- | --- | ---: | ---: | ---: |
| 1 | Suppress then accept info and error separately. Check literal percent sequences, non-UTF-8 bytes, empty text, 513 bytes and repeated info. | 7 | 5 | 5 |
| 2 | Suspend info, then resume with the same flags, style and bytes. | 2 | 2 | 1 |
| 3 | End the handle with an error message pending. | 1 | 1 | 1 |
| 4 | Cancel, recover, report buffer failure and raw incomplete, recover, then abort. | 6 | 6 | 2 |

Only `PAM_SUCCESS` means `Accepted`. The fixture returns `PAM_PERM_DENIED`
for acceptance and `PAM_AUTHINFO_UNAVAIL` for silence. Only `PAM_CONV_AGAIN`
means `Pending`, for which this fixture returns `PAM_INCOMPLETE`. A synthetic
raw `PAM_INCOMPLETE` remains `Error::Pam` and the fixture returns `PAM_AUTH_ERR`.
It passes through `PAM_CONV_ERR`, `PAM_BUF_ERR` and `PAM_ABORT`, ending the
last transaction on [abort](https://github.com/linux-pam/linux-pam/blob/v1.7.3/doc/man/pam_authenticate.3.xml).
Each handler status and application result is checked separately.

Expected totals: 16 events, 16 operations, 14 conversation calls and 9
simulated displays for `stack-message`. The 12 private services together
require 57 events and 53 operations on 24 handles, alongside 10 direct cases
and 31 compile cases. Native results require verification in a disposable VM.

## 2026-12-20: Named transaction environment variables

How can a module distinguish an empty value from a deletion and keep a
snapshot after the entry changes?

- Linux-PAM 1.7.3 [`_pam_types.h`](https://github.com/linux-pam/linux-pam/blob/v1.7.3/libpam/include/security/_pam_types.h)
  declares `const char *pam_getenv(pam_handle_t *, const char *)` and
  `int pam_putenv(pam_handle_t *, const char *)`. Both take a mutable
  handle. The installed declarations agree.
- [`pam_getenv`](https://github.com/linux-pam/linux-pam/blob/v1.7.3/doc/man/pam_getenv.3.xml)
  returns a pointer into PAM-owned storage. With exclusive access to the
  handle, Pamlume [copies the C string](https://doc.rust-lang.org/1.88.0/std/ffi/struct.CStr.html#impl-ToOwned-for-CStr)
  before another call can invalidate it. Empty values stay present. A null
  pointer supplies no error code: `Ok(None)` cannot establish absence.
- [`pam_putenv`](https://github.com/linux-pam/linux-pam/blob/v1.7.3/doc/man/pam_putenv.3.xml)
  takes `name=value` for an assignment, `name=` for an empty value and a
  bare name for removal. The [implementation](https://github.com/linux-pam/linux-pam/blob/v1.7.3/libpam/pam_env.c)
  splits at the first `=`, copies assignments and can discard the old
  entry before copying its replacement. There is no rollback guarantee.
  Removing a missing entry returns `PAM_BAD_ITEM` (29) and can log its name.
  Pamlume preserves this status and other native failures in `EnvError::Native`.
- [PR #611](https://github.com/linux-pam/linux-pam/pull/611) and
  [da484d7243](https://github.com/linux-pam/linux-pam/commit/da484d7243a18c5b3a572274d08c9f8f1b7f7b1d)
  address historical size handling. Linux-PAM 1.7.3 includes that fix.
  Pamlume independently limits each input to `c_int::MAX` bytes including
  NUL. It rejects empty names and names containing `=` before either helper.
  Checked arithmetic includes the separator for assignments, and
  [`try_reserve_exact`](https://doc.rust-lang.org/1.88.0/std/vec/struct.Vec.html#method.try_reserve_exact)
  reserves the temporary bytes once. Local size and reservation errors are
  `EnvError::Buffer`. The snapshot copy still has the usual allocation
  abort limitation.
- The [`pam_exec` manual](https://github.com/linux-pam/linux-pam/blob/v1.7.3/modules/pam_exec/pam_exec.8.xml)
  describes passing the PAM environment to a child and warns that users
  may control it. Treat reads as untrusted. Use trusted keys and ordinary
  non-secret values. These methods neither enumerate variables nor use
  the process environment.

The private `stack-env` service has one required account rule. Two threads
use separate live handles and meet inside each callback. C seeds a longer
name with distinct bytes on each handle. Rust checks this value and the
absence of its shorter prefix. A PAM-only lookup of the sandbox's process
sentinel also has to return null. The application checks the longer name,
the shorter entry and the unchanged process environment after every call.

| Flags | Required observation on each handle |
| ---: | --- |
| 0 | All three methods reject malformed names. Rust sets the shorter entry to an empty value and C reads it. |
| 32768 | Under silence, Rust replaces the empty value with distinct bytes containing spaces, equals signs and non-UTF-8 data. C reads the replacement. |
| 32769 | Still silent, Rust replaces and removes the entry, checks both snapshots and requires `BAD_ITEM` on a second removal. C checks that the entry is gone. |

For this service the numeric event fields are operation 2 (account), tag
65 (A), flags, decoded detail (0, 0, 1), user class (1 or 3) and status 6
(`PAM_PERM_DENIED`). Results carry operation 2, flags and status 6. Each
handle requires three events, three results and one `prompts 0` row.
The expected totals for all 13 services are 63 events and 59 operations
on 26 handles. Native confirmation requires a disposable VM. These checks
do not establish behavior on older Linux-PAM releases.

## 2026-12-20: Private transaction data

Who can prove the type of module data and who owns its cleanup?

- Linux-PAM 1.7.3 [`pam_modules.h`](https://github.com/linux-pam/linux-pam/blob/v1.7.3/libpam/include/security/pam_modules.h#L21-L28)
  declares `pam_set_data` with a mutable handle, `const char *` name,
  `void *` data and `void (*)(pam_handle_t *, void *, int)` cleanup.
  `pam_get_data` takes a const handle, `const char *` name and `const void **`
  output. The [registration manual](https://github.com/linux-pam/linux-pam/blob/v1.7.3/doc/man/pam_set_data.3.xml)
  allows other modules to see the data. The [lookup manual](https://github.com/linux-pam/linux-pam/blob/v1.7.3/doc/man/pam_get_data.3.xml)
  provides no type or writer identity. Reading even a marker in an unknown
  allocation would already require proof that the read is valid.
- [PR #780](https://github.com/linux-pam/linux-pam/pull/780#issuecomment-2029698899)
  explains why a present null differs from absence. Only `PAM_NO_MODULE_DATA`
  (18) means `Ok(None)`. A successful null is `Error::InvalidOutput` since
  Pamlume always registers a non-null pointer. On every other failure it
  preserves the known status or unknown integer without consulting the slot.
  Both operations require an unsafe caller. The integration must control
  every writer and prove the returned pointer still identifies the exact
  live `T` from this registration, with matching build, ABI and allocator.
  A [higher-ranked closure](https://doc.rust-lang.org/1.88.0/reference/trait-bounds.html#higher-ranked-trait-bounds)
  keeps the shared borrow inside one read with exclusive access to the handle.
- [`Box::into_raw`](https://doc.rust-lang.org/1.88.0/std/boxed/struct.Box.html#method.into_raw)
  yields an aligned non-null pointer, including for a zero-sized value.
  [`Box::from_raw`](https://doc.rust-lang.org/1.88.0/std/boxed/struct.Box.html#method.from_raw)
  must reclaim the original box exactly once. In the tagged
  [implementation](https://github.com/linux-pam/linux-pam/blob/v1.7.3/libpam/pam_data.c#L60-L163)
  a rejected candidate stays with the caller. Pamlume drops it before
  decoding a nonzero result, including unknown codes. On replacement PAM
  calls the previous cleanup with `PAM_DATA_REPLACE | PAM_SUCCESS` before
  assigning the new pointer. No aliases may survive replacement or end.
  The key and argument bytes must remain valid independently of those values.
- [`pam_end`](https://github.com/linux-pam/linux-pam/blob/v1.7.3/libpam/pam_end.c#L27-L40)
  normally cleans data before releasing handlers. However,
  [setting `PAM_SERVICE`](https://github.com/linux-pam/linux-pam/blob/v1.7.3/libpam/pam_item.c#L41-L55)
  can cause [dispatch](https://github.com/linux-pam/linux-pam/blob/v1.7.3/libpam/pam_dispatch.c#L347-L351)
  to [release existing handlers](https://github.com/linux-pam/linux-pam/blob/v1.7.3/libpam/pam_handlers.c#L405-L424)
  earlier. Keep the service fixed by default. All paths, including direct callers,
  must keep the module, allocator and destructor code resident through final
  cleanup. The [`pam_end` manual](https://github.com/linux-pam/linux-pam/blob/v1.7.3/doc/man/pam_end.3.xml)
  describes `PAM_DATA_SILENT`. Cleanup still drops the box. Use only quiet,
  non-secret values with independent destructors. No cleanup order between
  keys or secret erasure is guaranteed.

Keep each transaction exclusive, with no re-entry from readers, destructors
or panic hooks. A thread handoff requires synchronization and a valid cleanup
thread. Exclude use and cleanup after a multithreaded fork in the child
before exec. The private C cleanup callback ignores the handle and flags.
It uses the same ordinary unwind and secondary payload guards as dispatch.
It returns no status, cannot roll back replacement and cannot prevent aborts
or silence the panic hook. Rust-only tests cover failed ownership transfers,
reads, cleanup flags, zero-sized values and destructor and payload panics.

### Private `stack-data` expectation

The verified policy contains only `account required /fixture.so A stack-data`.
The driver creates two fresh transactions, one per thread. It keeps each
service fixed through `pam_end`. Only that fixture writes
`pamlume.fixture.marker`, always as its own `Marker`. This closed set of
writers and the pinned cleanup path are essential to its unsafe calls.
The driver checks module identity, flags, synthetic user and process
environment. The consumer rechecks service and cached user on every call.

| Flags | Required observation |
| ---: | --- |
| 0 | The name is absent. Register and read an unused marker for user class 1 on handle 1 and class 3 on handle 2. |
| 32768 | Read that handle's unused marker and replace it with a used marker. Its predecessor's drop count must go from zero to one. |
| 32769 | The driver swaps user classes. Verify the old used marker, replace it and check its drop count. Read a fresh unused marker for the new identity. |

Each handle must report three numeric account events (operation 2, tag 65,
detail 0, 0, 1), three results, denial (6) throughout and `prompts 0`.
The totals for 14 services are 69 events and 65 operations on 28 handles.
These are expectations for a disposable VM. The transcript observes
replacement but cannot by itself prove final destruction or native refusal.

## 2026-12-20: Current token during authentication

Which entry may use the token, and how long can it borrow the bytes?

- Linux-PAM 1.7.3 [standard items](https://github.com/linux-pam/linux-pam/blob/v1.7.3/doc/man/pam_item_types_std.inc.xml#L94-L123)
  describe `PAM_AUTHTOK` as the most recent token passed along the authentication
  stack. Password changes have different semantics, including a separate old
  token. Pamlume permits the authentication token methods only in `pam_sm_authenticate`.
  Dispatch derives permission from the entry itself. Even `pam_sm_setcred`
  gets `WrongCallback` on a token request.
  The [authentication manual](https://github.com/linux-pam/linux-pam/blob/v1.7.3/doc/man/pam_sm_authenticate.3.xml)
  requires the module to honor `PAM_DISALLOW_NULL_AUTHTOK`. Pamlume
  exposes the flag and leaves the authentication decision to the module.
- The installed and tagged [`_pam_types.h`](https://github.com/linux-pam/linux-pam/blob/v1.7.3/libpam/include/security/_pam_types.h#L128-L181)
  assign `PAM_AUTHTOK` (6). `pam_get_item` takes a const handle and `const void **`;
  `pam_set_item` takes a mutable handle and `const void *`. The
  [lookup manual](https://github.com/linux-pam/linux-pam/blob/v1.7.3/doc/man/pam_get_item.3.xml)
  reserves token reads for modules. The [implementation](https://github.com/linux-pam/linux-pam/blob/v1.7.3/libpam/pam_item.c#L224-L235)
  can supply a null item on success. A passive miss yields `None`, including
  after clearing. A present empty string still invokes the reader.
- [`pam_ext.h`](https://github.com/linux-pam/linux-pam/blob/v1.7.3/libpam/include/security/pam_ext.h#L77-L79)
  and the installed header declare `int pam_get_authtok(pam_handle_t *, int,
  const char **, const char *)`. The [manual](https://github.com/linux-pam/linux-pam/blob/v1.7.3/doc/man/pam_get_authtok.3.xml)
  documents PAM ownership and `use_first_pass`. The [helper](https://github.com/linux-pam/linux-pam/blob/v1.7.3/libpam/pam_get_authtok.c#L119-L211)
  reuses a non-null item. The [dispatcher](https://github.com/linux-pam/linux-pam/blob/v1.7.3/libpam/pam_dispatch.c#L107-L113)
  supplies the module arguments for the duration of the callback.
  A miss with `use_first_pass` returns `PAM_AUTH_ERR`
  (7) during authentication. Otherwise it can issue one `PAM_PROMPT_ECHO_OFF`
  request, formatting an explicit prompt through a fixed `%s` or choosing
  the native default for null. A failed conversation, including `PAM_CONV_ERR`
  or `PAM_CONV_AGAIN`, becomes `PAM_AUTHTOK_ERR` (20). Pamlume cannot recover
  the original cause. It neither retries nor reports pending input. Under
  `PAM_SILENT` it bypasses the helper entirely and maps a passive miss to
  `Silent`. A null success from the helper is `Access(Error::InvalidOutput)`.
- On success each non-null pointer must satisfy Rust 1.88.0
  [`CStr::from_ptr`](https://doc.rust-lang.org/1.88.0/std/ffi/struct.CStr.html#method.from_ptr)
  through the read. A [higher-ranked closure](https://doc.rust-lang.org/1.88.0/reference/trait-bounds.html#higher-ranked-trait-bounds)
  and exclusive context borrow keep the view inside `read` and exclude
  overlapping mutations. The view has no formatting, cloning or thread
  transfer traits. `expose_bytes()` borrows the original bytes without NUL.
  A caller can still copy or disclose the bytes. Pamlume retains no token
  and cannot erase caller storage or control a host panic hook.
- [`pam_set_item`](https://github.com/linux-pam/linux-pam/blob/v1.7.3/doc/man/pam_set_item.3.xml)
  copies a non-null input. Its [token path](https://github.com/linux-pam/linux-pam/blob/v1.7.3/libpam/pam_item.c#L83-L97)
  can overwrite the old contents before [allocation](https://github.com/linux-pam/linux-pam/blob/v1.7.3/libpam/pam_item.c#L16-L25)
  fails. Null clears the item. Keep input, callback arguments and response
  allocations independent of replaced storage. No rollback is promised.
  [`pam_authenticate`](https://github.com/linux-pam/linux-pam/blob/v1.7.3/libpam/pam_auth.c#L24-L44)
  calls [`_pam_sanitize`](https://github.com/linux-pam/linux-pam/blob/v1.7.3/libpam/pam_misc.c#L212-L224)
  on a fresh attempt and after a result other than `PAM_INCOMPLETE`. Modules
  must decide how to handle changes of identity, reuse and repeated attempts.

### Private service expectations

`stack-full` requires all four operations to reject each credential, account,
session and password callback, including both phases, without invoking a
reader or prompting. Its original transcript stays unchanged. The two new
services each use a single required authentication rule and a fresh handle.
Each call starts with an absent token and must produce one owned callback
event and one application result, both `PAM_PERM_DENIED` (6). The driver
checks flags and each expected conversation, including style and literal
prompt bytes. Only synthetic markers enter the response allocations.

| Service | Flags | Required checks | Conversations |
| --- | ---: | --- | ---: |
| `stack-token` | 32768 | Silent miss, empty assignment, replacement with non-UTF-8 bytes, cached reads, explicit clear and miss. | 0 |
| `stack-token` | 0 | Literal percent sequences, acquisition, passive read and native reuse. | 1 |
| `stack-token` | 1 | Cancellation maps to 20. No reader or cached value. | 1 |
| `stack-token` | 1048576 | `PAM_CONV_AGAIN` maps to 20. Preserve the unknown flag bit. | 1 |
| `stack-token` | 1048577 | Fresh attempt with the native prompt, new marker, passive read and reuse. | 1 |
| `stack-first` | 0 | With `use_first_pass`, require 7 on a miss, set a marker and acquire it from cache. | 0 |

Expected totals for 16 services: 75 events and 71 application calls on
30 handles. The two new services add six events, six results and four
conversations. These are disposable-guest expectations. Rust-only checks
cover status conversion, unspecified failure slots and a reader unwind.
Compilation and transcript tests cannot establish native behavior or erasure.

## 2026-12-21: Literal warnings

What can `Context::warning` request, and what can a test observe?

- Linux-PAM 1.7.3 [`pam_ext.h`](https://github.com/linux-pam/linux-pam/blob/v1.7.3/libpam/include/security/pam_ext.h)
  and the installed header declare `void pam_syslog(const pam_handle_t *,
  int, const char *, ...)`. The [manual](https://github.com/linux-pam/linux-pam/blob/v1.7.3/doc/man/pam_syslog.3.xml)
  describes printf formatting. Pamlume passes a fixed `%s` and one
  [borrowed C string](https://doc.rust-lang.org/1.88.0/std/ffi/struct.CStr.html#method.as_ptr).
  It calls the helper once even under `PAM_SILENT`, without a conversation,
  retry or delivery result. Callers must exclude identities, secrets,
  untrusted text and line breaks. Literal formatting provides no confidentiality.
- The [implementation](https://github.com/linux-pam/linux-pam/blob/v1.7.3/libpam/pam_syslog.c)
  adds module, service and phase information and uses `LOG_AUTHPRIV`.
  The [handler loader](https://github.com/linux-pam/linux-pam/blob/v1.7.3/libpam/pam_handlers.c)
  strips `.so` from the fixture name. On the reference Arch glibc image,
  `sys/syslog.h` defines `LOG_WARNING` as 4 and `LOG_AUTHPRIV` as 80.
  Pamlume supplies 4. The expected syslog priority field is `<84>`.

In a disposable VM, `stack-message` first requires the existing namespace
checks, a private tmpfs at `/dev` and an absent `/dev/log`. Only handle 1
binds a Unix datagram receiver there. Each selector 200 call (one silent,
two ordinary) must yield exactly one packet with that priority and the full
suffix `fixture(stack-message:auth): probe %s %% %m ` followed by byte `0xff`.
After every operation the queue must be empty. The driver uses `MSG_DONTWAIT`
and `MSG_TRUNC` to reject missing, extra or oversized packets without printing
their contents.

The driver closes and unlinks the receiver before the later handles exercise
pending and failed conversations. Selector 200 repeats without a receiver.
The same status checks and transcript still require 16 operations, 14
conversation calls and 9 simulated displays. These are guest expectations.
They establish no delivery, routing or retention guarantee for a system logger.

## 2026-12-21: Module residency and final dispatch

Why does the application have to rule out another dispatch even when the
service name still matches?

- In Linux-PAM 1.7.3, [assigning `PAM_SERVICE`](https://github.com/linux-pam/linux-pam/blob/v1.7.3/libpam/pam_item.c#L41-L55)
  can mark handlers for reinitialization even for the same label. A later
  [dispatch](https://github.com/linux-pam/linux-pam/blob/v1.7.3/libpam/pam_dispatch.c#L346-L351)
  can [release the original handlers](https://github.com/linux-pam/linux-pam/blob/v1.7.3/libpam/pam_handlers.c#L405-L424).
  A service snapshot cannot establish the history of assignments or the
  origin of a data pointer.
- [`pam_end`](https://github.com/linux-pam/linux-pam/blob/v1.7.3/libpam/pam_end.c#L27-L40)
  runs [registered data cleanups](https://github.com/linux-pam/linux-pam/blob/v1.7.3/libpam/pam_data.c#L144-L164)
  before releasing handlers. This ordering cannot protect a callback
  whose module was already unloaded. `PAM_DATA_SILENT` still requires quiet
  destruction. No order across keys or secret erasure is promised.
- The Linux [`dlopen` manual](https://man7.org/linux/man-pages/man3/dlopen.3.html)
  describes `RTLD_NODELETE` and why a successful `dlclose` alone cannot
  establish that an object was unloaded. Verify the actual loaded ELF
  object's `DF_1_NODELETE` flag and its identity separately. Neither proves
  pointer provenance, dependency residency or control of the handler list.

The [final-dispatch exception](../README.md#final-dispatch-only) initially
targeted only the [reference Arch Linux x86-64 build](#native-test-prerequisites);
for the subsequent extension to all four qualified x86-64 glibc Linux-PAM
`1.7.x` runtime library sets with Rust probes, see
[Cross-distro module residency](#2026-12-21-cross-distro-module-residency)
below. It requires proof of every reader and writer from handle creation through
`pam_end`, excluding foreign readers and writers even via interposers.
Audit every transport intermediary for preservation of the exact pointer,
status, ownership and exactly-once cleanup semantics. It must never inspect,
dereference, retain or substitute the object. An ordinary caller cannot
infer any of this from a successful call.

The same module build, ABI, allocator, destructor and all dependencies must
remain resident independently of PAM's handler references from before the
first typed access (including misses) until final cleanup returns. Never
reload handlers. One thread owns the handle throughout, with no transfer,
re-entry or child access, including cleanup. A helper launched before the
first registration attempt must finish before that attempt. From the first
attempt, successful or otherwise, until `pam_end` returns, no fork or spawn
is permitted.

The reviewed C controls on two guest kernels compared an unloadable module
on a fixed service with a pinned module. The pinned cases checked continuation
of the original handler chain and cleanup after same-label, different-label
and refused assignments. These observations apply only to that handler list
and caller sequence.

The application and all handlers must enforce the limit of one attempt per
handle. It must follow successful registration, occur inside the already
selected final dispatch and finish before the consuming callback begins.
No alias or Rust `Context` may span it. Even an identical or failed attempt
ends normal use of the datum. Allow only inspection and consumption for
discard, then quiet cleanup. No new registration or replacement, fresh
query or interaction is permitted. Neither prior identity nor old state
may justify any effect, including a grant or transfer. Unrelated handlers
may return independent statuses. On every outcome the application
proceeds directly to `pam_end` without dispatching again, closing a session,
refreshing, retrying, resuming or restoring the service.

The Rust checks must independently confirm the exact loaded object, successful
registration, observation of the same inert marker ID and exactly one matching
cleanup, including silent cleanup. An ID is diagnostic only and must trigger
no grant or other effect. Keep the ordinary unload control on a fixed service.
These are expectations for isolated guests, with no Rust result or broader
loader, platform or production guarantee implied.

## 2026-12-21: Cross-distro module residency

The two-module PAM lifetime and residency harness (unmodified
`export_module!(Probe: Account, Session)`, inert non-NODELETE C `/guard.so`
with zero `pam_set_data`/`pam_get_data` symbols, ordinary non-NODELETE Rust
unload control, 9-mode pinned two-module stack and dedicated post-`pam_end`
missing-Drop control) extends the [final-dispatch exception](../README.md#final-dispatch-only)
expectations across four x86-64 glibc Linux-PAM `1.7.x` runtime library sets
in offline Arch-launched KVM guests (`6.18.68-2-lts`):

- Arch (`pam 1.7.3-1`, `glibc 2.44+r95+ga19add984c22-1`)
- Fedora 44 (`pam 1.7.2-2.fc44`, `glibc 2.43-9.fc44.x86_64`)
- Debian testing (`libpam0g 1.7.0-8`, `libc6 2.43-7`)
- Ubuntu 26.10 (`libpam0g 1.7.0-5ubuntu4`, `libc6 2.44-1ubuntu2.1`)

Each guest verifies in-sandbox via `SHA256File` and `dladdr` that
`pam_start_confdir`, `pam_get_data`, `pam_set_data` and `pam_end` resolve from
the exact staged vendor `libpam.so.0` (with Arch `libpam.so.0` omitted from
non-Arch guest images, and Arch `libmd 1.3.0-1` staged solely for Fedora's
test-driver digest check). All binaries are compiled on Arch x86-64 and
checked via `readelf -WV` against target glibc symbol ceilings (`<= 2.43` for
Fedora 44 and Debian testing; `<= 2.44` for Arch and Ubuntu 26.10).

In each run, the non-NODELETE ordinary Rust build runs 6 fixed-service handles
across 4 batches (`count` 1 and 2 × `FIXED` and `ABANDON`), verifying 4
complete unloads to `resident=0` on final batch close while the 2 overlapping
handles stay resident until handle 0 closes (48 ordinary handle cleanups
across 32 complete unloads to `resident=0` and 16 overlapping closes across
8 runs). The `DF_1_NODELETE` pinned build runs 27 handles across 9 modes
(`FIXED`, `ABANDON`, `SAME`, `CHANGED`, `REFUSED`, `PENDING`, `ERROR`,
`GUARD_FAIL`, `REG_FAIL`), requiring 24 teardown drops during `pam_end` and 3
controlled local drops before `set_data` (`REG_FAIL`, passing `PAM_SYSTEM_ERR`
to `pam_end` with zero guard or session invocations).

These measurements qualify matched runtime library sets inside offline VMs,
not full vendor operating systems or native distro builds. `REG_FAIL` models
non-registration locally rather than injecting a native `pam_set_data` OOM
error. Ubuntu 22.04 (`1.4.0-11ubuntu2.8`, missing upstream `50ab1eda`/`v1.5.0`
and `4e8af902`/`v1.6.0`) and Ubuntu 24.04 (`1.5.3-5ubuntu5.7`, includes
`50ab1eda` but missing `4e8af902`) remain excluded (see
[docs/provenance.md](provenance.md#excluded-ubuntu-lts-builds-verified-2026-12-21-utc)).


### 2026-12-21: Full-OS install and rollback (Arch Linux and Fedora 44)

Exact-parity baseline (`pam_sm_rust`, `DF_1_NODELETE=false`) and candidate
(`pamlume 0.1.0`, `DF_1_NODELETE=true`) consumer packages were qualified across
four offline UEFI KVM guests (`-accel kvm -nic none -snapshot`) on Arch Linux
(`pam 1.7.3-1`, 92 signature-verified runtime packages) and Fedora 44
(`pam 1.7.2-1.fc44`, 172 signature-verified GA packages, enforcing SELinux
with `irlume_runtime_t` and zero AVC denials). Each distro verified four-stage
install, upgrade, rollback, re-upgrade and clean uninstall lifecycles, live
service restarts, real `sudo` invocation, all eight `pam_setcred` flag
combinations, explicit `yes` consent, in-stack `pam_irlume.so` load and
residency, and daemon-stopped password fallback without socket reactivation.

### 2026-12-21: Controlled physical hardware acceptance (Fedora 44 and Arch Linux)

Owner-approved physical hardware acceptance compared exact-parity baseline and
candidate packages head-to-head on Fedora 44 KDE (`pam 1.7.2-2.fc44`,
enforcing SELinux, RGB-only camera, fingerprint reader, hardware TPM 2.0 with
armed keyring unlock) and CachyOS/Arch (`pam 1.7.3-1.1`, paired RGB+IR camera,
hardware TPM 2.0, isolated PAM test service without modifying system PAM
stacks). Automated matrices and owner-attended desktop lock/login trials
confirmed matching fallback timing, live face grants, live TPM keyring reseal,
zero SELinux AVC denials, zero coredumps, verified dual recovery access, and
clean rollback back to the signed baseline release on both hosts.

## Development guest matrix

On 2026-12-22, the module runner used clean checkouts of the revisions
below in disposable offline guests. Each row links the exact package and
file inventory and lists the number of runner tests per compiler. Use
the [multi-profile procedure at `b73d62a`](https://github.com/archledger/pamlume/blob/b73d62a9907ec855ef63f725fa299621856f3628/docs/qualification.md)
with the source revision in each row. The earlier
[Arch-only instructions](https://github.com/archledger/pamlume/blob/bb9c1e04647ef29be597889f46cd902e2796a910/docs/qualification.md)
omit the other guests' selectors. The [release support record](support.md#v010)
remains separate.

| Guest profile | PAM | glibc | Source | Runner tests |
| --- | --- | --- | --- | ---: |
| [`arch-x86_64-gnu`](https://github.com/archledger/pamlume/blob/b73d62a9907ec855ef63f725fa299621856f3628/tests/native/profiles/arch-x86_64-gnu.json) | `1.7.3-1` | `2.44+r95+ga19add984c22-1` | [`b73d62a`](https://github.com/archledger/pamlume/commit/b73d62a9907ec855ef63f725fa299621856f3628) | 41 |
| [`arch-1.7.4-x86_64-gnu`](https://github.com/archledger/pamlume/blob/bb9c1e04647ef29be597889f46cd902e2796a910/tests/native/profiles/arch-1.7.4-x86_64-gnu.json) | `1.7.4-1` | `2.44+r95+ga19add984c22-1` | [`bb9c1e0`](https://github.com/archledger/pamlume/commit/bb9c1e04647ef29be597889f46cd902e2796a910) | 40 |
| [`debian-forky-x86_64-gnu`](https://github.com/archledger/pamlume/blob/978e8bcfd38fd1763bbbb72ca882e61b89841067/tests/native/profiles/debian-forky-x86_64-gnu.json) | `1.7.0-8` | `2.43-9` | [`978e8bc`](https://github.com/archledger/pamlume/commit/978e8bcfd38fd1763bbbb72ca882e61b89841067) | 40 |
| [`debian-forky-aarch64-gnu`](https://github.com/archledger/pamlume/blob/5f1b082b8db9365fa28a410f336cf60adf3db014/tests/native/profiles/debian-forky-aarch64-gnu.json) | `1.7.0-8` | `2.43-9` | [`5f1b082`](https://github.com/archledger/pamlume/commit/5f1b082b8db9365fa28a410f336cf60adf3db014) | 40 |
| [`ubuntu-26.10-x86_64-gnu`](https://github.com/archledger/pamlume/blob/7794678d3b95e93d687601d0c9000c76d5bd8660/tests/native/profiles/ubuntu-26.10-x86_64-gnu.json) | `1.7.0-5ubuntu4` | `2.44-1ubuntu2.2` | [`7794678`](https://github.com/archledger/pamlume/commit/7794678d3b95e93d687601d0c9000c76d5bd8660) | 40 |
| [`fedora-44-x86_64-gnu`](https://github.com/archledger/pamlume/blob/19e6b37b4e168189bbf3f452fe472c59f83d1c88/tests/native/profiles/fedora-44-x86_64-gnu.json) | `1.7.2-1.fc44` | `2.43-2.fc44` | [`19e6b37`](https://github.com/archledger/pamlume/commit/19e6b37b4e168189bbf3f452fe472c59f83d1c88) | 41 |

All 24 combinations passed across the six guest profiles, Rust 1.88.0
and stable 1.100.1, and debug and release builds. No optional features
were enabled. The Arch reference passed with both default and explicit
selection. Each other guest required its own explicit ID. After changes
to loader validation, Arch 1.7.4 passed again at `b73d62a` with 41 runner
tests per compiler. The count of 24 excludes these repeat runs.

- Arch, Debian x86-64 and Ubuntu ran in x86-64 KVM guests with kernel
  `7.3.9-arch1-1`. The Debian and Ubuntu images used their own unpacked
  vendor userlands. The Arch 1.7.4 test replaced the signed PAM package
  in the reference image. See the [Arch testing package](https://archlinux.org/packages/core-testing/x86_64/pam/),
  [Debian Forky package](https://packages.debian.org/forky/libpam0g)
  and [Ubuntu package](https://packages.ubuntu.com/stonking/libpam0g).
- Fedora used a disposable Fedora Cloud 44-1.7 UEFI KVM guest with kernel
  `6.19.10-300.fc44.x86_64` and SELinux enforcing before and after the run.
  The [GA package](https://packages.fedoraproject.org/pkgs/pam/pam/fedora-44.html)
  came from the verified offline RPM payload. Updated Fedora builds such
  as `1.7.2-2.fc44` need their own runs for these operations.
- Debian ARM64 used the matching Forky userland and kernel
  `7.3.9+deb14-arm64`. QEMU 11.1.4 emulated a Cortex-A76 on the
  `virt` machine using TCG inside an x86-64 KVM guest. The Rust and C
  tools, loader, probes and modules ran inside the ARM64 system.
  This gives no native ARM timing or hardware evidence.

### Preflight and controls

Both Rust [1.88.0](https://github.com/rust-lang/rust/blob/1.88.0/src/doc/rustc/src/platform-support.md)
and [1.100.1](https://github.com/rust-lang/rust/blob/1.100.1/src/doc/rustc/src/platform-support.md)
list `x86_64-unknown-linux-gnu` and `aarch64-unknown-linux-gnu` as Tier 1
with host tools. Before registration, the ARM64 guest built the C
driver with GCC and release consumers with each Rust toolchain at
[`27d423c`](https://github.com/archledger/pamlume/commit/27d423c0b28f66dc30896193de142df0c3ec7875).
The full module exported six callbacks and the renamed session consumer
exported exactly two. The driver and consumers all had ELF machine 183
(AArch64). These were build-only checks.

Before any fixture ran, the
[previous profile registry](https://github.com/archledger/pamlume/commit/eb55908d672cccc59c10194b12157e128d65c0ea)
rejected an unknown ID and the default Arch profile on all five new
images. Arch 1.7.4 and Ubuntu failed the file digest check. Debian on
both CPUs and Fedora failed the architecture or C runtime check. The
runner tests also reject a wrong ELF machine, a missing loader, a
changed runtime digest and discrepancies in the observed headers or
package inventory.

### Operations and limits

Each compiler and build combination passed 62 compile cases
and 26 native cases. The compile lane checked exact symbols before
native execution, including all 15 nonempty group selections in both
consumer editions (2021 and 2024). It required the expected diagnostics
for 20 intentional rejections.

| Cases | Observed behavior |
| --- | --- |
| 10 direct | All six callbacks, flags, error results, byte arguments, ordinary unwind and panic during payload disposal, subsequent independent calls and the renamed session pair |
| 16 private services | Authentication, credential establishment and deletion, account checks, session open and close, password preliminary and update order, early stop, required, sufficient and optional rules |
| Within the private services | Missing, empty and non-UTF-8 items, pending username acquisition and resumption, display and warning formats, token access, prompt counts, independent concurrent handles, environment and transaction data |

All six revisions used identical copies of the driver, fixture, ABI
probes and native declarations linked below.

The [C driver](https://github.com/archledger/pamlume/blob/b73d62a9907ec855ef63f725fa299621856f3628/tests/native/driver.c#L142-L179) checked the private policy,
namespace isolation and loaded object identity. Username acquisition
alone never granted access. In `stack-data`, the
[fixture](https://github.com/archledger/pamlume/blob/b73d62a9907ec855ef63f725fa299621856f3628/tests/consumers/fixture.rs#L218-L266) observed zero drops of the
old value before replacement and one drop when replacement returned.
The new value remained live. The driver checked `pam_end` and direct
`dlclose` results. This does not count final drops or demonstrate immediate
[unmapping](https://man7.org/linux/man-pages/man3/dlopen.3.html).
It cannot establish eligibility for
[final-dispatch storage](https://github.com/archledger/pamlume/blob/b73d62a9907ec855ef63f725fa299621856f3628/README.md#final-dispatch-only).

The [C](https://github.com/archledger/pamlume/blob/b73d62a9907ec855ef63f725fa299621856f3628/tests/native/abi.c#L44-L84)
and [Rust](https://github.com/archledger/pamlume/blob/b73d62a9907ec855ef63f725fa299621856f3628/tests/native/abi.rs#L171-L238)
probes agreed within each guest on 53 observations. Only
`char_signed` differed across CPUs, from 1 on x86-64 to 0 on ARM64,
as expected from [AAPCS64](https://github.com/ARM-software/abi-aa/blob/main/aapcs64/aapcs64.rst)
and Rust's platform definition of `c_char`
([1.88.0](https://github.com/rust-lang/rust/blob/1.88.0/library/core/src/ffi/primitives.rs),
[1.100.1](https://github.com/rust-lang/rust/blob/1.100.1/library/core/src/ffi/primitives.rs)).
The ten declarations in [native.rs](https://github.com/archledger/pamlume/blob/b73d62a9907ec855ef63f725fa299621856f3628/src/native.rs#L25-L104) matched the
reviewed vendor headers. The message cases exercised `pam_prompt` and
`pam_syslog` with a fixed `%s` format. Pointer size and alignment were
8 bytes. The conversation structures occupied 16 bytes with fields
at offsets 0 and 8. No binding change was needed.

To reproduce the ABI comparison, use the linked 53-observation probes.
Later probes add a batch limits row. Hash the UTF-8 bytes of Python
`json.dumps(rows)` for the array printed after `ABI: `. Changing only
the x86-64 signedness observation reproduced the ARM64 digest.

| Observations | SHA-256 |
| --- | --- |
| x86-64 ABI | `1584f7637ac0c3ca4ee16381b31418cc1f1aab48fb340a6232ffc40be15e54ff` |
| ARM64 ABI | `b586aa6db2bc46ac7c89ccb373c47115e83e78008f2aefa55f9f63246a64d464` |
| Native traces | `e00c8366827f2332b17754b0a19bbd696dd43db5529f6f734059b94afc5a2153` |

For the traces, group the output lines after each `ok: identity`
record by case and then by handle number as a string, removing the
handle prefix. Use `direct`
as the key for direct calls. Keep line order within each list and omit
identity and artifact lines. Hash `json.dumps(records, sort_keys=True)`
as UTF-8. All traces matched the original Arch reference.
For each run the checker rejected the actual `stack-user` transcript
when the expected pending status on handle 6 changed from 31 to 6.
It accepted the same transcript again after restoration.

These are synthetic module tests. The application role, installation,
upgrade, rollback and device behavior remain pending for these revisions.
Repeat the matrix when conversation, token or password operations change.
Before 1.0, require runtime evidence for the candidate on a current
x86-64 glibc build and at least one ARM64 glibc build. A native ARM64
guest is required for native performance or hardware claims.

## Module conversations

On 2026-12-22, [`2c658b4`](https://github.com/archledger/pamlume/commit/2c658b4149ff21c62c64d7d5fc13d4fc83399459)
passed all 24 combinations of the [six guest profiles](https://github.com/archledger/pamlume/tree/2c658b4149ff21c62c64d7d5fc13d4fc83399459/tests/native/profiles),
Rust 1.88.0 and 1.100.1, and debug and release builds. The
[offline runner](https://github.com/archledger/pamlume/blob/2c658b4149ff21c62c64d7d5fc13d4fc83399459/docs/qualification.md)
used the default Arch x86-64 profile for PAM 1.7.3 and explicit IDs for
Arch 1.7.4, Debian Forky on x86-64 and ARM64, Ubuntu 26.10 and Fedora 44.
Fedora ran with SELinux enforcing. QEMU emulated the Debian ARM64 guest
with TCG. These synthetic module tests cover neither native ARM64
performance nor hardware, installation or application bindings.

Each guest passed 45 runner tests per compiler. Each build passed
[93 compile cases](https://github.com/archledger/pamlume/blob/2c658b4149ff21c62c64d7d5fc13d4fc83399459/tests/run.py#L329-L418),
including the expected diagnostics for 50 intentional rejections, and
29 native cases (10 direct and 19 private services). Three services
extended the [earlier matrix](#development-guest-matrix).

| Service | What the guest checked |
| --- | --- |
| [`stack-reply`](https://github.com/archledger/pamlume/blob/2c658b4149ff21c62c64d7d5fc13d4fc83399459/tests/native/reply.h#L12-L64) | The C caller received the original string pointer for empty and non-UTF-8 replies. The application discarded partial results on failure and pending input. |
| [`stack-prompt`](https://github.com/archledger/pamlume/blob/2c658b4149ff21c62c64d7d5fc13d4fc83399459/tests/native/prompt.h#L41-L119) | Single prompts matched C callback counts on independent handles. Cases covered both echo styles, silence, literal bytes, empty and missing replies, cancellation, resumption and abandonment. |
| [`stack-conversation`](https://github.com/archledger/pamlume/blob/2c658b4149ff21c62c64d7d5fc13d4fc83399459/tests/native/conversation.h#L24-L160) | The module and C caller agreed on callback counts and outcomes for ordered mixed messages, 32 inputs, silence, pending input, resumption, cancellation and invalid response slots or arrays. |

The [C](https://github.com/archledger/pamlume/blob/2c658b4149ff21c62c64d7d5fc13d4fc83399459/tests/native/abi.c#L46-L87)
and [Rust](https://github.com/archledger/pamlume/blob/2c658b4149ff21c62c64d7d5fc13d4fc83399459/tests/native/abi.rs#L162-L230)
probes agreed on 54 observations per guest. Adding `batch 32 512` after
the styles row in the earlier 53 observations reproduced both ABI digests.
Only `char_signed` differed across architectures. All 24 builds produced
the same normalized traces and rejected a deliberately wrong pending
status for `stack-user`.

| Observations | SHA-256 |
| --- | --- |
| x86-64 ABI | `57956e3a348f0d95098136c3d9309fb8cee681b5149306cc1bcf331ed614998d` |
| ARM64 ABI | `b9fa5a974ba0b4e043ac338d4efb167e7388fbf1eca527739e2cb0a1959ac19d` |
| Native traces | `5c2d52c463a576726dc618cf26ad354f8408fc02610c3a595a02e5e39d08b01f` |

Separate Rust unit tests [observed synthetic buffers before release](https://github.com/archledger/pamlume/blob/2c658b4149ff21c62c64d7d5fc13d4fc83399459/src/native.rs#L238-L276).
The [full batch](https://github.com/archledger/pamlume/blob/2c658b4149ff21c62c64d7d5fc13d4fc83399459/src/context/conversation.rs#L326-L342)
test observed one release for each of 32 strings and one array,
all cleared before release.
[Rejected batches and reader unwind](https://github.com/archledger/pamlume/blob/2c658b4149ff21c62c64d7d5fc13d4fc83399459/src/context/conversation.rs#L377-L416)
also released all tracked allocations. The guest traces alone cannot
establish allocation counts or physical erasure.

## Password phases and cache reuse

The [module contract](https://man7.org/linux/man-pages/man3/pam_sm_chauthtok.3.html)
separates readiness from an update. Linux-PAM 1.7.3 [dispatches](https://github.com/linux-pam/linux-pam/blob/v1.7.3/libpam/pam_password.c)
the update only after a successful preliminary check. A suspended
[stack](https://github.com/linux-pam/linux-pam/blob/v1.7.3/libpam/pam_dispatch.c)
can resume at the interrupted module. The [token helper](https://github.com/linux-pam/linux-pam/blob/v1.7.3/libpam/pam_get_authtok.c)
checks the cache before asking for a replacement and confirmation. A
mismatch yields 24. Cancellation and a pending conversation can both
reach the module as 20. A successful acquisition alone proves neither
confirmation nor a password change.

The development runner requires two synthetic password services in each
offline guest. Each uses two requisite rules with the second restricted
to `use_first_pass`. The runner compares ordered callbacks, flags, results
and per-attempt conversation counts against a separately built C module.
`stack-password` exercises silent misses, absent and empty values,
non-UTF-8 cache reuse, failure in each phase, retry after completion and
a module returning 31 during update. Resumption must call only the second
module without further conversation. `stack-authtok` also sets `use_authtok`
on the first rule. It must allow the old password prompt but fail on a
missing replacement. The driver checks prompt and error message bytes
in memory and excludes synthetic markers from local log packets.
These are test requirements. They do not extend the release support table.

## Transaction cleanup checks

The development runner extends the earlier `stack-data` expectation on
all six profiles. The private policy and service stay fixed. Two handles
still run concurrently. After both have ended, the first thread opens a
third transaction with the same key and the user at which handle 1 ended.
It must start with a miss. The driver supplies a separate transaction
number. The module checks the service, user and marker state and returns
denial (6) on every expected path. No prompts are allowed.

The [driver](../tests/native/driver.c) keeps counters outside the module.
The [marker destructor](../tests/consumers/fixture.rs) reports only the
transaction and generation to the driver. Each row below is required per
handle, in order. The third handle also requests silent cleanup.

| Observation | First marker | Used replacement | Fresh user marker |
| --- | ---: | ---: | ---: |
| Initial store | 0 | 0 | 0 |
| Replacement for the same user | 1 | 0 | 0 |
| Reset after user change | 1 | 1 | 0 |
| After `pam_end` | 1 | 1 | 1 |

The [Rust storage tests](../src/context/data.rs) use synthetic boxes and
a private test double. `replacement_then_end` checks the reader unwind
and silent cleanup. `failed_store_drops_candidate` injects a first-store
buffer error and rejected replacements with codes 4, 5 and 99.
[Linux-PAM 1.7.3](https://github.com/linux-pam/linux-pam/blob/v1.7.3/libpam/pam_data.c#L60-L111)
allocates a new entry on a miss and calls the previous cleanup on a hit.
The injected failures check wrapper ownership without inducing native
allocation failure. The fixed-service runner checks native replacement
and [teardown](https://github.com/linux-pam/linux-pam/blob/v1.7.3/libpam/pam_end.c#L23-L35)
separately.

The [consumer policy tests](../tests/interaction.rs) reject stale users,
replayed markers and mismatched transactions. In
`terminal_service_change_discards_state`, successful changes, identical
assignments and refusals are policy inputs only. No typed data crosses
a service assignment in these tests. These checks do not extend
[final-dispatch eligibility](../README.md#final-dispatch-only) to any
build. Independent loader and lifetime evidence remains necessary.

## Password and transaction data results

On 2026-12-22, [M4 `225bc4b`](https://github.com/archledger/pamlume/commit/225bc4b20ba1adf7c3c03aa7f763800f96ee1777)
and [M5 `22cfc1f`](https://github.com/archledger/pamlume/commit/22cfc1fa5522b3eeee40bc9c357d035b99039970)
passed all 31 native cases (10 direct and 21 private services)
in each of 24 combinations per revision. Both used Rust 1.88.0 and
1.100.1 in debug and release. Each compiler passed 46 runner tests
per profile. The [M4](https://github.com/archledger/pamlume/tree/225bc4b20ba1adf7c3c03aa7f763800f96ee1777/tests/native/profiles)
and [M5](https://github.com/archledger/pamlume/tree/22cfc1fa5522b3eeee40bc9c357d035b99039970/tests/native/profiles)
inventories match across all six profiles. The five x86-64 profiles
covered Arch with PAM 1.7.3 and 1.7.4, Debian testing, Ubuntu 26.10 and
Fedora 44 with SELinux enforcing. QEMU TCG emulated Debian testing on ARM64.

All 24 M4 builds and the 20 x86-64 M5 builds passed the
[133 compile cases](https://github.com/archledger/pamlume/blob/225bc4b20ba1adf7c3c03aa7f763800f96ee1777/tests/run.py#L393-L443)
with 43 successful builds and 90 expected rejections. M5 did not repeat
the compile inventory on ARM64.

In all 48 builds the [two password services](#password-phases-and-cache-reuse)
matched the C reference. The checker rejected eight altered password
transcripts and a wrong pending status for `stack-user` per build.
M5 extended `stack-data` with the [drop counts and third handle](#transaction-cleanup-checks).
All nine account calls denied access without prompts. Each marker
dropped once, including during silent teardown. The checker rejected
five altered data traces per M5 build, including an early third handle.
Separate Rust tests passed for failed registration, reader unwind,
stale identities and terminal service assignments.

The C and Rust probes agreed on all 54 ABI observations per build.
The items row now includes `PAM_OLDAUTHTOK` (7). Only `char_signed`
differed across architectures. The full trace changed at M5 while both
password records stayed identical. Use the [guest matrix normalization](#operations-and-limits)
to reproduce the digests. Group trace rows by case and handle, keeping
order within each handle. For a single service hash just its handle map
using UTF-8 bytes of Python `json.dumps(records[case], sort_keys=True)`.

| Observations | SHA-256 |
| --- | --- |
| x86-64 ABI | `e1fa54939741484d30d8fc2e591a20f7682d4f16bbe1e27b33f22ec98e5ef00c` |
| ARM64 ABI | `65c804680970629f69c2ce8079e34e28207b08323319192526aa19ddd3b7692f` |
| M4 native traces | `113393ff4c6f7fa1719fdcceb8a1815eeb1b0cc488584bce4aea8d67622c2ed9` |
| M5 native traces | `88bb1e3b6237b56b7b56c0ff630df0c53ca8de3f6f498204847e5e2d9e9e60ce` |
| M4 and M5 `stack-password` | `13185af9009f72e23832fd1efc7e049afdef2b92ddcf5d31e5b3951eb03d6d5b` |
| M4 and M5 `stack-authtok` | `7c06bc94e8dd56a91944cf3caaeff7f8e31ff122c91609f9f91875c8ea7a2d74` |
| M5 `stack-data` | `2839e8ee3dfb9591d7abd0b7e53127512c1dc2943ce85f97b1db2cabed17b23e` |

### Separate M5 checks on Arch x86-64

With PAM `1.7.3-1` and glibc `2.44+r95+ga19add984c22-1`, each compiler's
release fixture passed the lifetime check. The ordinary fixture unloaded
after the last close. The pinned fixture stayed resident across 27 handles
with 24 successful registrations, 24 matching cleanups and three simulated
registration failures. The checker caught a missing drop.
This evidence adds no builds to the [final-dispatch exception](../README.md#final-dispatch-only).

In separate guests, the Irlume PAM suite at
`61b2bbb52ee76b3fb7f3b0562d65378d97ce41b4` passed 29 unit and 95
`pamwrap` tests per compiler with no skips. Only the dependency and
matching lock entry in an isolated copy changed to select M5.
Consumer source, tests and the repository's v0.1.0 pin stayed unchanged.

All native tests used synthetic inputs and private policies in disposable
offline guests. These results cover no installation, hardware or release
qualification.

## Alpine 3.25 x86-64

On 2026-12-22 UTC, signed revision [`adb7c55`](https://github.com/archledger/pamlume/commit/adb7c55c9c8c676889b7e0eaeff05358554c7e2c)
passed four runs in disposable offline x86-64 KVM guests. Alpine 3.25
and Arch (default and explicit `arch-x86_64-gnu`) used kernel
`7.3.9-arch1-1`. Fedora 44 GA used UEFI, kernel `6.19.10-300.fc44.x86_64`
and enforcing SELinux. Each run used the [pinned inventories](https://github.com/archledger/pamlume/tree/adb7c55c9c8c676889b7e0eaeff05358554c7e2c/tests/native/profiles),
an unprivileged account, synthetic inputs and private policies.

Each run passed 50 runner tests per compiler (Rust 1.88.0 and stable
1.100.1). All 16 debug and release builds passed 133 compile cases
and 31 native cases. All 54 ABI rows and the normalized traces matched
the [M5 x86-64 results](#password-and-transaction-data-results).
On Alpine, the checker verified the two musl residency markers
separately before omitting them from the trace comparison. These
fixed-service module results cover no vendor modules, application API,
installation, hardware or release.

The [Alpine profile](../tests/native/profiles/alpine-x86_64-musl.json) SHA-256 is
`430e6c2e10b7b1bdbb9063c5740206ac1c24e07b0a46f04f2417dd4a4b931666`.
Alpine Python recognizes `CS_GNU_LIBC_VERSION`, but musl returns
`EINVAL`. Before any fixture loaded, Alpine rejected the default and
explicit Arch profiles and an unknown profile ID. Arch rejected the
Alpine profile.

### Loader and transaction checks

The [musl loader](https://wiki.musl-libc.org/functional-differences-from-glibc.html)
keeps a loaded library resident across `dlclose`. The Alpine driver
checks that `RTLD_NOLOAD` cannot open the fixture before the first
`stack-data` transaction. After both concurrent handles finish
[`pam_end`](https://github.com/linux-pam/linux-pam/blob/v1.7.3/libpam/pam_end.c#L27-L40),
the same lookup must succeed. The driver verifies all six symbols
against the mounted file and compares the addresses of `malloc`,
`calloc`, `free` and `pam_start_confdir` across the fixture, libpam and
the process. It closes both probe handles before the independent third
transaction and repeats the checks after silent cleanup.

The [drop counts](#transaction-cleanup-checks) test replacements and
final cleanup even when the code stays mapped. The [conversation cases](#module-conversations)
exercise disposal of C allocations. These observations cover a fresh
transaction on the same resident module. They establish neither a clean
unload nor safe handler replacement during a transaction.

The first [warning check](#2026-12-21-literal-warnings) rejected the
glibc packet expectation. On Alpine,
[`vsyslog`](https://github.com/ifduyue/musl/blob/v1.2.6/src/misc/syslog.c)
adds a newline. The driver requires that byte after the complete literal
suffix on musl only. The priority, packet count and size limits stay
the same.

### Package review on 2026-12-22

The [signed inputs](qualification.md#alpine-325-inventory) include
[linux-pam 1.7.3-r0](https://pkgs.alpinelinux.org/package/v3.25/main/x86_64/linux-pam)
and musl 1.2.6-r7. The [PAM recipe](https://github.com/alpinelinux/aports/blob/bb820a40fff5138bf6fe1e0d366635a82aab18ee/main/linux-pam/APKBUILD)
uses upstream 1.7.3 without source patches. The APK SHA-256 was
`b2cae213679e24f7488b8b06ba883ed63d52ac116a56fac26e98eaaeac0f4d7e`.

- The [Alpine tracker](https://security.alpinelinux.org/srcpkg/linux-pam)
  lists CVE-2024-22365 under both resolved and unresolved records across
  branches. The recipe records a fix at `1.6.0-r0`. This build also follows
  the [1.7.1 fixes](https://github.com/linux-pam/linux-pam/releases/tag/v1.7.1)
  for CVE-2024-10963 and CVE-2025-6020.
- The [1.7.4 release notes](https://github.com/linux-pam/linux-pam/releases/tag/v1.7.4)
  tie CVE-2026-137898 to libeconf without a configured vendor directory.
  The recipe lists no libeconf build dependency. The selected
  `libpam.so.0` imports no econf symbols and needs only musl. Recheck
  that condition for any rebuilt library.
- [GHSA-wf43-3v2m-pjqx](https://github.com/linux-pam/linux-pam/security/advisories/GHSA-wf43-3v2m-pjqx)
  includes 1.7.3 in the affected range for `pam_setquota`.
  [GHSA-xffv-9hp2-9526](https://github.com/linux-pam/linux-pam/security/advisories/GHSA-xffv-9hp2-9526)
  names 1.7.3 and Alpine 3.24.4. Applicability to 3.25's `pam_wheel`
  remains unresolved. Neither module was staged.
- The [musl recipe](https://github.com/alpinelinux/aports/blob/68e3a21a1aa6cc7d2b493f6dcf2e3489d85bccac/main/musl/APKBUILD)
  includes fixes for CVE-2026-6042, CVE-2026-40200 and CVE-2026-107891.
  [Alpine](https://security.alpinelinux.org/srcpkg/musl) lists all three
  as resolved.

The [RustSec index](https://github.com/RustSec/advisory-db/tree/29d9e4e844651b31bd6068413007e75158cdb6e4)
lists RUSTSEC-2025-0173 for `pam-bindings`. Pamlume has zero Cargo
dependencies. These checks cover the named records only.

## Ubuntu LTS package review

On 2026-12-22 UTC, the signed Updates and Security indexes for each
release listed the same amd64 build as in the [earlier lifecycle checks](provenance.md#excluded-ubuntu-lts-builds-verified-2026-12-21-utc).
Archive SHA-256 checks covered the `pam` source and binary packages.
The replayed patch order and `libpam0g` package digest matched each
Launchpad build log. Neither release had a replacement to run in a guest.

| Build | `pam` and `libpam0g` | Staged `libc6` | `libpam0g` deb SHA-256 |
| --- | --- | --- | --- |
| [22.04 Jammy](https://launchpad.net/~ubuntu-security-proposed/+archive/ubuntu/ppa/+build/33548493) | `1.4.0-11ubuntu2.8` | `2.35-0ubuntu3.19` | `faaf4b6d1bfb33a7fc4e195448439c202869d67c8de17c4ecd29b7719e0ac4d6` |
| [24.04 Noble](https://launchpad.net/~ubuntu-security-proposed/+archive/ubuntu/ppa/+build/33548500) | `1.5.3-5ubuntu5.7` | `2.39-0ubuntu8.13` | `1d7f54e77f0455ab5e607cd5e78b576801d8efdc66115e02cf3c6e708d093667` |

- **Jammy remains excluded.** After three source patches and 53
  build-time patches, `libpam/pam_start.c` line 85 duplicates `confdir`.
  `pam_end.c` never releases it. Lines 142–150 of `pam_start.c` discard
  the handle on initialization failure without releasing either
  `confdir` or partially initialized handlers. Require both upstream
  fixes for [normal teardown](https://github.com/linux-pam/linux-pam/commit/50ab1eda259ff039922b2774895f09bf0a57e078)
  and [failed initialization](https://github.com/linux-pam/linux-pam/commit/4e8af9027dab25ebff3fa1b6e5542640611778c9)
  or vendor equivalents, including `confdir` cleanup on failure.
- **Noble remains excluded.** After 51 source patches, `libpam/pam_end.c`
  lines 60–61 clear and free `confdir`, matching `50ab1eda`. Lines 144–153
  of `pam_start.c` also free it on initialization failure but omit
  `_pam_free_handlers`. Require `4e8af902` or equivalent and retain
  both directory cleanup paths.

In both builds, `_pam_free_handlers` in `libpam/pam_handlers.c`
(Jammy line 433, Noble line 412) runs before a fresh allocation.
A later configuration read failure can return `PAM_ABORT` with that
allocation still live. The latest changelog entries address
`pam_faillock` (LP #2164901) and leave these paths unchanged.
Apply the [retest procedure](qualification.md#rechecking-ubuntu-lts-builds)
to each successor independently.

### Ubuntu advisory scope

Ubuntu records the following dispositions for the named advisories.

| Advisory | Jammy | Noble |
| --- | --- | --- |
| [CVE-2026-137898](https://ubuntu.com/security/cves/CVE-2026-137898.json) | Unaffected, built without libeconf | Unaffected, built without libeconf |
| [CVE-2024-10963](https://ubuntu.com/security/cves/CVE-2024-10963.json) | Unaffected | Fixed in `1.5.3-5ubuntu5.5` via the optional `nodns` setting |
| [CVE-2025-6020](https://ubuntu.com/security/CVE-2025-6020) | Fixed in `1.4.0-11ubuntu2.6` | Fixed in `1.5.3-5ubuntu5.4` |
| [CVE-2026-54411](https://ubuntu.com/security/notices/USN-8601-1) | Fixed in `1.4.0-11ubuntu2.7` | Fixed in `1.5.3-5ubuntu5.6` |

Both `libpam-modules` packages ship `pam_setquota` and `pam_wheel`.
The [setquota advisory](https://github.com/linux-pam/linux-pam/security/advisories/GHSA-wf43-3v2m-pjqx)
covers both upstream versions. The [wheel report](https://github.com/linux-pam/linux-pam/security/advisories/GHSA-xffv-9hp2-9526)
describes Alpine 3.24.4 and Linux-PAM 1.7.3. Both Ubuntu builds apply
`036_pam_wheel_getlogin_considered_harmful` and use `getuid()` for
lookup. Ubuntu applicability remains unresolved for both advisories.
Neither upstream record listed a CVE at review. This package review
exercised no vendor modules and covers only the named advisories.

# Interface evidence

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

`COPYING` matches the [SPDX license list v3.27.0 GPL-3.0-or-later text](https://github.com/spdx/license-list-data/blob/v3.27.0/text/GPL-3.0-or-later.txt)
verbatim (SHA-256 `fb981668c18a279e285fc4d83fba1e836cc84dd4daa73c9697d3cfd2d8aca6e0`).
The source notices grant the option to use later versions.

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
  strings for both. It avoids [`pam_get_user`](https://github.com/linux-pam/linux-pam/blob/v1.7.3/doc/man/pam_get_user.3.xml)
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
  [Python 3.14 `subprocess.run`](https://docs.python.org/3.14/library/subprocess.html#subprocess.run)
  bounds each launch to 30 seconds. Each response must identify the current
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

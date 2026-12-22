# PAM backend decisions

**2026-12-22.** Keep both modules and the optional client on Linux-PAM.
We identified no working consumer or Pamlume guest test driver for the
three targets below. The [support matrix](support.md) stays unchanged.

| Target | Decision for both roles | What a port would require |
| --- | --- | --- |
| FreeBSD OpenPAM | Defer, revisit first with a consumer | Build on the native C probe. Map constants, adapt prompt and logging helpers, verify module loading and private policy lookup in a Rust-capable guest. |
| macOS | Defer | Match Apple's source to an actual SDK and OS build. Maintain a separate guest and check Mach-O exports, loading and teardown there. |
| illumos Sun PAM | Defer | Pin a distribution and its runtime. Implement and test a different message layout on both sides of the conversation. Oracle Solaris is outside this comparison. |

## Evidence and limits

We compared `pam_appl.h` and `pam_modules.h` plus the headers named
below. The packaged files come from `/usr/include/security`.

- **Linux.** The installed Arch `pam 1.7.3-1` headers, including
  `_pam_types.h` and `pam_ext.h`, matched [Linux-PAM 1.7.3](https://github.com/linux-pam/linux-pam/tree/28fce1fd55b003fec90f34e5bc785e9439b216f2/libpam/include/security) byte for byte.
- **FreeBSD.** We checked amd64 14.4-RELEASE `base.txz` against the
  [manifest](https://download.freebsd.org/releases/amd64/14.4-RELEASE/MANIFEST).
  Its headers, including `pam_constants.h` and `pam_types.h`, matched
  [FreeBSD OpenPAM](https://github.com/freebsd/freebsd-src/tree/a456f852d14544460204036ea55f45a9c7e04972/contrib/openpam/include/security) byte for byte.
- **Apple.** Only [OpenPAM-35 source](https://github.com/apple-oss-distributions/OpenPAM/tree/4109ed3e83de0ff27e0e5b8a2be9cf911ffda483/openpam/include/security)
  was examined, including `pam_constants.h` and `pam_types.h`. No SDK was checked.
- **illumos.** The two [OmniOS r151056 system/header](https://pkg.omnios.org/r151056/core/manifest/0/system%2Fheader@0.5.11%2C5.11-151056.0%3A20251023T171810Z)
  payloads passed their manifest content hashes and matched
  [illumos libpam](https://github.com/illumos/illumos-gate/tree/e9ca1bbb26cad8329c3ee8858b7c5482600f15e8/usr/src/lib/libpam) byte for byte.

Only FreeBSD also had a native C probe. OmniOS evidence stops at package
files and source. No Pamlume module or client was built or run on these targets.

## Module entry points and values

All four header sets declare the six standard `pam_sm_*` entry points
with type `int (pam_handle_t *, int, int, const char **)`. The module
borrows the handle and arguments for the call. Its return code and the
incoming flags have different meanings across implementations.

| Constant or operation | Linux-PAM | Both OpenPAM sources and illumos |
| --- | --- | --- |
| `PAM_AUTH_ERR` / `PAM_CONV_ERR` | 7 / 19 | 9 / 6 |
| `PAM_SILENT` (32-bit mask) | `0x8000` | `0x80000000` |
| `PAM_ESTABLISH_CRED` / `PAM_DELETE_CRED` | 2 / 4 | 1 / 2 |
| `PAM_PRELIM_CHECK` / `PAM_UPDATE_AUTHTOK` | `0x4000` / `0x2000` | 1 / 2 |
| `PAM_CHANGE_EXPIRED_AUTHTOK` | 32 | 4 |

Reusing [Linux flags](../src/flags.rs) would miss a silence request.
The [client](../src/native.rs) would request deletion when trying to
establish credentials. Item 11 means `PAM_XDISPLAY` on Linux,
`PAM_AUTHTOK_PROMPT` in both OpenPAM sources and `PAM_RESOURCE` on illumos.

[Pamlume](../src/context.rs) passes a null response slot to Linux
`pam_prompt` for display. Both [FreeBSD](https://github.com/freebsd/freebsd-src/blob/a456f852d14544460204036ea55f45a9c7e04972/contrib/openpam/lib/libpam/pam_vprompt.c#L81-L86)
and [Apple](https://github.com/apple-oss-distributions/OpenPAM/blob/4109ed3e83de0ff27e0e5b8a2be9cf911ffda483/openpam/lib/pam_vprompt.c#L79-L84)
write through that slot after the callback. Verify `pam_get_authtok`
and `pam_syslog` independently before exposing those operations.

## Application and conversation

The application starts a transaction with
`int pam_start(const char *, const char *, const struct pam_conv *, pam_handle_t **)`
and ends it with `int pam_end(pam_handle_t *, int)`. The default callback
type is `int (*)(int, const struct pam_message **, struct pam_response **, void *)`.
On illumos, `_PAM_LEGACY_NONCONST` removes the message qualifier.
The message text field is `const char *` on Linux and `char *` in the
other headers. Treat incoming text as borrowed.

- [Linux](https://github.com/linux-pam/linux-pam/blob/28fce1fd55b003fec90f34e5bc785e9439b216f2/doc/man/pam_conv.3.xml),
  [FreeBSD](https://github.com/freebsd/freebsd-src/blob/a456f852d14544460204036ea55f45a9c7e04972/contrib/openpam/doc/man/pam_conv.3)
  and [Apple](https://github.com/apple-oss-distributions/OpenPAM/blob/4109ed3e83de0ff27e0e5b8a2be9cf911ffda483/openpam/doc/man/pam_conv.3)
  use an array of pointers. Read the second style as `msg[1]->msg_style`.
- [illumos `do_conv`](https://github.com/illumos/illumos-gate/blob/e9ca1bbb26cad8329c3ee8858b7c5482600f15e8/usr/src/lib/libpam/pam_framework.c#L2627-L2716)
  passes the address of one pointer to contiguous messages. Read
  `(*msg)[1].msg_style`. A single prompt cannot distinguish the layouts.

The application allocates replies as a contiguous array of
`struct pam_response` entries (`char *resp`, then `int resp_retcode`).
The caller frees the strings and array on success. The Linux
[batch API](../src/context/conversation.rs) requires one entry per message
even for display. The illumos helper also handles a null array.
Verify partial failure ownership separately.

Keep application data live through teardown.
The [client](../src/client/transaction.rs) assumes synchronous callbacks
on one thread. Its [status decoder](../src/status.rs) would mistake
FreeBSD `PAM_BAD_ITEM` (31) for Linux `PAM_INCOMPLETE` during authentication.
Apple's source defines additional errors starting at 1024.

## Cleanup and threads

The `pam_set_data` cleanup type is `void (*)(pam_handle_t *, void *, int)`.
All four sources invoke the previous cleanup, if registered, on
replacement and pass the end status to remaining callbacks at teardown.

| Source | Replacement status | Teardown order |
| --- | --- | --- |
| [Linux](https://github.com/linux-pam/linux-pam/blob/28fce1fd55b003fec90f34e5bc785e9439b216f2/libpam/pam_data.c) | `PAM_DATA_REPLACE` (0x20000000) combined with success | [Before freeing handlers](https://github.com/linux-pam/linux-pam/blob/28fce1fd55b003fec90f34e5bc785e9439b216f2/libpam/pam_end.c) |
| [FreeBSD](https://github.com/freebsd/freebsd-src/blob/a456f852d14544460204036ea55f45a9c7e04972/contrib/openpam/lib/libpam/pam_set_data.c) | Success (0) | [Before clearing chains](https://github.com/freebsd/freebsd-src/blob/a456f852d14544460204036ea55f45a9c7e04972/contrib/openpam/lib/libpam/pam_end.c) |
| [Apple](https://github.com/apple-oss-distributions/OpenPAM/blob/4109ed3e83de0ff27e0e5b8a2be9cf911ffda483/openpam/lib/pam_set_data.c) | Success (0) | [Before clearing chains](https://github.com/apple-oss-distributions/OpenPAM/blob/4109ed3e83de0ff27e0e5b8a2be9cf911ffda483/openpam/lib/pam_end.c) |
| [illumos](https://github.com/illumos/illumos-gate/blob/e9ca1bbb26cad8329c3ee8858b7c5482600f15e8/usr/src/lib/libpam/pam_framework.c#L817-L825) | Success (0) | [Before closing modules](https://github.com/illumos/illumos-gate/blob/e9ca1bbb26cad8329c3ee8858b7c5482600f15e8/usr/src/lib/libpam/pam_framework.c#L338-L374) |

[Typed data](../src/context/data.rs) ignores the Linux replacement
and `PAM_DATA_SILENT` bits. Still require proof of exactly-once cleanup
and continuous code residency. Keep handles exclusive and non-reentrant.
[illumos](https://github.com/illumos/illumos-gate/blob/e9ca1bbb26cad8329c3ee8858b7c5482600f15e8/usr/src/man/man3pam/pam_start.3pam#L195-L196)
requires a handle per thread for thread safety. Thread handoff and
cleanup on another thread remain unverified on both OpenPAM targets.

## FreeBSD C probe

The following checks passed in a disposable offline amd64 KVM guest
using FreeBSD Clang 19.1.7. The executable resolved `pam_start` and
`pam_end` without calling either or using a PAM stack.

To repeat, verify `FreeBSD-14.4-RELEASE-amd64-BASIC-CLOUDINIT-ufs.qcow2.xz`
against the [release SHA-256](https://lists.freebsd.org/archives/freebsd-announce/2026-March/000228.html)
(`d957fe56fb596280428328e78e9e4feae00dd361701caa79a061f9bd289eff67`).
In a fresh offline guest, compare the SHA-256 hashes of the four installed
FreeBSD headers above and `openpam.h`, `openpam_version.h` and
`openpam_attr.h` against `base.txz`. All seven matched.
As an unprivileged user, save this equivalent probe as `probe.c`.

```c
#define PAM_SM_AUTH
#define PAM_SM_ACCOUNT
#define PAM_SM_SESSION
#define PAM_SM_PASSWORD
#include <security/pam_appl.h>
#include <security/pam_modules.h>
#include <stddef.h>

typedef int (*entry)(pam_handle_t *, int, int, const char **);
typedef int (*conv_fn)(int, const struct pam_message **, struct pam_response **, void *);
#define TYPE(x, t) _Static_assert(_Generic((x), t: 1, default: 0), #x)
TYPE(&pam_sm_authenticate, entry);
TYPE(&pam_sm_setcred, entry);
TYPE(&pam_sm_acct_mgmt, entry);
TYPE(&pam_sm_chauthtok, entry);
TYPE(&pam_sm_open_session, entry);
TYPE(&pam_sm_close_session, entry);
TYPE(((struct pam_conv *)0)->conv, conv_fn);
#define LAYOUT(t, f) _Static_assert(sizeof(struct t) == 16 && offsetof(struct t, f) == 8, #t)
LAYOUT(pam_message, msg);
LAYOUT(pam_response, resp_retcode);
LAYOUT(pam_conv, appdata_ptr);
_Static_assert(PAM_AUTH_ERR == 9 && PAM_CONV_ERR == 6, "errors");
_Static_assert((unsigned)PAM_SILENT == 0x80000000u, "silent");
_Static_assert(PAM_ESTABLISH_CRED == 1 && PAM_DELETE_CRED == 2, "credentials");
_Static_assert(PAM_PRELIM_CHECK == 1 && PAM_UPDATE_AUTHTOK == 2, "phases");
_Static_assert(PAM_CHANGE_EXPIRED_AUTHTOK == 4, "expired");

static int (*volatile begin)(const char *, const char *, const struct pam_conv *,
                            pam_handle_t **) = pam_start;
static int (*volatile finish)(pam_handle_t *, int) = pam_end;
int main(void) { return !begin || !finish; }
```

Run `cc -std=c11 -Werror -Wall -Wextra -o probe probe.c -lpam`.
Require `libpam.so` in `ldd ./probe` and exit zero from `./probe`.
For four negative controls append `_Static_assert(EXPR, "negative");`
to a fresh `negative.c` copy for each expression. Use
`PAM_AUTH_ERR == 7`, `PAM_SILENT == 0x8000`,
`PAM_INCOMPLETE == 31` and `sizeof(&pam_get_authtok_verify) > 0`.
Run `cc -std=c11 -Werror -Wall -Wextra -fsyntax-only negative.c`.
The first two assertions failed and the last two names were undeclared.

Separately, Clang 23.1.7 accepted the type, layout and constant checks
and rejected all four Linux assumptions with `-target x86_64-unknown-freebsd14.4
-std=c11 -Werror -Wall -Wextra -ffreestanding -fsyntax-only -nostdinc`
using only Clang resource headers and the release include tree.

## Before adding support

1. Pin a consumer, OS, architecture, toolchain, installed headers, loader
   and libraries. Run a native C probe against the proposed Rust bindings.
   Reject substituted Linux constants and helpers. Require unsupported
   features to fail compilation and verify exact exports for every group selection.
2. Replace the [Linux runner's](../tests/native/isolate.py) Bubblewrap
   isolation with a target-specific driver inside disposable offline VMs.
   Use synthetic inputs and private policy only. Prove fallback cannot
   reach system policy. Never test against host PAM.
3. Run direct and private-stack suites per role, including multi-message
   exchanges, failed allocations, cancellation, replacement, cleanup,
   residency and late transaction failure. Require repeatable guest
   instructions or CI and independent maintainer review. Expose only
   verified capabilities and keep Linux behavior unchanged.

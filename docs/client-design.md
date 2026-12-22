# Owning a private Linux-PAM transaction

**Implemented, unreleased.** The optional `client` feature lets a
[Rust worker](client-consumer.md) distinguish account denial from
authentication failure and track cleanup after either. The only tested
service is the synthetic `pamlume-probe` in a disposable offline Arch
guest. The [module support matrix](support.md) remains independent.

[pam-client 0.5.0](https://docs.rs/pam-client/0.5.0/pam_client/) demonstrates
a context and a session guard.
[Nonstick2 0.1.5](https://docs.rs/nonstick2/0.1.5/nonstick2/) illustrates
both roles and a transaction builder. Keeping the client in Pamlume
shares the ABI checks, preserves the zero-dependency Cargo graph and lets
us report each teardown result. This also makes us responsible for the
other side of [reply ownership](ownership.md) and separate guest tests.

## Ownership

`pamlume::client::Transaction<C>` owns a `C: Conversation + 'static`.

```text
unsafe fn start(service: &CStr, user: Option<&CStr>, conversation: C) -> Result<Self, ClientError>
fn finish(self) -> Result<(), ClientError>
fn cancel(self) -> Result<(), ClientError>
```

**Start is unsafe.** The exact service check cannot establish which
policy or module PAM loads, validate native memory or enforce callback
lifetime. Before entry verify every [start requirement](../src/client/transaction.rs),
including the [worker isolation](client-consumer.md#one-attempt-per-worker),
[callback lifetime](#why-callback-storage-must-outlive-the-last-native-call)
and [native storage contract](#one-batch-one-transfer). Require repeatable
authentication requests without repeated effects and safe deletion after
an ordinary session error. Stop if any assumption is unproven.

One worker owns one transaction on one thread. It cannot clone, send or
share the transaction. The safe steps take `&mut self` and expose no raw
handle, module context or token access. Start preserves absent, empty and
non-UTF-8 user input. Exclude real effects, fork, handler reload, service
or conversation replacement, nested transactions and concurrent calls.

[Start](https://github.com/linux-pam/linux-pam/blob/v1.7.3/doc/man/pam_start.3.xml)
takes a writable handle slot. On error ignore its undefined contents and
never call end. On success immediately guard the single non-null handle,
even if a local error prevents returning it. Success with null is invalid
output with no usable handle. Stop and retain callback storage if native
ownership is unclear.

## State transitions

The success column requires native success with a clean callback record.
The API fixes every flag. An out-of-order step returns `Cause::InvalidState`
before any native call, leaving state, obligations and last status intact.

| State | Explicit operation and native flags | Success | Other transitions |
| --- | --- | --- | --- |
| New | `pam_start` | Ready | Start failure ends the attempt |
| Ready | [Authenticate](https://github.com/linux-pam/linux-pam/blob/v1.7.3/doc/man/pam_authenticate.3.xml) with 0 | Authenticated | Qualified wait → Pending |
| Pending | Resume authentication with the original flags after input is ready | Authenticated | New qualified wait → Pending. Cancel → Ended |
| Authenticated | [Check account](https://github.com/linux-pam/linux-pam/blob/v1.7.3/doc/man/pam_acct_mgmt.3.xml) with 0 | Approved | `PAM_NEW_AUTHTOK_REQD` with a clean callback → Change required |
| Change required | [Change token](https://github.com/linux-pam/linux-pam/blob/v1.7.3/doc/man/pam_chauthtok.3.xml) with `PAM_CHANGE_EXPIRED_AUTHTOK` | Recheck | Decline → cancel |
| Recheck | Check account once more with 0 | Approved | Even a second change request stops here |
| Approved | [Establish credentials](https://github.com/linux-pam/linux-pam/blob/v1.7.3/doc/man/pam_setcred.3.xml) with `PAM_ESTABLISH_CRED` | Credentials held | No open on failure |
| Credentials held | [Open session](https://github.com/linux-pam/linux-pam/blob/v1.7.3/doc/man/pam_open_session.3.xml) with 0 | Session open | Ordinary session failure still owes deletion |
| Session open | [Close session](https://github.com/linux-pam/linux-pam/blob/v1.7.3/doc/man/pam_close_session.3.xml) with 0 | Closed | Record failed close once |
| Any live state, including Stopped | Finish or cancel | Ended | Report failures and unresolved obligations |

Other native failures and local callback faults move to Stopped.
Only teardown remains. Authentication alone never admits a session.
Linux-PAM [runs the password phases](https://github.com/linux-pam/linux-pam/blob/v1.7.3/libpam/pam_password.c)
internally. The extra account check is our policy. Never retry a denial,
roll back a password change or assume a failed stack had no effects.

### When input can wait

During authentication, `Reply::Pending` on a batch with at least one prompt
requests `PAM_CONV_AGAIN`. Only a corresponding
`PAM_INCOMPLETE` returned to the application permits resume here.
Require a qualified authentication module that can repeat the interrupted
request without repeating effects. The
[dispatcher](https://github.com/linux-pam/linux-pam/blob/v1.7.3/libpam/pam_dispatch.c)
saves the stack position and rejects a different operation with `PAM_ABORT`.
It checks the operation kind, so we must also enforce identical flags.
Establish and delete both dispatch as `pam_setcred`.

Allow only one outstanding batch per transaction. Bind the input to that request
and compare count, order, styles and exact prompt bytes on re-entry using
owned copies. [Username acquisition](https://github.com/linux-pam/linux-pam/blob/v1.7.3/libpam/pam_item.c#L321-L368)
also checks the saved prompt. Wait for explicit readiness. Never poll,
redisplay the same request or reuse an answer. Reject mismatches before
delivering anything. Require the replay on resume, even if the stack
would otherwise succeed. Discard the request on delivery or cancellation.
Cancellation inside the callback returns `PAM_CONV_ERR`. Cancelling while
pending consumes the transaction without replay. An unmatched wait signal
is a failure even if the module or stack hides it.

### What finish can promise

Track each native success immediately. Even when a callback fault stops
progress, a successful establishment or open still requires cleanup.
On finish attempt close once if open, then
`pam_setcred(PAM_DELETE_CRED)` once if established, then `pam_end` once.
Mark each attempt before entering C. Explicit close uses the same record.
A failed cleanup attempt leaves an unresolved obligation. Never guess
at a compensating call for an acquisition that did not report success.

* For this fixture, allow deletion after ordinary open or close failure
  (`PAM_SESSION_ERR`) only with proof that no session remains active or
  that deletion is safe despite the failure. Hold stacks lacking that proof.
* Go directly to end after unexpected incomplete dispatch, unknown status,
  `PAM_SYSTEM_ERR` or any other native error with outstanding resources
  except the qualified session failure above.
  [Audit processing](https://github.com/linux-pam/linux-pam/blob/v1.7.3/libpam/pam_audit.c#L131-L201)
  can replace a result after dispatch saved a pending operation. Changing
  stacks or changing credential flags could then resume incorrectly.
* On `PAM_ABORT` with a live handle, end immediately before returning a
  terminal error. Require the guest application to exit, as directed for
  [authentication abort](https://github.com/linux-pam/linux-pam/blob/v1.7.3/doc/man/pam_authenticate.3.xml).
  No subsequent finish or drop may touch that handle.

Record skipped obligations and possible partial effects as unresolved.
[End](https://github.com/linux-pam/linux-pam/blob/v1.7.3/doc/man/pam_end.3.xml)
receives the last application-level native return code, starting with
successful start. Preserve it exactly through local errors. For example,
open failure followed by successful deletion passes `PAM_SUCCESS` to end.
Open failure stays primary. Abandoning pending input passes `PAM_INCOMPLETE`.

Inspect `ClientError.primary` for the first failure's `step`, `cause` and
`native: Option<i32>`. Preserve unknown codes if `Status::try_from` fails.
`cleanup` gives separate `close`, `delete`, `end` and `dispose` outcomes.
An operation error is a snapshot. Use `finish` for the final report. Neither
misuse nor later cancellation replaces the first failure. Finish reports
it even after clean teardown. Cleanup failure alone also makes finish
fail. Finishing before approval without a prior failure reports
cancellation. Successful finish only confirms the requested
sequence and teardown. Never include messages, identifiers or replies in
diagnostics.

## Why callback storage must outlive the last native call

[Start copies the descriptor](https://github.com/linux-pam/linux-pam/blob/v1.7.3/libpam/pam_start.c#L129-L176).
Its `appdata_ptr` still points into application storage. Before start,
put owned `C: 'static`, request state and failure flags together in a
separate allocation. Transfer a [Box](https://github.com/rust-lang/rust/blob/1.88.0/library/alloc/src/boxed.rs#L1216-L1260)
to a private raw owner with `Box::into_raw`. Moving the transaction
leaves the callback allocation in place.
No Rust reference into the allocation spans a native call.

Require synchronous callbacks on the owning thread, intact pointer
provenance and resident callback code. Exclude retained invocations,
foreign unwinding and other users of the data pointer, including
[custom failure delays](https://github.com/linux-pam/linux-pam/blob/v1.7.3/libpam/pam_delay.c#L117-L131).
Use shared access to the outer state with separate interior flags and
a [checked mutable borrow](https://github.com/rust-lang/rust/blob/1.88.0/library/core/src/cell.rs#L1090-L1118)
of the handler. Reject reentry before borrowing it again. Latch failures
outside that borrow, check again before publishing a reply and after
each native return. Disable the handler after any fault, including
cancellation or panic, even if PAM reports success. Disable user
interaction throughout cleanup, including end. Record any refused callback.

After failed start or successful end with proven callback quiescence,
recover the original allocation once with `Box::from_raw`.
Treat any end return as final.
[End can return early](https://github.com/linux-pam/linux-pam/blob/v1.7.3/libpam/pam_end.c)
before freeing the copied descriptor, although the
[tagged handler cleanup](https://github.com/linux-pam/linux-pam/blob/v1.7.3/libpam/pam_handlers.c#L869-L915)
returns success for a valid handle. Inject end failure in a test double.
On uncertain teardown disable and retain the allocation until process
exit. Never retry, free the handle manually or infer cleanup from silence.

Drop attempts the same guarded sequence without reporting, prompting
or panicking. During outer unwinding retain the handler separately to
avoid running its destructor. [Forgetting](https://github.com/rust-lang/rust/blob/1.88.0/library/core/src/mem/mod.rs#L36-L50)
can skip even end and leak the entire transaction. Require process-lifetime
code residency and no callbacks outside native calls even then.

## One batch, one transfer

Follow the [Linux ABI](https://github.com/linux-pam/linux-pam/blob/v1.7.3/libpam/include/security/_pam_types.h)
and [callback contract](https://github.com/linux-pam/linux-pam/blob/v1.7.3/doc/man/pam_conv.3.xml).

1. Use the C calling convention with an `int` result. Take
   `int num_msg`, `const struct pam_message **msg`,
   `struct pam_response **resp` and `void *appdata_ptr`. Check 1–32
   messages, nulls, alignment and checked extents within `isize::MAX`
   before access. Trust native code for initialized, stable, readable
   pointers in one vector allocation, readable messages and a disjoint
   writable output slot. Never read the slot. Reject binary and unknown
   styles before reading text.
2. Borrow message bytes only during the call. Require readable storage
   through the first NUL in one allocation. Bound each scan and each
   reply to 512 bytes including NUL. Reject interior NUL in supplied
   replies. Preserve non-UTF-8 bytes. Require one reply per echo-on or
   echo-off prompt and none for information or error displays.
3. Guard one system `malloc` allocation of `num_msg` contiguous response
   structures in message order, with zero return codes and null pointers.
   Allocate each input separately with system `malloc`, even empty input.
   Keep display pointers null. On any failure wipe owned reply bytes,
   free initialized strings and the array with matching C `free` once,
   and leave `*resp` untouched. Return `PAM_BUF_ERR` for allocation
   failure, `PAM_CONV_AGAIN` for qualified waits or `PAM_CONV_ERR`
   otherwise. On success only, publish once as the final infallible step.
   The native caller now owns and must free every transferred allocation.
4. [Catch ordinary unwinds](https://github.com/rust-lang/rust/blob/1.88.0/library/std/src/panic.rs#L292-L360)
   inside the C callback through conversion, handler and local disposal.
   Map a caught panic to `PAM_CONV_ERR` with the same failure cleanup.
   Guard final handler destruction separately. Contain a panic dropping
   the caught payload and leak a second payload. Exclude invalid memory,
   aborts, double panics and process death. Hooks may run before cleanup.
   Protect all copies. No physical erasure guarantee.

## Approval limits

Approval covers this opt-in implementation and isolated synthetic tests.
Keep other services, packages, deployment, installation and real accounts
out of scope. Require separate approval, independent lifetime review and
fresh guest evidence before widening the contract. No rollback of native
effects is promised.

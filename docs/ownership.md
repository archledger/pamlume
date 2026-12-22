# Who owns a PAM reply?

The native call determines who must release the memory. A string's contents
and echo style say nothing about ownership. An empty string is a present
allocation. A null pointer carries no bytes and cannot become an owned reply.

| Source | Owner and access |
| --- | --- |
| Authentication token from `pam_get_item` or `pam_get_authtok` | PAM owns the token. The reader borrows it while the context is exclusively borrowed. Pamlume does not copy, retain, overwrite or free this storage. Explicit replacement and clearing go through PAM. |
| Successful `pam_prompt` with a response slot | Linux-PAM frees the array. The caller owns the returned string and must guard it before calling a reader. For a display-only call with no slot, Linux-PAM handles any returned string too. |
| Successful direct conversation | The calling module owns the entire response array and each allocated string. Guard the array before inspecting even the first element. Release all strings and the array even if a later entry is rejected. |
| Copies made by a consumer | The consumer must protect and dispose of them. A scoped reader cannot prevent copying. |

`Context::prompt` uses the owned-string guard for both echo styles. Its
scoped `Reply` borrows the bytes during one reader call. No reply is
cached as a password. A successful input requires a non-null string.
If the helper nevertheless reports success without one, the defensive
result is `Error::InvalidOutput`, and the reader does not run.

## When to submit a batch

A single form can collect two fields together, letting the application
accept or cancel the entire form. For example, SSSD submits
[two prompts at once](https://github.com/SSSD/sssd/blob/10b51acbe68a1272754fa135dcc923fa9c2d6792/src/sss_client/pam_sss.c#L1844-L1879)
and can [combine information with input](https://github.com/SSSD/sssd/blob/10b51acbe68a1272754fa135dcc923fa9c2d6792/src/sss_client/pam_sss.c#L2071-L2144).
Separate prompts cannot express this grouping.

`Context::converse` accepts 1–32 messages of at most 512 bytes each
including the terminating NUL. These are conservative Pamlume limits
based on [the Linux-PAM headers](https://github.com/linux-pam/linux-pam/blob/v1.7.3/libpam/include/security/_pam_types.h).
Some applications accept longer text. Pamlume reports
`ConversationError::InvalidCount` for either bound before checking
`PAM_SILENT`. A valid silent request skips lookup, callback and reader.

Linux-PAM takes a vector of pointers to individual messages. The module
borrows the callback and data from `PAM_CONV` and passes the complete
vector once. Binary messages and other PAM layouts need separate
contracts. On pending input, repeat the entire request in the same order
on explicit re-entry with the same handle and flags. No partial result
reaches the reader. Cancellation and access failures return
`ConversationError::Access`.

On success, a missing array, nonzero response code, null input or
unexpected display string rejects the entire batch as
`ConversationError::InvalidResponse`. Only after all slots pass does the
reader receive `Replies`. Its `get` uses original message indices and
returns `None` for display and out-of-range slots. Empty input remains
present. Neither the response array nor its strings are cached.

## Trusted application contract

Linux-PAM [copies the `pam_conv` descriptor](https://github.com/linux-pam/linux-pam/blob/28fce1fd55b003fec90f34e5bc785e9439b216f2/libpam/pam_start.c#L129-L140)
at `pam_start`. Keep the handle's active `PAM_CONV` item aligned and
initialized, with a valid callback and application data throughout the
transaction.
Do not re-enter the handle, retain or change borrowed messages, or unwind
across the C boundary. On success, supply one initialized contiguous array
of aligned writable responses with an entry for each message in order
and zero response codes. Supply a non-null string for each input.
`Context::converse` requires null for each display slot, even in a batch
of one. With `Context::info` or `Context::error`, the display slot may be
null or contain a string that Linux-PAM
[disposes of](https://github.com/linux-pam/linux-pam/blob/28fce1fd55b003fec90f34e5bc785e9439b216f2/libpam/pam_vprompt.c#L85-L94).

Every non-null string, including an unexpected reply, must
be writable and readable through its first NUL in one allocation. Keep
each allocation within `isize::MAX` bytes. The array and strings must be
disjoint original allocation bases compatible with C `free`. Relinquish
all access on transfer, even if a later slot will be rejected.

On failure, including pending input (`PAM_CONV_AGAIN`), the conversation
must dispose of partial allocations and return no response. Check status
before looking at output. Never read an unspecified slot, even to attempt
cleanup. Linux-PAM 1.7.3 can forward a string supplied in violation of this
contract even on failure. Such applications are unsupported.

Null and status checks cannot prove provenance, extent, termination,
writability or exclusivity. A dangling pointer, shared buffer or mismatched
allocator can cause undefined behavior. If ownership cannot be established,
do not use that operation.

## Cleanup and its limits

The private guard consumes a unique C allocation. Its reader borrows the
original bytes, excluding the NUL, without UTF-8 conversion. On return or
ordinary Rust unwind, the guard writes zero to each byte before the first
NUL with a volatile byte store, then calls C `free` once on the original
base. The terminator already holds zero. For a direct batch the array guard
owns every string before validation and uses the same disposal procedure
for each. It then overwrites the response array and frees its base once.
No Rust container takes ownership of C storage.

This covers only those bytes while the guard runs. Volatile writes provide
no synchronization or guarantee of physical erasure. Aborts, process death,
skipped destructors, padding, spare capacity, registers, copies and storage
held by PAM, the application or consumer are outside the guarantee. A panic
hook can run before cleanup. Never include reply bytes in diagnostics.

The Rust tests observe synthetic buffers immediately before deallocation,
including on reader panic. The isolated `stack-reply` comparison checks
the native handoff separately. The isolated `stack-conversation` service
checks ordered responses against an independent C caller. See the
[implementation references](provenance.md#conversation-ownership).

## State within a callback

If a later callback has no use for a value, keep it in a local variable.
For example, a callback can compare its cached user with an expected
name without registering either value. A missing user yields `false`.
A match alone cannot establish authentication.

```rust
fn matches_user(
    ctx: &mut pamlume::Context<'_>,
    expected: &std::ffi::CStr,
) -> Result<bool, pamlume::Error> {
    let user = ctx.cached_user()?;
    Ok(user.as_deref() == Some(expected))
}
```

The owned snapshot drops on return or ordinary unwind. Nothing persists
under a PAM key. Take fresh snapshots on the next callback.

## Private transaction data

Use the unsafe [private data methods](../README.md#private-module-data)
only after proving all their safety conditions, even for a lookup expected
to miss. A key locates an untyped pointer visible to other modules.
Reading a tag from an unknown pointer is already unsafe. Control every
reader, writer and intermediary for the whole transaction. Require the
same Rust type, build, ABI and allocator and keep the module, destructor
and dependencies resident through final cleanup. Store only non-secret
values with quiet destructors. Never call back into the handle from a
destructor or depend on the order of cleanup across keys.

| Event | Ownership |
| --- | --- |
| Failed registration | The caller still owns the candidate. Pamlume drops it locally, including on unknown status. Any existing registration stays with PAM. |
| Successful registration | PAM takes responsibility for one matching cleanup. A reader borrows the value only within its closure. A reader panic ends the borrow and leaves ownership unchanged. |
| Replacement | [Linux-PAM](https://man7.org/linux/man-pages/man3/pam_set_data.3.html) calls the previous cleanup synchronously with `PAM_DATA_REPLACE`. No old borrow may survive replacement. |
| [Transaction end](https://man7.org/linux/man-pages/man3/pam_end.3.html) | PAM calls the remaining cleanup before releasing handlers. `PAM_DATA_SILENT` requests quiet cleanup. It still requires destruction. |

Keep the service fixed from creation through teardown. Recheck service
and cached user on every callback. Discard stale state, require an
explicit new attempt and prevent reuse. Key equality grants nothing.

The [final-dispatch exception](../README.md#final-dispatch-only) requires
the exact qualified runtime, independent proof of continuous residency
and every application and handler restriction in that contract.
`DF_1_NODELETE` alone proves neither residency of dependencies nor pointer
origin. No context or borrow may span the assignment. Even a refused
attempt or an identical label makes the state discard-only. No effects,
fresh queries, conversation or registration may follow from it, even on
a miss. Finish the selected dispatch and go directly to `pam_end` on
every outcome. Without the full proof, use callback-local state.

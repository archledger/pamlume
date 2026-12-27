// SPDX-License-Identifier: MIT OR Apache-2.0

use super::Context;
#[cfg(not(test))]
use crate::native;
use crate::{dispatch, Error, Status};
use std::ffi::{c_int, c_void, CStr};
use std::mem::MaybeUninit;
use std::ptr;
#[cfg(test)]
use tests as native;

impl Context<'_> {
    /// Registers or replaces a private, non-secret value for this transaction.
    ///
    /// Prefer callback-local variables when later callbacks do not need
    /// the value. Start each callback with fresh service and user snapshots.
    /// A key identifies a slot only. It conveys no type, identity or permission.
    ///
    /// On success PAM takes responsibility for calling the matching destructor
    /// once, on replacement or at `pam_end`. Replacement drops the old value
    /// synchronously with `PAM_DATA_REPLACE`. Even `PAM_DATA_SILENT` runs
    /// cleanup. The [native cleanup callback](https://man7.org/linux/man-pages/man3/pam_set_data.3.html)
    /// installed by Pamlume ignores both flags and catches
    /// ordinary Rust unwinds independently of dispatch; it cannot report
    /// failure or roll back replacement. There is no secret erasure.
    ///
    /// # Errors
    /// On failure the candidate is dropped locally before returning. The
    /// previous registration remains PAM's responsibility. Recognized failures yield
    /// [`Error::Pam`], other codes yield [`Error::UnknownStatus`].
    ///
    /// # Panics
    /// A panic dropping a rejected candidate propagates to the calling handler.
    ///
    /// # Safety
    /// Prove these conditions before the first typed access, including a
    /// lookup expected to miss:
    ///
    /// - Control every reader and writer of `name` on this handle from creation
    ///   through `pam_end`. Exclude foreign readers and writers, including
    ///   interposers.
    ///   Only this method may populate it. Use exactly the same non-secret `T`,
    ///   build, ABI and allocator throughout. A name cannot prove ownership.
    /// - Audit every transport intermediary. It must preserve the exact pointer,
    ///   status, ownership and exactly-once cleanup semantics without inspecting,
    ///   dereferencing, retaining or substituting the object. An ordinary caller
    ///   cannot infer these guarantees from the API.
    /// - Require Linux-PAM's ownership contract: failure neither retains nor
    ///   cleans the candidate; success preserves its exact pointer and invokes
    ///   its cleanup once. Keep the same module, allocator, matching destructor
    ///   and all dependencies continuously resident from before that first
    ///   access until final cleanup returns. Never reload handlers.
    /// - Keep `name` and callback arguments independent of replaced storage.
    ///   Exclude outstanding aliases at replacement or end, concurrent or
    ///   recursive handle use (including from destructors and panic hooks),
    ///   invalid thread transfers and use in a multithreaded process's
    ///   fork child before exec, including `pam_end`.
    ///   Any thread handoff must synchronize access and support cleanup there.
    /// - `T` must support quiet, independent destruction on the cleanup thread,
    ///   without calling PAM on the handle or relying on other keys' lifetimes.
    ///
    /// **Keep `PAM_SERVICE` fixed** from handle creation through `pam_end`.
    /// The sole exception requires proof of all the following in addition to
    /// the conditions above:
    ///
    /// - Use only one of the qualified x86-64 glibc Linux-PAM 1.7.x runtime
    ///   builds: Arch (`1.7.3-1`, glibc `2.44+r95+ga19add984c22-1`), Fedora 44
    ///   (`1.7.2-2.fc44`, glibc `2.43-9.fc44.x86_64`), Debian testing
    ///   (`1.7.0-8`, glibc `2.43-7`) or Ubuntu 26.10 (`1.7.0-5ubuntu4`, glibc
    ///   `2.44-1ubuntu2.1`). Verify the actual loaded module's identity and ELF
    ///   `DF_1_NODELETE` flag. Prove continuous residency for the full interval
    ///   above independently of PAM's handler references. The flag alone is
    ///   insufficient.
    /// - One thread must own the handle from creation through `pam_end`.
    ///   Never transfer or re-enter it. No child may access or clean it.
    ///   Any earlier helper must finish before the first registration attempt.
    ///   From that attempt, even if it fails, until `pam_end` returns, never
    ///   fork or spawn a process.
    /// - Verify the application and the entire handler list. Allow at most
    ///   one service assignment attempt per handle, only after successful
    ///   registration and inside the already selected final dispatch.
    ///   Finish the attempt before the consuming callback begins and before
    ///   creating any subsequent Rust `Context`. No context, borrow or alias
    ///   to items or module data may span the attempt. Keep assignment input
    ///   independent of replaced storage.
    /// - Even an identical or failed assignment is terminal for the datum.
    ///   Permit only inspection, consumption for discard and quiet cleanup.
    ///   Never register or replace data, even on a miss. No fresh query or
    ///   conversation. Even if service and user still match, neither the old
    ///   state nor the prior identity may justify a grant, transfer or any
    ///   other effect. Unrelated handlers may return independent statuses.
    /// - Finish only the selected dispatch. On every outcome the application
    ///   must go directly to `pam_end`. No further dispatch, session close,
    ///   refresh, retry, resumption or restoration, even on error.
    ///
    /// # Examples
    /// Safe callers cannot register values:
    ///
    /// ```compile_fail,E0133
    /// fn register(ctx: &mut pamlume::Context<'_>) {
    ///     let _ = ctx.set_data(c"marker", 1u32);
    /// }
    /// ```
    ///
    /// The value cannot borrow callback storage:
    ///
    /// ```compile_fail,E0521
    /// fn borrow(ctx: &mut pamlume::Context<'_>, value: &u32) {
    ///     let _ = unsafe { ctx.set_data(c"marker", value) };
    /// }
    /// ```
    ///
    /// Even a `'static` value must be `Send` and `Sync`:
    ///
    /// ```compile_fail,E0277
    /// fn store(ctx: &mut pamlume::Context<'_>, guard: std::sync::MutexGuard<'static, u32>) {
    ///     let _ = unsafe { ctx.set_data(c"marker", guard) };
    /// }
    /// ```
    ///
    /// ```compile_fail,E0277
    /// fn store(ctx: &mut pamlume::Context<'_>) {
    ///     let _ = unsafe { ctx.set_data(c"marker", std::cell::Cell::new(1u32)) };
    /// }
    /// ```
    pub unsafe fn set_data<T: Send + Sync + 'static>(
        &mut self,
        name: &CStr,
        value: T,
    ) -> Result<(), Error> {
        let candidate = Box::into_raw(Box::new(value));
        // SAFETY: The caller guarantees exclusive access, independent name
        // storage and residency of this Box's matching cleanup.
        let code = unsafe {
            native::pam_set_data(
                self.handle.as_ptr(),
                name.as_ptr(),
                candidate.cast(),
                cleanup::<T>,
            )
        };
        // SAFETY: PAM acquired the candidate exactly on success.
        unsafe { finish_registration(code, candidate) }
    }

    /// Borrows a private value for one call to `read`.
    ///
    /// Returns `Ok(Some(result))` for a present value. Only `PAM_NO_MODULE_DATA`
    /// yields `Ok(None)`. On a fixed service, recheck service and user on each
    /// callback and reset state explicitly for a new attempt. The handle can
    /// outlive both an attempt and the identity that started it.
    ///
    /// # Errors
    /// Success with null yields [`Error::InvalidOutput`]. Other native failures
    /// yield [`Error::Pam`] or [`Error::UnknownStatus`]. None invoke `read`.
    ///
    /// # Panics
    /// A panic in `read` propagates to the calling handler. Unwinding ends
    /// the borrow. PAM still owns the value until replacement or teardown.
    ///
    /// # Safety
    /// Uphold all [registration requirements](Self::set_data) before any
    /// lookup, even an expected miss. Every successful non-null lookup must
    /// return the original live, aligned `Box<T>` pointer from [`Self::set_data`]
    /// with exactly this type, build, ABI and allocator.
    /// Guarantee shared read access for the entire closure. No mutation,
    /// replacement, cleanup or re-entry on this handle may overlap the borrow.
    /// Never retain pointers into the value or probe foreign data: neither
    /// `name` nor `T` verifies provenance.
    ///
    /// After a terminal assignment attempt, limit passive identity checks and
    /// inspection of previously registered state to discard. PAM retains the
    /// box. Observing an inert marker ID for diagnostics grants nothing and
    /// must trigger no effect. A service snapshot cannot rule out an attempt.
    ///
    /// # Examples
    /// Even a read requires `unsafe`:
    ///
    /// ```compile_fail,E0133
    /// fn read(ctx: &mut pamlume::Context<'_>) {
    ///     let _ = ctx.with_data(c"marker", |value: &u32| *value);
    /// }
    /// ```
    ///
    /// The borrow cannot escape:
    ///
    /// ```compile_fail
    /// fn leak(ctx: &mut pamlume::Context<'_>) {
    ///     let _ = unsafe { ctx.with_data(c"marker", |value: &u32| value) };
    /// }
    /// ```
    pub unsafe fn with_data<T: Send + Sync + 'static, R>(
        &mut self,
        name: &CStr,
        read: impl for<'a> FnOnce(&'a T) -> R,
    ) -> Result<Option<R>, Error> {
        let mut slot = MaybeUninit::new(ptr::null());
        // SAFETY: Access is exclusive, the name is stable and the slot writable.
        let code =
            unsafe { native::pam_get_data(self.handle.as_ptr(), name.as_ptr(), slot.as_mut_ptr()) };
        // SAFETY: The integration guarantees the exact T and a stable shared borrow.
        unsafe { read_data(code, &slot, read) }
    }
}

/// # Safety
/// `candidate` came from `Box::into_raw`. Only success transferred ownership;
/// on failure this function owns the untouched box exclusively.
unsafe fn finish_registration<T>(code: c_int, candidate: *mut T) -> Result<(), Error> {
    if code == Status::SUCCESS.code() {
        return Ok(());
    }
    // SAFETY: Failure left the original box exclusively here, even for unknown codes.
    drop(unsafe { Box::from_raw(candidate) });
    Err(Error::Pam(Status::try_from(code)?))
}

/// # Safety
/// `data` must be the original, exclusively owned `Box<T>` pointer, delivered
/// once. Both the handle and the cleanup flags are ignored.
unsafe extern "C" fn cleanup<T>(_: *mut c_void, data: *mut c_void, _: c_int) {
    dispatch::guarded(|| {
        // SAFETY: The matching registration transferred this exact box to PAM.
        drop(unsafe { Box::from_raw(data.cast::<T>()) });
        Status::SUCCESS
    });
}

/// # Safety
/// On success `slot` must contain null or a pointer valid as `&T` throughout
/// `read`. No other status requires an initialized slot.
unsafe fn read_data<T, R>(
    code: c_int,
    slot: &MaybeUninit<*const c_void>,
    read: impl for<'a> FnOnce(&'a T) -> R,
) -> Result<Option<R>, Error> {
    match Status::try_from(code)? {
        Status::NO_MODULE_DATA => Ok(None),
        Status::SUCCESS => {
            // SAFETY: Only success guarantees initialized output.
            let data = unsafe { slot.assume_init() };
            // SAFETY: Every non-null pointer satisfies the caller's shared borrow contract.
            let value = unsafe { data.cast::<T>().as_ref() }.ok_or(Error::InvalidOutput)?;
            Ok(Some(read(value)))
        }
        status => Err(Error::Pam(status)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
    use std::sync::Arc;

    #[test]
    fn missing_null_and_failure_never_call_reader() {
        let unspecified = MaybeUninit::<*const c_void>::uninit();
        for (code, expected) in [
            (18, Ok(None)),
            (4, Err(Error::Pam(Status::SYSTEM_ERR))),
            (-1, Err(Error::UnknownStatus(-1))),
        ] {
            // SAFETY: No failure status requires initialized output.
            let result = unsafe {
                read_data::<_, ()>(code, &unspecified, |_: &u32| panic!("read on error"))
            };
            assert_eq!(result, expected);
        }
        let null = MaybeUninit::new(ptr::null());
        // SAFETY: This success slot is initialized to null.
        let result = unsafe { read_data::<_, ()>(0, &null, |_: &u32| panic!("read null")) };
        assert_eq!(result, Err(Error::InvalidOutput));
    }

    struct Count(Arc<AtomicUsize>);

    impl Drop for Count {
        fn drop(&mut self) {
            self.0.fetch_add(1, Relaxed);
        }
    }

    // Synthetic one-key transaction. Retain only successful registrations.
    type Cleanup = unsafe extern "C" fn(*mut c_void, *mut c_void, c_int);

    #[derive(Default)]
    struct Store {
        result: c_int,
        entry: Option<(*mut c_void, Cleanup)>,
    }

    impl Store {
        /// # Safety
        /// Use only the two data methods backed by this test double.
        unsafe fn context(&mut self, result: c_int) -> Context<'_> {
            self.result = result;
            Context {
                handle: ptr::NonNull::from(self).cast(),
                callback: crate::context::Callback::Other,
                silent: false,
                _call: std::marker::PhantomData,
            }
        }

        fn release(&mut self, status: c_int) {
            if let Some((data, dispose)) = self.entry.take() {
                // SAFETY: The successful store supplied this live box and
                // matching callback. Removal transfers sole ownership to it.
                unsafe { dispose(ptr::from_mut(self).cast(), data, status) };
            }
        }
    }

    /// # Safety
    /// Use an exclusive Store handle, a valid key and a matching box and cleanup.
    pub(super) unsafe fn pam_set_data(
        handle: *mut c_void,
        name: *const std::ffi::c_char,
        data: *mut c_void,
        dispose: Cleanup,
    ) -> c_int {
        // SAFETY: The test context borrows this Store exclusively and the key is live.
        let (store, key) = unsafe { (&mut *handle.cast::<Store>(), CStr::from_ptr(name)) };
        assert_eq!(key, c"marker");
        if store.result == 0 {
            store.release(0x2000_0000);
            store.entry = Some((data, dispose));
        }
        store.result
    }

    /// # Safety
    /// Use a live Store handle, a valid key and a writable output slot.
    pub(super) unsafe fn pam_get_data(
        handle: *const c_void,
        name: *const std::ffi::c_char,
        out: *mut *const c_void,
    ) -> c_int {
        // SAFETY: The test context borrows this Store and the key is live.
        let (store, key) = unsafe { (&*handle.cast::<Store>(), CStr::from_ptr(name)) };
        assert_eq!(key, c"marker");
        let Some((data, _)) = store.entry else {
            return 18;
        };
        // SAFETY: Caller supplies a writable slot. The Store retains ownership.
        unsafe { *out = data };
        0
    }

    #[test]
    fn failed_store_drops_candidate() {
        let mut store = Store::default();
        let live = Arc::new(AtomicUsize::new(0));
        // SAFETY: Only the synthetic data methods see this exclusive Store.
        // A failed first registration leaves the new transaction empty.
        unsafe {
            let mut ctx = store.context(5);
            let candidate = Arc::new(AtomicUsize::new(0));
            assert_eq!(
                ctx.set_data(c"marker", Count(candidate.clone())),
                Err(Error::Pam(Status::BUF_ERR))
            );
            assert_eq!(candidate.load(Relaxed), 1);
            assert_eq!(ctx.with_data(c"marker", |_: &Count| ()), Ok(None));
        }
        // SAFETY: Only this test writes the key, always with Count. The test
        // backend holds the matching cleanup until the explicit end below.
        unsafe { store.context(0).set_data(c"marker", Count(live.clone())) }.unwrap();
        for (code, expected) in [
            (4, Error::Pam(Status::SYSTEM_ERR)),
            (5, Error::Pam(Status::BUF_ERR)),
            (99, Error::UnknownStatus(99)),
        ] {
            let rejected = Arc::new(AtomicUsize::new(0));
            // SAFETY: Only the synthetic data methods see this Store.
            let mut ctx = unsafe { store.context(code) };
            // SAFETY: The same exclusive store rejects this candidate untouched.
            let result = unsafe { ctx.set_data(c"marker", Count(rejected.clone())) };
            assert_eq!(result, Err(expected));
            assert_eq!(rejected.load(Relaxed), 1);
            assert_eq!(live.load(Relaxed), 0);
            // SAFETY: The original Count remains registered and is read once.
            let original =
                unsafe { ctx.with_data(c"marker", |m: &Count| Arc::ptr_eq(&live, &m.0)) };
            assert_eq!(original, Ok(Some(true)));
        }
        store.release(6);
        assert_eq!(live.load(Relaxed), 1);
    }

    #[test]
    fn replacement_then_end() {
        let mut store = Store::default();
        let first = Arc::new(AtomicUsize::new(0));
        let last = Arc::new(AtomicUsize::new(0));
        // SAFETY: Only the synthetic data methods see this Store.
        let mut ctx = unsafe { store.context(0) };
        // SAFETY: Only this exclusive store receives the two Count boxes and
        // runs each matching cleanup once, with no overlapping borrows.
        unsafe { ctx.set_data(c"marker", Count(first.clone())) }.unwrap();
        assert_eq!(first.load(Relaxed), 0);
        // SAFETY: Same exclusive store, independent arguments, no aliases.
        unsafe { ctx.set_data(c"marker", Count(last.clone())) }.unwrap();
        assert_eq!((first.load(Relaxed), last.load(Relaxed)), (1, 0));
        let code = dispatch::guarded(|| {
            // SAFETY: The second Count remains live throughout the reader.
            let _ =
                unsafe { ctx.with_data(c"marker", |_: &Count| -> () { panic!("synthetic read") }) };
            Status::SUCCESS
        });
        assert_eq!(code, Status::SYSTEM_ERR.code());
        assert_eq!((first.load(Relaxed), last.load(Relaxed)), (1, 0));
        store.release(0x4000_0000 | code);
        assert_eq!((first.load(Relaxed), last.load(Relaxed)), (1, 1));
    }

    #[test]
    fn failed_registration_reclaims_candidate_even_on_unknown_status() {
        for (code, error) in [
            (5, Error::Pam(Status::BUF_ERR)),
            (18, Error::Pam(Status::NO_MODULE_DATA)),
            (99, Error::UnknownStatus(99)),
        ] {
            let drops = Arc::new(AtomicUsize::new(0));
            let candidate = Box::into_raw(Box::new(Count(drops.clone())));
            // SAFETY: No other owner acquired this Box or will clean it up.
            let result = unsafe { finish_registration(code, candidate) };
            assert_eq!(result, Err(error));
            assert_eq!(drops.load(Relaxed), 1);
        }
    }

    #[test]
    fn successful_registration_borrows_once_then_drops_even_when_silent() {
        for status in [0x2000_0000, 6, 0x4000_0006] {
            let drops = Arc::new(AtomicUsize::new(0));
            let data = Box::into_raw(Box::new(Count(drops.clone())));
            // SAFETY: Simulate transfer to one owner that will call cleanup below.
            let result = unsafe { finish_registration(0, data) };
            assert_eq!(result, Ok(()));
            assert_eq!(drops.load(Relaxed), 0);
            let slot = MaybeUninit::new(data.cast_const().cast());
            let mut calls = 0;
            // SAFETY: The slot points at the live, unmodified Count through the read.
            let result = unsafe {
                read_data(0, &slot, |m: &Count| {
                    calls += 1;
                    Arc::ptr_eq(&drops, &m.0)
                })
            };
            assert_eq!(result, Ok(Some(true)));
            assert_eq!(calls, 1);
            assert_eq!(drops.load(Relaxed), 0);
            // SAFETY: This is the sole cleanup of that Count. The handle is unused.
            unsafe { cleanup::<Count>(ptr::null_mut(), data.cast(), status) };
            assert_eq!(drops.load(Relaxed), 1);
        }
    }

    #[test]
    fn cleanup_drops_zero_sized_values() {
        static DROPS: AtomicUsize = AtomicUsize::new(0);
        struct Empty;
        impl Drop for Empty {
            fn drop(&mut self) {
                DROPS.fetch_add(1, Relaxed);
            }
        }
        let data = Box::into_raw(Box::new(Empty));
        // SAFETY: The original aligned Box pointer is consumed exactly once.
        unsafe { cleanup::<Empty>(ptr::null_mut(), data.cast(), 0) };
        assert_eq!(DROPS.load(Relaxed), 1);
    }

    #[test]
    fn cleanup_contains_both_destructor_and_payload_panics() {
        struct Panic(Arc<AtomicUsize>);
        impl Drop for Panic {
            fn drop(&mut self) {
                if self.0.fetch_add(1, Relaxed) == 0 {
                    std::panic::panic_any(Self(self.0.clone()));
                }
                panic!("payload disposal");
            }
        }
        let drops = Arc::new(AtomicUsize::new(0));
        let data = Box::into_raw(Box::new(Panic(drops.clone())));
        // SAFETY: This matching cleanup owns the only Box and ignores the handle.
        unsafe { cleanup::<Panic>(ptr::null_mut(), data.cast(), 0x2000_0000) };
        assert_eq!(drops.load(Relaxed), 2);
    }
}

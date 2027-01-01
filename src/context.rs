// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::native::{MessageStyle, StringItem};
use crate::{native, Error, Status};
use std::alloc::Layout;
use std::ffi::{c_char, c_int, c_void, CStr, CString};
use std::marker::PhantomData;
use std::mem::MaybeUninit;
use std::ptr::{self, NonNull};
use std::slice;

mod conversation;
mod data;
mod environment;
mod password;
mod prompt;
mod reply;
mod token;
pub use conversation::{ConversationError, Message, Replies};
pub use environment::EnvError;
pub use password::{NewPassword, OldPassword, PasswordAccess, PasswordError};
pub use prompt::{Echo, PromptOutcome, Reply};
pub use token::{AuthToken, TokenAcquisition, TokenError};

pub(crate) enum Callback {
    Authenticate,
    Password(crate::PasswordPhase),
    Other,
}

/// Exclusive access to the application's PAM transaction for one callback.
///
/// [`Self::converse`], [`Self::prompt`], [`Self::acquire_user`] and [`Self::acquire_token`] can prompt.
/// [`Self::password`] also permits phase-specific acquisition that may prompt.
/// Snapshots and token borrows preserve empty strings and non-UTF-8 bytes.
/// Optional items yield `None` only for null.
pub struct Context<'call> {
    handle: NonNull<c_void>,
    pub(crate) callback: Callback,
    silent: bool,
    _call: PhantomData<&'call mut c_void>,
}

/// The outcome of one explicit [`Context::acquire_user`] request.
#[must_use = "decide how to handle a pending username request"]
pub enum UserAcquisition {
    /// An owned snapshot of the unverified username, which may be empty.
    Name(CString),
    /// The callback was silent and the transaction had no cached username.
    Silent,
    /// The conversation returned `PAM_CONV_AGAIN` and is waiting for input.
    Pending,
}

/// The outcome of one [`Context::info`] or [`Context::error`] request.
///
/// Pamlume neither retries nor deduplicates messages. On `Pending`, a
/// resumable handler may return [`Status::INCOMPLETE`] before doing work
/// it cannot repeat. The application must keep its conversation state and
/// resume the same operation on the same handle with the same flags. The
/// handler must then submit the same message with the same style.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
#[must_use = "decide how to handle a pending message"]
pub enum MessageOutcome {
    /// The application accepted the message. It may never show it.
    Accepted,
    /// `PAM_SILENT` suppressed the request before any native call.
    Silent,
    /// The conversation returned `PAM_CONV_AGAIN`.
    Pending,
}

/// Severity of a module diagnostic submitted by [`Context::log_diagnostic`].
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
#[non_exhaustive]
pub enum DiagnosticLevel {
    /// An error condition (`LOG_ERR`).
    Error,
    /// A warning (`LOG_WARNING`), as in [`Context::warning`].
    Warning,
    /// An informational event (`LOG_INFO`).
    Info,
}

impl Context<'_> {
    /// Copies the current service name, preserving empty and non-UTF-8 values.
    ///
    /// # Errors
    /// Returns [`Error::InvalidOutput`] for a missing service, or [`Error::Pam`]
    /// or [`Error::UnknownStatus`] if the lookup fails.
    pub fn service(&mut self) -> Result<CString, Error> {
        service_value(self.item(StringItem::Service)?)
    }

    /// Copies the cached user without prompting. A missing user yields `None`.
    ///
    /// An empty name is present. Other modules may change the user after this read.
    ///
    /// # Errors
    /// Returns [`Error::Pam`] or [`Error::UnknownStatus`] if the lookup fails.
    pub fn cached_user(&mut self) -> Result<Option<CString>, Error> {
        self.item(StringItem::User)
    }

    /// Copies the unverified requesting username (`PAM_RUSER`) without prompting.
    ///
    /// The requester may be local or remote. This item is independent of the
    /// target account ([`Self::cached_user`]) and origin host ([`Self::remote_host`]).
    /// Each call reads it once, even under `PAM_SILENT`. A missing name yields
    /// `None`. Empty names and non-UTF-8 bytes are preserved.
    ///
    /// # Errors
    /// Returns [`Error::Pam`] or [`Error::UnknownStatus`] if the lookup fails.
    pub fn requesting_user(&mut self) -> Result<Option<CString>, Error> {
        self.item(StringItem::RequestingUser)
    }

    /// Obtains the username, asking the application if necessary and permitted.
    ///
    /// With `PAM_SILENT` this only reads [`Self::cached_user`]. Each non-silent
    /// request calls `pam_get_user` once. Linux-PAM uses the cached name if
    /// present. Otherwise it may prompt the application. It caches
    /// the reply on success. On a later request, Linux-PAM 1.7.3 can return
    /// an earlier conversation error without prompting again.
    ///
    /// `Some` supplies literal bytes, even when empty.
    /// `None` selects `PAM_USER_PROMPT` or Linux-PAM's default.
    ///
    /// On [`UserAcquisition::Pending`], a resumable handler can return
    /// [`Status::INCOMPLETE`] before performing any nonrepeatable work. The
    /// application must wait for input and repeat the same operation on the
    /// same handle with the same flags. Use the same prompt on re-entry.
    ///
    /// # Errors
    /// [`Error::Pam`] preserves other failures, including cancellation reported
    /// as `PAM_CONV_ERR`, `PAM_ABORT` and a raw `PAM_INCOMPLETE`. Unknown codes
    /// yield [`Error::UnknownStatus`]. A successful `pam_get_user` without a
    /// name yields [`Error::InvalidOutput`].
    ///
    /// # Examples
    /// This handler can resume but never grants access based on a name.
    ///
    /// ```no_run
    /// use pamlume::{Context, Status, UserAcquisition};
    ///
    /// fn check_name(ctx: &mut Context<'_>) -> Status {
    ///     match ctx.acquire_user(Some(c"Username: ")) {
    ///         Ok(UserAcquisition::Pending) => Status::INCOMPLETE,
    ///         Ok(UserAcquisition::Name(_)) => Status::PERM_DENIED,
    ///         Ok(UserAcquisition::Silent) | Err(_) => Status::AUTH_ERR,
    ///     }
    /// }
    /// ```
    pub fn acquire_user(&mut self, prompt: Option<&CStr>) -> Result<UserAcquisition, Error> {
        if self.silent {
            return Ok(self
                .cached_user()?
                .map_or(UserAcquisition::Silent, UserAcquisition::Name));
        }
        let mut slot = MaybeUninit::new(ptr::null());
        let prompt = prompt.map_or(ptr::null(), CStr::as_ptr);
        // SAFETY: The handle is exclusive and the slot writable. The prompt borrow
        // covers this call; Linux-PAM copies any prompt it needs for resumption.
        let code = unsafe { native::pam_get_user(self.handle.as_ptr(), slot.as_mut_ptr(), prompt) };
        // SAFETY: On success PAM's string remains stable until the copy finishes.
        unsafe { acquired_user(code, &slot) }
    }

    /// Sends one informational message (`PAM_TEXT_INFO`) unless `PAM_SILENT` is set.
    ///
    /// The application receives literal bytes, including percent signs, without
    /// a request for input. Keep secrets out of messages. This is a conversation
    /// with the application; Linux-PAM may log generic failure diagnostics.
    ///
    /// # Errors
    /// [`Error::Pam`] preserves failures including `PAM_CONV_ERR`, `PAM_BUF_ERR`,
    /// `PAM_ABORT` and a raw `PAM_INCOMPLETE`. Only `PAM_CONV_AGAIN` yields
    /// [`MessageOutcome::Pending`]. Unknown codes yield [`Error::UnknownStatus`].
    pub fn info(&mut self, message: &CStr) -> Result<MessageOutcome, Error> {
        self.display(MessageStyle::Info, message)
    }

    /// Sends one error message (`PAM_ERROR_MSG`) unless `PAM_SILENT` is set.
    ///
    /// Like [`Self::info`], this sends literal bytes to the application without
    /// asking for input. Keep secrets out of messages.
    ///
    /// # Errors
    /// Returns [`Error::Pam`] or [`Error::UnknownStatus`] as in [`Self::info`].
    ///
    /// # Examples
    /// This resumable handler denies access even if the application accepts the message.
    ///
    /// ```no_run
    /// use pamlume::{Context, MessageOutcome, Status};
    ///
    /// fn refuse(ctx: &mut Context<'_>) -> Status {
    ///     match ctx.error(c"Access denied") {
    ///         Ok(MessageOutcome::Pending) => Status::INCOMPLETE,
    ///         Ok(MessageOutcome::Accepted | MessageOutcome::Silent) => Status::PERM_DENIED,
    ///         Err(_) => Status::AUTH_ERR,
    ///     }
    /// }
    /// ```
    pub fn error(&mut self, message: &CStr) -> Result<MessageOutcome, Error> {
        self.display(MessageStyle::Error, message)
    }

    fn display(&mut self, style: MessageStyle, message: &CStr) -> Result<MessageOutcome, Error> {
        if self.silent {
            return Ok(MessageOutcome::Silent);
        }
        // SAFETY: The handle is exclusive. Both C strings live through the call;
        // %s reads one string and a null output leaves reply cleanup to libpam.
        let code = unsafe {
            native::pam_prompt(
                self.handle.as_ptr(),
                style as c_int,
                ptr::null_mut(),
                c"%s".as_ptr(),
                message.as_ptr(),
            )
        };
        message_outcome(code)
    }

    /// Submits one literal `LOG_WARNING` diagnostic through Linux-PAM.
    ///
    /// This calls `pam_syslog` once, even under `PAM_SILENT`, without invoking
    /// the conversation. It reports no delivery status and leaves the callback
    /// result to the module.
    ///
    /// Percent signs are literal. Supply only trusted, nonsensitive text.
    /// Exclude identities, secrets, untrusted input and line breaks. Pamlume
    /// does not sanitize the message or control where it goes.
    pub fn warning(&mut self, message: &CStr) {
        self.log_diagnostic(DiagnosticLevel::Warning, message);
    }

    /// Submits one literal diagnostic through Linux-PAM at the selected severity.
    ///
    /// This calls `pam_syslog` once, even under `PAM_SILENT`, without invoking
    /// the conversation or changing the process log mask. Delivery is not
    /// guaranteed. The module still chooses its callback result. For messages
    /// to the application, use [`Self::info`] or [`Self::error`].
    ///
    /// Percent signs and non-UTF-8 bytes pass through literally. Supply only
    /// trusted, nonsensitive, single-line text. Exclude identities, secrets
    /// and untrusted input. Pamlume does not sanitize the message or control
    /// its destination. Linux-PAM may add module, service and operation names.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use pamlume::{Context, DiagnosticLevel, Status};
    ///
    /// fn invalid_config(ctx: &mut Context<'_>) -> Status {
    ///     ctx.log_diagnostic(DiagnosticLevel::Error, c"Invalid module configuration");
    ///     Status::ABORT
    /// }
    /// ```
    pub fn log_diagnostic(&mut self, level: DiagnosticLevel, message: &CStr) {
        let priority: c_int = match level {
            DiagnosticLevel::Error => 3,
            DiagnosticLevel::Warning => 4,
            DiagnosticLevel::Info => 6,
        };
        // SAFETY: The handle is live and exclusive and the match limits the priority.
        // The fixed %s reads one const char pointer. Both strings stay readable and immutable.
        unsafe {
            native::pam_syslog(
                self.handle.as_ptr(),
                priority,
                c"%s".as_ptr(),
                message.as_ptr(),
            );
        }
    }

    /// Copies `PAM_RHOST` without resolving the name or deciding locality.
    ///
    /// A missing host leaves the request's origin unknown.
    ///
    /// # Errors
    /// Returns [`Error::Pam`] or [`Error::UnknownStatus`] if the lookup fails.
    pub fn remote_host(&mut self) -> Result<Option<CString>, Error> {
        self.item(StringItem::RemoteHost)
    }

    /// Copies `PAM_TTY` verbatim, even when it looks like an X display.
    ///
    /// # Errors
    /// Returns [`Error::Pam`] or [`Error::UnknownStatus`] if the lookup fails.
    pub fn tty(&mut self) -> Result<Option<CString>, Error> {
        self.item(StringItem::Tty)
    }

    /// Copies Linux-PAM's `PAM_XDISPLAY` independently of [`Self::tty`].
    ///
    /// # Errors
    /// Returns [`Error::Pam`] or [`Error::UnknownStatus`] if the lookup fails.
    pub fn x_display(&mut self) -> Result<Option<CString>, Error> {
        self.item(StringItem::XDisplay)
    }

    fn item(&mut self, item: StringItem) -> Result<Option<CString>, Error> {
        let mut slot = MaybeUninit::new(ptr::null());
        // SAFETY: The callback holds exclusive access to the live handle; the slot is writable.
        let code =
            unsafe { native::pam_get_item(self.handle.as_ptr(), item as c_int, slot.as_mut_ptr()) };
        // SAFETY: StringItem admits only nullable C strings. Exclusive access
        // keeps PAM's storage stable until the copy finishes.
        unsafe { snapshot(code, &slot) }
    }
}

fn check_status(code: c_int) -> Result<(), Error> {
    match Status::try_from(code)? {
        Status::SUCCESS => Ok(()),
        status => Err(Error::Pam(status)),
    }
}

/// # Safety
/// On success, `slot` must contain null or a pointer satisfying [`CStr::from_ptr`]
/// for the duration of the copy. On failure the slot may be uninitialized.
unsafe fn snapshot<T>(code: c_int, slot: &MaybeUninit<*const T>) -> Result<Option<CString>, Error> {
    check_status(code)?;
    // SAFETY: A successful lookup guarantees an initialized pointer.
    let value = unsafe { slot.assume_init() };
    if value.is_null() {
        return Ok(None);
    }
    // SAFETY: The non-null item remains readable and unchanged through its terminator.
    Ok(Some(unsafe { CStr::from_ptr(value.cast()) }.to_owned()))
}

/// # Safety
/// The output of `pam_get_user` must meet [`snapshot`]'s requirements.
unsafe fn acquired_user(
    code: c_int,
    slot: &MaybeUninit<*const c_char>,
) -> Result<UserAcquisition, Error> {
    if code == Status::CONV_AGAIN.code() {
        return Ok(UserAcquisition::Pending);
    }
    // SAFETY: The caller guarantees a valid string or null on success only.
    unsafe { snapshot(code, slot) }?
        .map(UserAcquisition::Name)
        .ok_or(Error::InvalidOutput)
}

fn message_outcome(code: c_int) -> Result<MessageOutcome, Error> {
    match Status::try_from(code)? {
        Status::SUCCESS => Ok(MessageOutcome::Accepted),
        Status::CONV_AGAIN => Ok(MessageOutcome::Pending),
        status => Err(Error::Pam(status)),
    }
}

fn service_value(value: Option<CString>) -> Result<CString, Error> {
    value.ok_or(Error::InvalidOutput)
}

/// Module arguments borrowed for one callback.
pub struct Arguments<'call>(Vec<&'call CStr>);

impl<'call> Arguments<'call> {
    /// Preserves the caller's order, duplicates, empty strings and original bytes.
    pub fn as_slice(&self) -> &[&'call CStr] {
        &self.0
    }
}

/// # Safety
/// A non-null `pamh` must be a live PAM handle exclusively available for `'call`,
/// with no concurrent or recursive use. The caller must limit `'call` to this
/// callback, set its entry point before dispatch and meet the storage requirements
/// of [`arguments`] and the [native caller requirements](crate#native-caller-requirements).
pub(crate) unsafe fn inputs<'call>(
    pamh: *mut c_void,
    bits: c_int,
    argc: c_int,
    argv: *mut *const c_char,
) -> Result<(Context<'call>, Arguments<'call>), Status> {
    let handle = NonNull::new(pamh).ok_or(Status::SERVICE_ERR)?;
    // SAFETY: The caller guarantees stable vector storage and strings for this callback.
    let args = unsafe { arguments(argc, argv) }?;
    let context = Context {
        handle,
        callback: Callback::Other,
        silent: crate::flags::is_silent(bits),
        _call: PhantomData,
    };
    Ok((context, args))
}

fn argument_bytes(count: usize) -> Result<usize, Status> {
    Layout::array::<*const c_char>(count)
        .map(|layout| layout.size())
        .map_err(|_| Status::SERVICE_ERR)
}

/// # Safety
/// For a positive count with a representable extent, a non-null, aligned `argv`
/// must cover `argc` initialized pointers in one readable allocation, unchanged
/// during conversion. Each non-null element must satisfy [`CStr::from_ptr`] for `'a`.
unsafe fn arguments<'a>(argc: c_int, argv: *mut *const c_char) -> Result<Arguments<'a>, Status> {
    let count = usize::try_from(argc).map_err(|_| Status::SERVICE_ERR)?;
    if count == 0 {
        return Ok(Arguments(Vec::new()));
    }
    let bytes = argument_bytes(count)?;
    if argv.is_null() || !argv.is_aligned() || argv.addr().checked_add(bytes).is_none() {
        return Err(Status::SERVICE_ERR);
    }
    // SAFETY: The extent fits isize without address wrap. The caller supplies one
    // initialized, stable allocation at this non-null, aligned address.
    let pointers = unsafe { slice::from_raw_parts(argv, count) };
    if pointers.contains(&ptr::null()) {
        return Err(Status::SERVICE_ERR);
    }
    let strings = pointers
        .iter()
        .map(|&p| {
            // SAFETY: Every pointer is non-null and names an immutable C string for 'a.
            unsafe { CStr::from_ptr(p) }
        })
        .collect();
    Ok(Arguments(strings))
}

#[cfg(test)]
pub(crate) mod item_tests {
    use super::*;
    use std::cell::Cell;

    struct Items {
        // Expected Linux-PAM selector, return code and successful output.
        lookups: &'static [(c_int, c_int, Option<&'static CStr>)],
        live: Option<CString>,
    }

    impl Items {
        /// # Safety
        /// Use only the three item getters or silent user acquisition.
        unsafe fn context(&mut self, silent: bool) -> Context<'_> {
            Context {
                handle: NonNull::from(self).cast(),
                callback: Callback::Other,
                silent,
                _call: PhantomData,
            }
        }

        /// # Safety
        /// Call only `warning` and `log_diagnostic` on this synthetic handle.
        unsafe fn logging_context(&mut self, silent: bool) -> Context<'_> {
            Context {
                handle: NonNull::from(self).cast(),
                callback: Callback::Other,
                silent,
                _call: PhantomData,
            }
        }
    }

    /// # Safety
    /// Supply an exclusive Items handle and a writable output slot.
    pub(crate) unsafe fn pam_get_item(
        handle: *const c_void,
        item: c_int,
        out: *mut *const c_void,
    ) -> c_int {
        assert!(matches!(item, 2 | 4 | 8));
        // SAFETY: The test context borrows this Items exclusively.
        let items = unsafe { &mut *handle.cast_mut().cast::<Items>() };
        let &(expected, code, value) = items.lookups.split_off_first().expect("extra lookup");
        assert_eq!(item, expected);
        if code == 0 {
            items.live = value.map(CStr::to_owned);
            let value = items.live.as_deref().map_or(ptr::null(), CStr::as_ptr);
            // SAFETY: The slot is writable. Storage lasts through the copy
            // and is dropped on replacement, clearing or handle destruction.
            unsafe { *out = value.cast() };
        }
        code
    }

    pub(crate) unsafe fn pam_get_user(
        _: *mut c_void,
        _: *mut *const c_char,
        _: *const c_char,
    ) -> c_int {
        panic!("unexpected user acquisition")
    }

    pub(crate) unsafe fn pam_prompt(
        _: *mut c_void,
        _: c_int,
        _: *mut *mut c_char,
        _: *const c_char,
        _: *const c_char,
    ) -> c_int {
        panic!("unexpected conversation")
    }

    struct ExpectedLog {
        handle: *const c_void,
        priority: c_int,
        message: &'static CStr,
    }

    thread_local! {
        static EXPECTED_LOG: Cell<Option<ExpectedLog>> = const { Cell::new(None) };
    }

    fn expect_log(expected: ExpectedLog, submit: impl FnOnce()) {
        struct Reset;
        impl Drop for Reset {
            fn drop(&mut self) {
                EXPECTED_LOG.set(None);
            }
        }

        let _reset = Reset;
        assert!(EXPECTED_LOG.replace(Some(expected)).is_none());
        submit();
        assert!(EXPECTED_LOG.take().is_none(), "missing diagnostic");
    }

    /// # Safety
    /// Both strings must satisfy `CStr::from_ptr` throughout this call.
    pub(crate) unsafe fn pam_syslog(
        handle: *const c_void,
        priority: c_int,
        format: *const c_char,
        message: *const c_char,
    ) {
        let expected = EXPECTED_LOG.take().expect("unexpected diagnostic");
        assert_eq!(handle, expected.handle);
        assert_eq!(priority, expected.priority);
        // SAFETY: The caller keeps both strings readable and immutable through the comparison.
        let (format, message) = unsafe { (CStr::from_ptr(format), CStr::from_ptr(message)) };
        assert_eq!(format, c"%s");
        assert_eq!(message, expected.message);
    }

    #[test]
    fn diagnostics_submit_once_even_when_silent_and_preserve_callback_results() {
        use crate::DiagnosticLevel::{Error, Info, Warning};

        for silent in [false, true] {
            for (message, status) in [(c"%s %m \xff", Status::IGNORE), (c"", Status::SUCCESS)] {
                for (level, priority) in [
                    (Some(Error), 3),
                    (Some(Warning), 4),
                    (Some(Info), 6),
                    (None, 4),
                ] {
                    let mut items = Items {
                        lookups: &[],
                        live: None,
                    };
                    // SAFETY: Only logging methods see this fresh handle.
                    let mut ctx = unsafe { items.logging_context(silent) };
                    let expected = ExpectedLog {
                        handle: ctx.handle.as_ptr(),
                        priority,
                        message,
                    };
                    let code = crate::dispatch::guarded(|| {
                        expect_log(expected, || match level {
                            Some(level) => ctx.log_diagnostic(level, message),
                            None => ctx.warning(message),
                        });
                        status
                    });
                    assert_eq!(code, status.code(), "level={level:?}, silent={silent}");
                }
            }
        }
    }

    #[test]
    fn requesting_user_is_independent_and_snapshots_each_read() {
        for silent in [false, true] {
            let mut items = Items {
                lookups: &[
                    (2, 0, Some(c"target")),
                    (8, 0, Some(c"requester\xff")),
                    (4, 0, Some(c"host")),
                    (8, 0, None),
                    (2, 0, None),
                    (4, 0, None),
                    (8, 0, Some(c"replacement")),
                    (8, 0, Some(c"")),
                    (8, 0, None),
                ],
                live: None,
            };
            // SAFETY: Only the three synthetic item getters see this handle.
            let mut ctx = unsafe { items.context(silent) };
            assert_eq!(ctx.cached_user().unwrap().as_deref(), Some(c"target"));
            let first = ctx.requesting_user().unwrap();
            assert_eq!(ctx.remote_host().unwrap().as_deref(), Some(c"host"));
            assert_eq!(ctx.requesting_user(), Ok(None));
            assert_eq!(ctx.cached_user(), Ok(None));
            assert_eq!(ctx.remote_host(), Ok(None));
            let replacement = ctx.requesting_user().unwrap();
            assert_eq!(ctx.requesting_user().unwrap().as_deref(), Some(c""));
            assert_eq!(ctx.requesting_user(), Ok(None));
            assert_eq!(first.as_deref(), Some(c"requester\xff"));
            assert_eq!(replacement.as_deref(), Some(c"replacement"));
            assert!(items.lookups.is_empty());
        }
    }

    #[test]
    fn silent_user_lookup_propagates_the_first_error_without_prompting() {
        let mut items = Items {
            lookups: &[(2, 29, None)],
            live: None,
        };
        // SAFETY: Silent acquisition uses the synthetic PAM_USER getter.
        let mut ctx = unsafe { items.context(true) };
        assert!(matches!(
            crate::UserSource::acquire_user(&mut ctx, None),
            Err(Error::Pam(Status::BAD_ITEM))
        ));
        assert!(items.lookups.is_empty());
    }

    #[test]
    fn requesting_user_propagates_failures_without_retrying() {
        let mut items = Items {
            lookups: &[
                (8, 29, None),
                (8, 30, None),
                (8, 31, None),
                (8, -1, None),
                (8, 99, None),
                (8, 0, Some(c"recovered")),
            ],
            live: None,
        };
        // SAFETY: Only the synthetic requester getter sees this handle.
        let mut ctx = unsafe { items.context(false) };
        for error in [
            Error::Pam(Status::BAD_ITEM),
            Error::Pam(Status::CONV_AGAIN),
            Error::Pam(Status::INCOMPLETE),
            Error::UnknownStatus(-1),
            Error::UnknownStatus(99),
        ] {
            assert_eq!(ctx.requesting_user(), Err(error));
        }
        assert_eq!(
            ctx.requesting_user().unwrap().as_deref(),
            Some(c"recovered")
        );
        assert!(items.lookups.is_empty());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counted_arguments() {
        let strings = [b"dup".as_slice(), b"", b"\xff", b"dup", b"trailing"]
            .map(|bytes| CString::new(bytes).unwrap());
        let mut argv = strings.each_ref().map(|s| s.as_ptr());
        // SAFETY: The array and all five C strings stay live and unchanged during the borrow.
        let args = unsafe { arguments(4, argv.as_mut_ptr()) }.unwrap();
        let bytes: Vec<_> = args.as_slice().iter().map(|s| s.to_bytes()).collect();
        assert_eq!(bytes, [b"dup".as_slice(), b"", b"\xff", b"dup"]);

        let misaligned = argv.as_mut_ptr().wrapping_byte_add(1);
        for vector in [ptr::null_mut(), misaligned] {
            // SAFETY: A zero count permits any vector without reading it.
            let empty = unsafe { arguments(0, vector) }.unwrap();
            assert!(empty.as_slice().is_empty());
        }
        for (count, vector) in [
            (-1, argv.as_mut_ptr()),
            (1, ptr::null_mut()),
            (1, misaligned),
        ] {
            // SAFETY: Negative counts and null or misaligned vectors require no storage.
            let rejected = unsafe { arguments(count, vector) };
            assert_eq!(rejected.err(), Some(Status::SERVICE_ERR));
        }
        for index in [0, 3] {
            let mut broken = argv;
            broken[index] = ptr::null();
            // SAFETY: All four slots are initialized; each non-null string remains live.
            let rejected = unsafe { arguments(4, broken.as_mut_ptr()) };
            assert_eq!(rejected.err(), Some(Status::SERVICE_ERR));
        }

        let width = size_of::<*const c_char>();
        let limit = isize::MAX as usize / width;
        assert_eq!(argument_bytes(limit), Ok(limit * width));
        assert_eq!(argument_bytes(limit + 1), Err(Status::SERVICE_ERR));
        assert_eq!(argument_bytes(usize::MAX), Err(Status::SERVICE_ERR));
    }

    #[test]
    fn item_snapshots() {
        assert_eq!(service_value(None), Err(Error::InvalidOutput));
        assert_eq!(
            service_value(Some(CString::default())),
            Ok(CString::default())
        );

        let mut slot = MaybeUninit::new(ptr::null::<c_void>());
        // SAFETY: The success slot holds an initialized null pointer.
        let user_result = unsafe { snapshot(0, &slot) };
        assert_eq!(user_result, Ok(None)); // successful lookup with a null user

        let original = CString::new(b"\xff").unwrap();
        slot.write(original.as_ptr().cast());
        // SAFETY: The initialized pointer names a live, immutable C string until the copy returns.
        let owned = unsafe { snapshot(0, &slot) }.unwrap();
        drop(original);
        let replacement = CString::default();
        slot.write(replacement.as_ptr().cast());
        // SAFETY: The replacement is a live C string with just its terminator.
        let empty = unsafe { snapshot(0, &slot) };
        assert_eq!(empty, Ok(Some(CString::default())));
        assert_eq!(service_value(owned).unwrap().as_bytes(), b"\xff");

        let unspecified = MaybeUninit::<*const c_void>::uninit();
        // SAFETY: Permission denial makes no initialization promise for the output.
        let failed_lookup = unsafe { snapshot(6, &unspecified) };
        assert_eq!(failed_lookup, Err(Error::Pam(Status::PERM_DENIED)));
        // SAFETY: A passive lookup returning CONV_AGAIN also has no usable output.
        let again = unsafe { snapshot(30, &unspecified) };
        assert_eq!(again.err(), Some(Error::Pam(Status::CONV_AGAIN)));
        // SAFETY: An unknown status also leaves the output unspecified.
        let unknown_lookup = unsafe { snapshot(99, &unspecified) };
        assert_eq!(unknown_lookup, Err(Error::UnknownStatus(99)));
    }

    #[test]
    fn acquired_name_is_required_and_owned() {
        let mut slot = MaybeUninit::new(ptr::null::<c_char>());
        // SAFETY: The success slot contains an initialized null pointer.
        let missing = unsafe { acquired_user(0, &slot) };
        assert_eq!(missing.err(), Some(Error::InvalidOutput));

        for bytes in [b"\xffprobe".as_slice(), b""] {
            let source = CString::new(bytes).unwrap();
            slot.write(source.as_ptr());
            // SAFETY: The source remains live and unchanged until the copy returns.
            let result = unsafe { acquired_user(0, &slot) };
            drop(source);
            assert!(matches!(result, Ok(UserAcquisition::Name(name)) if name.as_bytes() == bytes));
        }
    }

    #[test]
    fn message_acceptance_and_pending_have_distinct_native_codes() {
        assert_eq!(message_outcome(0), Ok(MessageOutcome::Accepted));
        assert_eq!(message_outcome(30), Ok(MessageOutcome::Pending));
        for (code, error) in [
            (5, Error::Pam(Status::BUF_ERR)),
            (19, Error::Pam(Status::CONV_ERR)),
            (26, Error::Pam(Status::ABORT)),
            (31, Error::Pam(Status::INCOMPLETE)),
            (-1, Error::UnknownStatus(-1)),
            (32, Error::UnknownStatus(32)),
        ] {
            assert_eq!(message_outcome(code), Err(error));
        }
    }

    #[test]
    fn only_conversation_again_means_pending() {
        let slot = MaybeUninit::<*const c_char>::uninit();
        // SAFETY: No output is required for a pending conversation.
        let pending = unsafe { acquired_user(30, &slot) };
        assert!(matches!(pending, Ok(UserAcquisition::Pending)));

        for (code, error) in [
            (5, Error::Pam(Status::BUF_ERR)),
            (6, Error::Pam(Status::PERM_DENIED)),
            (19, Error::Pam(Status::CONV_ERR)),
            (26, Error::Pam(Status::ABORT)),
            (31, Error::Pam(Status::INCOMPLETE)),
            (99, Error::UnknownStatus(99)),
        ] {
            // SAFETY: None of these statuses promises an initialized output.
            let failure = unsafe { acquired_user(code, &slot) };
            assert_eq!(failure.err(), Some(error));
        }
    }
}

// SPDX-License-Identifier: MIT OR Apache-2.0
//! Client acceptance traces against a synchronous Linux-PAM 1.7.3 double.
//! Only this integration binary defines the application entry points.

#![cfg(feature = "client")]

use pamlume::client::{
    Account, Authentication, Cause, ClientError, Conversation, Message, Outcome, Reply, Step,
    Style, Transaction,
};
use std::cell::{Cell, RefCell};
use std::ffi::{c_char, c_int, c_void, CStr};
use std::ptr;

const ABORT: c_int = 26;
const SUCCESS: c_int = 0;
const SYSTEM_ERR: c_int = 4;
const BUF_ERR: c_int = 5;
const PERM_DENIED: c_int = 6;
const NEW_AUTHTOK_REQD: c_int = 12;
const SESSION_ERR: c_int = 14;
const CRED_ERR: c_int = 17;
const CONV_ERR: c_int = 19;
const AUTHTOK_ERR: c_int = 20;
const CONV_AGAIN: c_int = 30;
const INCOMPLETE: c_int = 31;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Event {
    Start,
    Auth(c_int),
    Check(c_int),
    SetCred(c_int),
    Open(c_int),
    Close(c_int),
    Change(c_int),
    End(c_int),
    Requested,
    Callback(c_int),
    Delivered,
    Disposed,
    Invalid,
}
use Event::*;

#[derive(Default, Clone, Copy)]
struct Script {
    start: c_int,
    prompt: bool,
    again: bool,
    expected_answer: Option<u8>,
    changed: bool,
    masked: bool,
    null_handle: bool,
    auth: c_int,
    establish: c_int,
    close: c_int,
    prompt_on: Option<Event>,
    panic_drop: bool,
    cancel: bool,
    expected_user: Option<&'static CStr>,
    account: c_int,
    change_status: c_int,
    open: c_int,
    delete: c_int,
    end: c_int,
}

#[repr(C)]
struct PamMessage {
    style: c_int,
    msg: *const c_char,
}

#[repr(C)]
struct PamResponse {
    resp: *mut c_char,
    code: c_int,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct Descriptor {
    conv: Option<
        unsafe extern "C" fn(
            c_int,
            *mut *const PamMessage,
            *mut *mut PamResponse,
            *mut c_void,
        ) -> c_int,
    >,
    data: *mut c_void,
}

thread_local! {
    static SCRIPT: Cell<Script> = Cell::new(Script::default());
    static TRACE: RefCell<Vec<Event>> = const { RefCell::new(Vec::new()) };
    static LIVE: Cell<Option<Descriptor>> = const { Cell::new(None) };
}

fn record(event: Event) {
    TRACE.with_borrow_mut(|events| events.push(event));
}

fn trace(expected: &[Event]) {
    TRACE.with_borrow(|events| assert_eq!(events, expected));
}

struct Handler;

impl Conversation for Handler {
    fn respond(&mut self, messages: &[Message<'_>]) -> Reply {
        if matches!(messages, [message] if matches!(message.style, Style::EchoOn) && message.text == b"probe")
        {
            record(Requested);
        } else {
            record(Invalid);
        }
        if SCRIPT.get().cancel {
            Reply::Cancel
        } else {
            Reply::Pending
        }
    }
}

impl Drop for Handler {
    fn drop(&mut self) {
        LIVE.set(None);
        record(Disposed);
        if SCRIPT.get().panic_drop {
            panic!("synthetic destructor");
        }
    }
}

fn start(script: Script) -> Result<Transaction<Handler>, ClientError> {
    SCRIPT.set(script);
    TRACE.with_borrow_mut(Vec::clear);
    assert!(LIVE.get().is_none());
    // SAFETY: The symbols below implement only this synthetic service. Calls
    // are synchronous and thread-local, make no native changes and never
    // use the descriptor outside the lifetime of the owning transaction.
    unsafe { Transaction::start(c"pamlume-probe", None, Handler) }
}

fn established(script: Script) -> Transaction<Handler> {
    let mut tx = start(script).unwrap();
    assert!(matches!(
        tx.authenticate().unwrap(),
        Authentication::Complete
    ));
    assert!(matches!(tx.check_account().unwrap(), Account::Approved));
    tx.establish_credentials().unwrap();
    tx
}

#[test]
fn start_error_has_no_end() {
    let err = start(Script {
        start: BUF_ERR,
        ..Script::default()
    })
    .err()
    .expect("start failed");
    assert_eq!(err.primary.step, Step::Start);
    assert_eq!(err.primary.native, Some(BUF_ERR));
    trace(&[Start, Disposed]);
}

#[test]
fn account_rejection_stops_session() {
    let mut tx = start(Script {
        account: PERM_DENIED,
        ..Script::default()
    })
    .unwrap();
    assert!(matches!(
        tx.authenticate().unwrap(),
        Authentication::Complete
    ));
    let err = tx.check_account().unwrap_err();
    assert_eq!(err.primary.step, Step::Account);
    assert_eq!(err.primary.native, Some(PERM_DENIED));
    assert_eq!(
        tx.establish_credentials().unwrap_err().primary.cause,
        Cause::InvalidState
    );
    assert_eq!(
        tx.open_session().unwrap_err().primary.cause,
        Cause::InvalidState
    );
    assert_eq!(tx.finish().unwrap_err().primary.step, Step::Account);
    trace(&[Start, Auth(0), Check(0), End(PERM_DENIED), Disposed]);
}

#[test]
fn cancel_pending_once() {
    let mut tx = start(Script {
        prompt: true,
        ..Script::default()
    })
    .unwrap();
    assert!(matches!(
        tx.authenticate().unwrap(),
        Authentication::Pending
    ));
    assert_eq!(
        tx.check_account().unwrap_err().primary.cause,
        Cause::InvalidState
    );
    assert_eq!(tx.cancel().unwrap_err().primary.cause, Cause::Cancelled);
    trace(&[
        Start,
        Auth(0),
        Requested,
        Callback(CONV_AGAIN),
        End(INCOMPLETE),
        Disposed,
    ]);
}

#[test]
fn resume_delivers_once_without_redisplay() {
    let mut tx = start(Script {
        prompt: true,
        ..Script::default()
    })
    .unwrap();
    assert!(matches!(
        tx.authenticate().unwrap(),
        Authentication::Pending
    ));
    assert!(matches!(
        tx.resume(vec![vec![0xff]]).unwrap(),
        Authentication::Complete
    ));
    assert!(matches!(tx.check_account().unwrap(), Account::Approved));
    tx.finish().unwrap();
    trace(&[
        Start,
        Auth(0),
        Requested,
        Callback(CONV_AGAIN),
        Auth(0),
        Callback(SUCCESS),
        Delivered,
        Check(0),
        End(SUCCESS),
        Disposed,
    ]);
}

#[test]
fn session_error_releases_credentials() {
    for delete in [SUCCESS, CRED_ERR] {
        let mut tx = established(Script {
            open: SESSION_ERR,
            delete,
            ..Script::default()
        });
        let open = tx.open_session().unwrap_err();
        assert_eq!(open.primary.step, Step::Open);
        assert_eq!(open.primary.cause, Cause::Native);
        assert_eq!(open.primary.native, Some(SESSION_ERR));
        assert_eq!(open.cleanup.close, Outcome::Uncertain);
        assert_eq!(open.cleanup.delete, Outcome::Pending);

        let err = tx.finish().unwrap_err();
        assert_eq!(err.primary.step, Step::Open);
        assert_eq!(err.primary.native, Some(SESSION_ERR));
        assert_eq!(err.primary, open.primary);
        assert_eq!(err.cleanup.close, Outcome::Uncertain);
        let expected_delete = if delete == SUCCESS {
            Outcome::Success
        } else {
            Outcome::Failed(pamlume::client::Failure {
                step: Step::Delete,
                cause: Cause::Native,
                native: Some(CRED_ERR),
            })
        };
        assert_eq!(err.cleanup.delete, expected_delete);
        assert_eq!(err.cleanup.end, Outcome::Success);
        assert_eq!(err.cleanup.dispose, Outcome::Success);
        trace(&[
            Start,
            Auth(0),
            Check(0),
            SetCred(2),
            Open(0),
            SetCred(4),
            End(delete),
            Disposed,
        ]);
    }
}

#[test]
fn uncertain_open_goes_directly_to_end() {
    for open in [SYSTEM_ERR, INCOMPLETE, 1234] {
        let mut tx = established(Script {
            open,
            ..Script::default()
        });
        assert_eq!(tx.open_session().unwrap_err().primary.native, Some(open));
        assert_eq!(tx.finish().unwrap_err().primary.step, Step::Open);
        trace(&[
            Start,
            Auth(0),
            Check(0),
            SetCred(2),
            Open(0),
            End(open),
            Disposed,
        ]);
    }
}

#[test]
fn end_failure_is_reported_once() {
    let mut tx = established(Script {
        end: SYSTEM_ERR,
        ..Script::default()
    });
    tx.open_session().unwrap();
    let err = tx.finish().unwrap_err();
    assert_eq!(err.primary.step, Step::End);
    assert_eq!(err.primary.native, Some(SYSTEM_ERR));
    // Uncertain teardown must retain callback storage.
    trace(&[
        Start,
        Auth(0),
        Check(0),
        SetCred(2),
        Open(0),
        Close(0),
        SetCred(4),
        End(SUCCESS),
    ]);
}

#[test]
fn conversation_lives_through_end() {
    let mut tx = established(Script {
        prompt_on: Some(End(SUCCESS)),
        ..Script::default()
    });
    tx.open_session().unwrap();
    tx.close_session().unwrap();
    // Refuse interaction during end even when the native result masks it.
    tx.finish().unwrap_err();
    trace(&[
        Start,
        Auth(0),
        Check(0),
        SetCred(2),
        Open(0),
        Close(0),
        SetCred(4),
        End(SUCCESS),
        Callback(CONV_ERR),
        Disposed,
    ]);
}

#[test]
fn cancelling_an_open_session_reports_cancellation_after_clean_teardown() {
    for cancel in [false, true] {
        let mut tx = established(Script::default());
        tx.open_session().unwrap();
        if cancel {
            let err = tx.cancel().unwrap_err();
            assert_eq!(err.primary.step, Step::Finish);
            assert_eq!(err.primary.cause, Cause::Cancelled);
            assert_eq!(err.primary.native, None);
            assert_eq!(err.cleanup.close, Outcome::Success);
            assert_eq!(err.cleanup.delete, Outcome::Success);
            assert_eq!(err.cleanup.end, Outcome::Success);
            assert_eq!(err.cleanup.dispose, Outcome::Success);
        } else {
            tx.finish().unwrap();
        }
        trace(&[
            Start,
            Auth(0),
            Check(0),
            SetCred(2),
            Open(0),
            Close(0),
            SetCred(4),
            End(SUCCESS),
            Disposed,
        ]);
    }
}

#[test]
fn drop_after_open_closes_deletes_and_ends() {
    let mut tx = established(Script::default());
    tx.open_session().unwrap();
    drop(tx);
    trace(&[
        Start,
        Auth(0),
        Check(0),
        SetCred(2),
        Open(0),
        Close(0),
        SetCred(4),
        End(SUCCESS),
        Disposed,
    ]);
}

// The opaque handle is just an identity, never dereferenced.
type Handle = *mut c_void;

fn handle() -> Handle {
    LIVE.with(|slot| slot.as_ptr().cast())
}

// SAFETY: This test owns the application symbols and uses pam_appl.h signatures.
#[unsafe(no_mangle)]
unsafe extern "C" fn pam_start(
    service: *const c_char,
    user: *const c_char,
    conv: *const Descriptor,
    out: *mut Handle,
) -> c_int {
    record(Start);
    if service.is_null() || user != SCRIPT.get().expected_user.map_or(ptr::null(), CStr::as_ptr) || conv.is_null() || out.is_null()
        // SAFETY: pam_start requires a readable NUL-terminated service name.
        || unsafe { CStr::from_ptr(service) } != c"pamlume-probe"
    {
        record(Invalid);
        return SYSTEM_ERR;
    }
    if SCRIPT.get().prompt_on == Some(Start) {
        // SAFETY: The caller provided a readable descriptor, live through start.
        prompt(unsafe { conv.read() });
    }
    if SCRIPT.get().start != SUCCESS {
        return SCRIPT.get().start; // Leave the output slot untouched.
    }
    // SAFETY: pam_start receives an initialized descriptor and disjoint,
    // writable handle slot. Only the copied descriptor survives this call.
    unsafe {
        LIVE.set(Some(conv.read()));
        out.write(if SCRIPT.get().null_handle {
            ptr::null_mut()
        } else {
            handle()
        });
    }
    SUCCESS
}

unsafe extern "C" {
    fn free(ptr: *mut c_void);
}

fn prompt(descriptor: Descriptor) -> c_int {
    let Some(callback) = descriptor.conv else {
        return SYSTEM_ERR;
    };
    let message = PamMessage {
        style: 2,
        msg: if SCRIPT.get().changed {
            c"different"
        } else {
            c"probe"
        }
        .as_ptr(),
    };
    let mut input = ptr::from_ref(&message);
    let mut storage = PamResponse {
        resp: ptr::null_mut(),
        code: -1,
    };
    let sentinel = ptr::from_mut(&mut storage);
    let mut output = sentinel;
    // SAFETY: Synchronous use of the still-live descriptor. Both slots are
    // disjoint, the sole message and NUL-terminated text outlive this call.
    let status = unsafe { callback(1, &mut input, &mut output, descriptor.data) };
    record(Callback(status));
    if status != SUCCESS {
        if output != sentinel {
            record(Invalid);
        }
        return if status == CONV_AGAIN {
            INCOMPLETE
        } else {
            status
        };
    }
    if output.is_null() || output == sentinel {
        record(Invalid);
        return SYSTEM_ERR;
    }
    // SAFETY: Successful conversation transfers one initialized response
    // and its separately allocated NUL-terminated string to the caller.
    unsafe {
        let reply = (*output).resp;
        let expected = SCRIPT.get().expected_answer.unwrap_or(0xff);
        let valid = !reply.is_null()
            && (*output).code == 0
            && CStr::from_ptr(reply).to_bytes() == [expected];
        free(reply.cast());
        free(output.cast());
        record(if valid { Delivered } else { Invalid });
    }
    SUCCESS
}

fn dispatch(pamh: Handle, event: Event) -> c_int {
    record(event);
    let Some(descriptor) = LIVE.get().filter(|_| pamh == handle()) else {
        record(Invalid);
        return SYSTEM_ERR;
    };
    let script = SCRIPT.get();
    if script.prompt_on == Some(event) {
        prompt(descriptor);
    }
    match event {
        Auth(_) if script.prompt => {
            let result = prompt(descriptor);
            if script.masked {
                SUCCESS
            } else if script.again && result == SUCCESS {
                prompt(descriptor)
            } else {
                result
            }
        }
        Auth(_) => script.auth,
        Close(_) => script.close,
        SetCred(2) => script.establish,
        Check(_) => script.account,
        Change(_) => script.change_status,
        Open(_) => script.open,
        SetCred(4) => script.delete,
        End(_) => {
            LIVE.set(None);
            script.end
        }
        _ => SUCCESS,
    }
}

macro_rules! entry {
    ($name:ident, $event:ident) => {
        // SAFETY: Each application symbol is defined once in this binary
        // with the exact (pam_handle_t *, int) -> int ABI of pam_appl.h.
        #[unsafe(no_mangle)]
        extern "C" fn $name(pamh: Handle, arg: c_int) -> c_int {
            dispatch(pamh, $event(arg))
        }
    };
}

entry!(pam_authenticate, Auth);
entry!(pam_acct_mgmt, Check);
entry!(pam_chauthtok, Change);
entry!(pam_setcred, SetCred);
entry!(pam_open_session, Open);
entry!(pam_close_session, Close);
entry!(pam_end, End);

#[test]
fn exact_service_nested_start_and_user() {
    for service in [c"", c"Pamlume-Probe", c"/pamlume-probe"] {
        // SAFETY: The double is installed even for rejected inputs.
        let err = unsafe { Transaction::start(service, None, Handler) }
            .err()
            .unwrap();
        assert_eq!(err.primary.native, None);
    }
    trace(&[Disposed, Disposed, Disposed]);
    struct Quiet;
    impl Conversation for Quiet {
        fn respond(&mut self, _: &[Message<'_>]) -> Reply {
            Reply::Cancel
        }
    }
    for user in [c"", c"\xff"] {
        TRACE.with_borrow_mut(Vec::clear);
        SCRIPT.set(Script {
            expected_user: Some(user),
            ..Script::default()
        });
        // SAFETY: This double compares the user pointer without dereferencing it.
        let tx = unsafe { Transaction::start(c"pamlume-probe", Some(user), Handler) }.unwrap();
        // SAFETY: No native operation is permitted while this double is busy.
        let nested = unsafe { Transaction::start(c"pamlume-probe", None, Quiet) };
        assert_eq!(nested.err().unwrap().primary.cause, Cause::InvalidState);
        assert_eq!(tx.finish().unwrap_err().primary.cause, Cause::Cancelled);
        trace(&[Start, End(SUCCESS), Disposed]);
    }
}

#[test]
fn null_start_success_retains_handler() {
    let error = start(Script {
        null_handle: true,
        ..Script::default()
    })
    .err()
    .unwrap();
    assert_eq!(error.primary.native, Some(SUCCESS));
    assert_eq!(error.cleanup.dispose, Outcome::Retained);
    trace(&[Start]);
}

#[test]
fn failed_token_change_stops_before_account_recheck() {
    let mut tx = start(Script {
        account: NEW_AUTHTOK_REQD,
        change_status: AUTHTOK_ERR,
        ..Script::default()
    })
    .unwrap();
    assert_eq!(tx.authenticate(), Ok(Authentication::Complete));
    assert_eq!(tx.check_account(), Ok(Account::ChangeRequired));
    let error = tx.change_expired_token().unwrap_err();
    assert_eq!(error.primary.step, Step::ChangeToken);
    assert_eq!(error.primary.cause, Cause::Native);
    assert_eq!(error.primary.native, Some(AUTHTOK_ERR));
    assert_eq!(
        tx.check_account().unwrap_err().primary.cause,
        Cause::InvalidState
    );
    let final_error = tx.finish().unwrap_err();
    assert_eq!(final_error.primary, error.primary);
    assert_eq!(final_error.cleanup.close, Outcome::NotRequired);
    assert_eq!(final_error.cleanup.delete, Outcome::NotRequired);
    assert_eq!(final_error.cleanup.end, Outcome::Success);
    assert_eq!(final_error.cleanup.dispose, Outcome::Success);
    trace(&[
        Start,
        Auth(0),
        Check(0),
        Change(32),
        End(AUTHTOK_ERR),
        Disposed,
    ]);
}

#[test]
fn expired_change_requires_one_recheck() {
    for recheck in [SUCCESS, NEW_AUTHTOK_REQD] {
        let mut tx = start(Script {
            account: NEW_AUTHTOK_REQD,
            ..Script::default()
        })
        .unwrap();
        tx.authenticate().unwrap();
        assert_eq!(tx.check_account(), Ok(Account::ChangeRequired));
        tx.establish_credentials().unwrap_err();
        tx.change_expired_token().unwrap();
        tx.change_expired_token().unwrap_err();
        SCRIPT.set(Script {
            account: recheck,
            ..Script::default()
        });
        if recheck == SUCCESS {
            assert_eq!(tx.check_account(), Ok(Account::Approved));
            tx.finish().unwrap();
        } else {
            let err = tx.check_account().unwrap_err();
            assert_eq!(tx.cancel().unwrap_err().primary, err.primary);
        }
        trace(&[
            Start,
            Auth(0),
            Check(0),
            Change(32),
            Check(0),
            End(recheck),
            Disposed,
        ]);
    }
}

#[test]
fn mismatched_missing_or_masked_wait_stops_progress() {
    for (changed, missing, masked) in [
        (true, false, false),
        (false, true, false),
        (false, false, true),
    ] {
        let mut tx = start(Script {
            prompt: true,
            masked,
            ..Script::default()
        })
        .unwrap();
        let mut events = vec![Start, Auth(0), Requested, Callback(CONV_AGAIN)];
        let err = if masked {
            tx.authenticate().unwrap_err()
        } else {
            assert_eq!(tx.authenticate(), Ok(Authentication::Pending));
            SCRIPT.set(Script {
                prompt: !missing,
                changed,
                masked: true,
                ..Script::default()
            });
            events.push(Auth(0));
            if !missing {
                events.push(Callback(CONV_ERR));
            }
            tx.resume(vec![vec![0xff]]).unwrap_err()
        };
        assert_eq!(err.primary.cause, Cause::Conversation);
        assert_eq!(tx.finish().unwrap_err().primary, err.primary);
        events.extend([End(SUCCESS), Disposed]);
        trace(&events);
    }
}

#[test]
fn repeated_wait_consumes_each_answer_once() {
    let mut tx = start(Script {
        prompt: true,
        again: true,
        ..Script::default()
    })
    .unwrap();
    tx.resume(vec![]).unwrap_err();
    assert_eq!(tx.authenticate(), Ok(Authentication::Pending));
    tx.authenticate().unwrap_err();
    assert_eq!(tx.resume(vec![vec![0xff]]), Ok(Authentication::Pending));
    drop(tx);
    trace(&[
        Start,
        Auth(0),
        Requested,
        Callback(CONV_AGAIN),
        Auth(0),
        Callback(SUCCESS),
        Delivered,
        Requested,
        Callback(CONV_AGAIN),
        End(INCOMPLETE),
        Disposed,
    ]);
}

#[test]
fn repeated_wait_delivers_both_answers_and_completes() {
    let mut tx = start(Script {
        prompt: true,
        again: true,
        ..Script::default()
    })
    .unwrap();
    assert_eq!(tx.authenticate(), Ok(Authentication::Pending));
    assert_eq!(tx.resume(vec![vec![0xff]]), Ok(Authentication::Pending));
    SCRIPT.set(Script {
        again: false,
        expected_answer: Some(0xfe),
        ..SCRIPT.get()
    });
    assert_eq!(tx.resume(vec![vec![0xfe]]), Ok(Authentication::Complete));
    assert_eq!(tx.check_account(), Ok(Account::Approved));
    tx.finish().unwrap();
    trace(&[
        Start,
        Auth(0),
        Requested,
        Callback(CONV_AGAIN),
        Auth(0),
        Callback(SUCCESS),
        Delivered,
        Requested,
        Callback(CONV_AGAIN),
        Auth(0),
        Callback(SUCCESS),
        Delivered,
        Check(0),
        End(SUCCESS),
        Disposed,
    ]);
}

#[test]
fn abort_ends_before_return_without_retries() {
    let mut tx = established(Script {
        close: ABORT,
        ..Script::default()
    });
    tx.open_session().unwrap();
    let err = tx.close_session().unwrap_err();
    assert_eq!(err.cleanup.delete, Outcome::Skipped);
    assert_eq!(err.cleanup.close, Outcome::Failed(err.primary));
    let expected = [
        Start,
        Auth(0),
        Check(0),
        SetCred(2),
        Open(0),
        Close(0),
        End(ABORT),
        Disposed,
    ];
    trace(&expected);
    assert_eq!(tx.finish(), Err(err));
    trace(&expected);
}

#[test]
fn failed_acquisition_or_cleanup_preserves_individual_results() {
    let mut tx = start(Script {
        establish: CRED_ERR,
        ..Script::default()
    })
    .unwrap();
    tx.authenticate().unwrap();
    tx.check_account().unwrap();
    tx.establish_credentials().unwrap_err();
    assert_eq!(tx.finish().unwrap_err().cleanup.delete, Outcome::Uncertain);
    trace(&[
        Start,
        Auth(0),
        Check(0),
        SetCred(2),
        End(CRED_ERR),
        Disposed,
    ]);

    let mut tx = established(Script {
        close: SESSION_ERR,
        delete: CRED_ERR,
        end: SYSTEM_ERR,
        ..Script::default()
    });
    tx.open_session().unwrap();
    let err = tx.close_session().unwrap_err();
    let finished = tx.cancel().unwrap_err();
    assert_eq!(err.primary, finished.primary);
    assert_eq!(finished.cleanup.close, Outcome::Failed(err.primary));
    assert!(matches!(finished.cleanup.delete,Outcome::Failed(f) if f.native==Some(CRED_ERR)));
    assert!(matches!(finished.cleanup.end,Outcome::Failed(f) if f.native==Some(SYSTEM_ERR)));
    assert_eq!(finished.cleanup.dispose, Outcome::Retained);
    trace(&[
        Start,
        Auth(0),
        Check(0),
        SetCred(2),
        Open(0),
        Close(0),
        SetCred(4),
        End(CRED_ERR),
    ]);
}

#[test]
fn masked_callback_at_acquisition_or_cleanup() {
    for event in [SetCred(2), Open(0), Close(0), SetCred(4)] {
        let mut tx = start(Script {
            prompt_on: Some(event),
            ..Script::default()
        })
        .unwrap();
        tx.authenticate().unwrap();
        tx.check_account().unwrap();
        if tx.establish_credentials().is_ok() {
            let _ = tx.open_session();
        }
        let err = tx.finish().unwrap_err();
        assert_eq!(err.primary.native, Some(SUCCESS));
        assert_eq!(err.primary.cause, Cause::Conversation);
        let mut expected = vec![Start, Auth(0), Check(0), SetCred(2)];
        if event != SetCred(2) {
            expected.extend([Open(0), Close(0)]);
        }
        expected.extend([SetCred(4), End(SUCCESS), Disposed]);
        let index = expected.iter().position(|item| *item == event).unwrap();
        if matches!(event, SetCred(2) | Open(_)) {
            expected.splice(index + 1..index + 1, [Requested, Callback(CONV_ERR)]);
        } else {
            expected.insert(index + 1, Callback(CONV_ERR));
        }
        trace(&expected);
    }
}

#[test]
fn panic_during_disposal_and_drop_during_unwind() {
    let tx = established(Script {
        panic_drop: true,
        ..Script::default()
    });
    let error = tx.finish().unwrap_err();
    assert_eq!(error.primary.step, Step::Dispose);
    assert_eq!(error.cleanup.dispose, Outcome::Failed(error.primary));
    assert!(std::panic::catch_unwind(|| {
        let _tx = start(Script {
            panic_drop: true,
            ..Script::default()
        })
        .unwrap();
        panic!("outer");
    })
    .is_err());
    trace(&[Start, End(SUCCESS)]);
}

#[test]
fn explicit_finish_during_unwind_reports_retention() {
    struct Guard<'a> {
        tx: Option<Transaction<Handler>>,
        result: &'a mut Option<Result<(), ClientError>>,
    }

    impl Drop for Guard<'_> {
        fn drop(&mut self) {
            if let Some(tx) = self.tx.take() {
                *self.result = Some(tx.finish());
            }
        }
    }

    let mut result = None;
    let unwind = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _guard = Guard {
            tx: Some(established(Script::default())),
            result: &mut result,
        };
        panic!("outer");
    }));
    assert!(unwind.is_err());
    let error = result.expect("guard called finish").unwrap_err();
    assert_eq!(error.primary.step, Step::Dispose);
    assert_eq!(error.primary.cause, Cause::Disposal);
    assert_eq!(error.primary.native, None);
    assert_eq!(error.cleanup.delete, Outcome::Success);
    assert_eq!(error.cleanup.end, Outcome::Success);
    assert_eq!(error.cleanup.dispose, Outcome::Retained);
    trace(&[
        Start,
        Auth(0),
        Check(0),
        SetCred(2),
        SetCred(4),
        End(SUCCESS),
    ]);
}

#[test]
fn masked_fault_during_start_ends_once_without_interaction() {
    let err = start(Script {
        prompt_on: Some(Start),
        ..Script::default()
    })
    .err()
    .unwrap();
    assert_eq!(err.primary.cause, Cause::Conversation);
    assert_eq!(err.cleanup.end, Outcome::Success);
    trace(&[Start, Callback(CONV_ERR), End(SUCCESS), Disposed]);
}

#[test]
fn masked_cancellation_is_terminal() {
    let mut tx = start(Script {
        prompt: true,
        cancel: true,
        masked: true,
        ..Script::default()
    })
    .unwrap();
    let err = tx.authenticate().unwrap_err();
    assert_eq!(err.primary.cause, Cause::Cancelled);
    assert_eq!(err.primary.native, Some(SUCCESS));
    assert_eq!(tx.finish().unwrap_err().primary, err.primary);
    trace(&[
        Start,
        Auth(0),
        Requested,
        Callback(CONV_ERR),
        End(SUCCESS),
        Disposed,
    ]);
}

#[test]
fn unpaired_incomplete_never_permits_resume() {
    let mut tx = start(Script {
        auth: INCOMPLETE,
        ..Script::default()
    })
    .unwrap();
    assert_eq!(
        tx.authenticate().unwrap_err().primary.native,
        Some(INCOMPLETE)
    );
    assert_eq!(
        tx.resume(vec![]).unwrap_err().primary.cause,
        Cause::InvalidState
    );
    drop(tx);
    trace(&[Start, Auth(0), End(INCOMPLETE), Disposed]);
}

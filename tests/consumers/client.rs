// SPDX-License-Identifier: MIT OR Apache-2.0
//! One private attempt in the isolated Linux-PAM guest.

use pamlume::client::{
    Account, Authentication, Cause, ClientError, Conversation, Message, Outcome, Reply, Step,
    Style, Transaction,
};

// SAFETY: The guest runner links exactly one observer with this C signature.
unsafe extern "C" {
    fn client_init(name: *const std::ffi::c_char);
}

struct Handler {
    name: String,
    requested: bool,
}

fn answers() -> Vec<Vec<u8>> {
    vec![vec![], vec![0xfe]]
}

impl Conversation for Handler {
    fn respond(&mut self, messages: &[Message<'_>]) -> Reply {
        println!("request");
        let expected = [
            (Style::Info, &b"one"[..]),
            (Style::EchoOn, &b"two"[..]),
            (Style::Error, &b"three"[..]),
            (Style::EchoOff, &b"\xff"[..]),
        ];
        assert_eq!(messages.len(), expected.len());
        for (message, (style, text)) in messages.iter().zip(expected) {
            assert!(message.style == style && message.text == text);
        }
        if std::mem::replace(&mut self.requested, true) {
            return Reply::Cancel;
        }
        match self.name.as_str() {
            "resume" | "changed" | "missing" | "cancel" | "drop-pending" => Reply::Pending,
            "refuse" => Reply::Cancel,
            _ => Reply::Answers(answers()),
        }
    }
}

impl Drop for Handler {
    fn drop(&mut self) {
        println!("dispose");
    }
}

fn check(step: Step, code: i32, error: ClientError) {
    assert_eq!(error.primary.step, step);
    assert_eq!(error.primary.native, Some(code));
}

fn final_error(tx: Transaction<Handler>, case: &str, step: Step, code: i32) {
    let error = tx.finish().unwrap_err();
    assert_eq!(error.cleanup.end, Outcome::Success);
    assert_eq!(error.cleanup.dispose, Outcome::Success);
    let close = error.cleanup.close;
    let delete = error.cleanup.delete;
    match case {
        "masked-open" => {
            assert_eq!(close, Outcome::Success);
            assert_eq!(delete, Outcome::Success);
        }
        "masked-establish" => assert_eq!(delete, Outcome::Success),
        "establish" => assert_eq!(delete, Outcome::Uncertain),
        "close" | "close-auto" => {
            assert_eq!(close, Outcome::Failed(error.primary));
            assert_eq!(delete, Outcome::Success);
        }
        "delete" | "delete-abort" => assert_eq!(delete, Outcome::Failed(error.primary)),
        "open-system" | "open-incomplete" | "close-incomplete" => {
            assert_eq!(delete, Outcome::Skipped);
        }
        "open" => assert_eq!(delete, Outcome::Success),
        "double" => {
            let Outcome::Failed(failure) = delete else {
                panic!("missing deletion failure");
            };
            assert_eq!(failure.step, Step::Delete);
            assert_eq!(failure.native, Some(17));
        }
        _ => assert_eq!(delete, Outcome::NotRequired),
    }
    check(step, code, error);
}

fn main() {
    let name = std::env::args().nth(1).unwrap();
    let case = name.as_str();
    let label = std::ffi::CString::new(case).unwrap();
    // SAFETY: The caller owns a live C string. The observer copies it and
    // verifies the sandbox, policy, executable and fixture before returning.
    unsafe { client_init(label.as_ptr()) };
    // SAFETY: One synchronous worker and verified private counter-only module.
    // Code stays loaded through end. No second attempt, external effects,
    // thread changes or callback retention. The worker then exits.
    let mut tx = unsafe {
        Transaction::start(
            c"pamlume-probe",
            Some(c"probe-only"),
            Handler {
                name: name.clone(),
                requested: false,
            },
        )
    }
    .unwrap();
    if case == "drop-ready" {
        return;
    }
    let mut auth = tx.authenticate();
    if matches!(auth, Ok(Authentication::Pending)) {
        assert_eq!(
            tx.check_account().unwrap_err().primary.cause,
            Cause::InvalidState
        );
        match case {
            "drop-pending" => return,
            "cancel" => {
                assert_eq!(tx.cancel().unwrap_err().primary.cause, Cause::Cancelled);
                return;
            }
            _ => auth = tx.resume(answers()),
        }
    }
    if let Err(error) = auth {
        let code = match case {
            "auth" => 7,
            "auth-abort" => 26,
            "refuse" | "changed" => 19,
            "missing" => 0,
            _ => panic!("unexpected authentication failure"),
        };
        check(Step::Authenticate, code, error);
        if case == "auth-abort" {
            // A live-handle abort must complete teardown before returning.
            assert_eq!(error.cleanup.end, Outcome::Success);
            assert_eq!(error.cleanup.dispose, Outcome::Success);
            return;
        }
        final_error(tx, case, Step::Authenticate, code);
        return;
    }
    assert!(matches!(auth, Ok(Authentication::Complete)));
    if case == "drop-auth" {
        return;
    }
    let mut account = tx.check_account();
    if matches!(account, Ok(Account::ChangeRequired)) {
        match case {
            "drop-change" => return,
            "decline" => {
                assert_eq!(tx.cancel().unwrap_err().primary.cause, Cause::Cancelled);
                return;
            }
            _ => {}
        }
        if let Err(error) = tx.change_expired_token() {
            check(Step::ChangeToken, 20, error);
            final_error(tx, case, Step::ChangeToken, 20);
            return;
        }
        if case == "drop-recheck" {
            return;
        }
        account = tx.check_account();
    }
    if let Err(error) = account {
        let code = if case == "repeat" { 12 } else { 6 };
        check(Step::Account, code, error);
        final_error(tx, case, Step::Account, code);
        return;
    }
    assert!(matches!(account, Ok(Account::Approved)));
    if case == "drop-approved" {
        return;
    }
    if let Err(error) = tx.establish_credentials() {
        let code = if case == "masked-establish" { 0 } else { 17 };
        check(Step::Establish, code, error);
        final_error(tx, case, Step::Establish, code);
        return;
    }
    if case == "drop-held" {
        return;
    }
    if let Err(error) = tx.open_session() {
        let code = match case {
            "open-incomplete" => 31,
            "masked-open" => 0,
            "open-system" => 4,
            _ => 14,
        };
        check(Step::Open, code, error);
        if case != "drop-stopped" {
            final_error(tx, case, Step::Open, code);
        }
        return;
    }
    match case {
        "drop-abort" | "drop-open" => return,
        "close" => check(Step::Close, 14, tx.close_session().unwrap_err()),
        "explicit" | "expired" | "drop-closed" => {
            tx.close_session().unwrap();
            if case == "drop-closed" {
                return;
            }
        }
        _ => {}
    }
    match case {
        "close" | "close-auto" => final_error(tx, case, Step::Close, 14),
        "delete" => final_error(tx, case, Step::Delete, 17),
        "delete-abort" => final_error(tx, case, Step::Delete, 26),
        "close-incomplete" => final_error(tx, case, Step::Close, 31),
        _ => tx.finish().unwrap(),
    }
}

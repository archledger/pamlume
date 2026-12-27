// SPDX-License-Identifier: MIT OR Apache-2.0
//! A mixed conversation with no verifier. Only the Rust policy runs in these tests.

use pamlume::{
    export_module, Arguments, AuthFlags, Authentication, Context, ConversationError,
    CredentialFlags, Error, Message, PromptOutcome, Status,
};
use ConversationError::{Access, InvalidCount, InvalidResponse};
use Field::{Empty, Missing, Nonempty};
use PromptOutcome::{Pending, Reply, Silent};

const FORM: [Message<'_>; 4] = [
    Message::Info(c"Example form"),
    Message::EchoOn(c"Sample label? "),
    Message::Error(c"Use only sample data."),
    Message::EchoOff(c"Sample code? "),
];

#[derive(Debug, Eq, PartialEq)]
enum Field {
    Missing,
    Empty,
    Nonempty,
}

fn field(bytes: Option<&[u8]>) -> Field {
    match bytes {
        None => Missing,
        Some([]) => Empty,
        Some(_) => Nonempty,
    }
}

fn read_fields(read: impl FnMut(usize) -> Field) -> [Field; 2] {
    [1, 3].map(read)
}

fn form_status(result: Result<PromptOutcome<[Field; 2]>, ConversationError>) -> Status {
    match result {
        Ok(Silent) => Status::AUTHINFO_UNAVAIL,
        Ok(Pending) => Status::INCOMPLETE,
        // Pamlume rejects missing prompt replies before the reader runs.
        // Missing guards against selecting a display or out-of-range slot.
        Ok(Reply([Missing, _] | [_, Missing])) | Err(InvalidResponse) => Status::CONV_ERR,
        Ok(Reply([Empty, _] | [_, Empty])) => Status::AUTH_ERR,
        Ok(Reply([Nonempty, Nonempty])) => Status::CRED_INSUFFICIENT,
        Err(Access(Error::Pam(status @ (Status::CONV_ERR | Status::ABORT)))) => status,
        Err(InvalidCount | Access(_)) => Status::SERVICE_ERR,
    }
}

struct Example;

impl Authentication for Example {
    fn authenticate(ctx: &mut Context<'_>, _: AuthFlags, _: Arguments<'_>) -> Status {
        form_status(ctx.converse(&FORM, |replies| {
            read_fields(|index| {
                let reply = replies.get(index);
                field(reply.as_ref().map(pamlume::Reply::expose_bytes))
            })
        }))
    }

    fn set_credentials(_: &mut Context<'_>, _: CredentialFlags, _: Arguments<'_>) -> Status {
        Status::CRED_UNAVAIL
    }
}

export_module!(Example: Authentication);

#[test]
fn display_slots_keep_their_positions() {
    assert!(matches!(FORM, [Message::Info(_), _, Message::Error(_), _]));
    let fields = read_fields(|index| match (index, FORM[index]) {
        (1, Message::EchoOn(_)) => field(Some(b"")),
        (3, Message::EchoOff(_)) => field(Some(b"\xff")),
        _ => Missing,
    });
    assert_eq!(fields, [Empty, Nonempty]);
}

#[test]
fn a_complete_form_still_lacks_verification() {
    assert_eq!(
        form_status(Ok(Reply([field(Some(b"x")), field(Some(b"\xff"))]))),
        Status::CRED_INSUFFICIENT
    );
}

#[test]
fn either_missing_field_differs_from_an_empty_reply() {
    for fields in [
        [field(None), Nonempty],
        [Nonempty, field(None)],
        [Missing, Empty],
        [Empty, Missing],
        [Missing, Missing],
    ] {
        assert_eq!(form_status(Ok(Reply(fields))), Status::CONV_ERR);
    }
    for fields in [[Empty, Nonempty], [Nonempty, Empty], [Empty, Empty]] {
        assert_eq!(form_status(Ok(Reply(fields))), Status::AUTH_ERR);
    }
}

#[test]
fn only_pending_defers_the_batch() {
    assert_eq!(form_status(Ok(Silent)), Status::AUTHINFO_UNAVAIL);
    assert_eq!(form_status(Ok(Pending)), Status::INCOMPLETE);
    assert_eq!(form_status(Err(InvalidCount)), Status::SERVICE_ERR);
    assert_eq!(form_status(Err(InvalidResponse)), Status::CONV_ERR);
}

#[test]
fn access_errors_cannot_grant_or_defer() {
    for status in [Status::CONV_ERR, Status::ABORT] {
        assert_eq!(form_status(Err(Access(Error::Pam(status)))), status);
    }
    for error in [
        Error::Pam(Status::INCOMPLETE),
        Error::Pam(Status::CONV_AGAIN),
        Error::Pam(Status::SUCCESS),
        Error::InvalidOutput,
        Error::UnknownStatus(-1),
    ] {
        assert_eq!(form_status(Err(Access(error))), Status::SERVICE_ERR);
    }
}

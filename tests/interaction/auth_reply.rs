// SPDX-License-Identifier: MIT OR Apache-2.0

use pamlume::client::{
    assert_auth_reply, Conversation, Message,
    Reply::{self, *},
    Style::{self, *},
};
use std::panic::AssertUnwindSafe;

fn message(style: Style, text: &[u8]) -> Message<'_> {
    Message { style, text }
}

struct Once<'a> {
    batch: &'a [Message<'a>],
    reply: Option<Reply>,
}

impl Conversation for Once<'_> {
    fn respond(&mut self, messages: &[Message<'_>]) -> Reply {
        assert_eq!(messages.len(), self.batch.len());
        for (got, want) in messages.iter().zip(self.batch) {
            assert!(got.style == want.style && got.text == want.text);
        }
        self.reply.take().expect("called twice")
    }
}

fn accepts(batch: &[Message<'_>], actual: Reply, expected: Reply) {
    let mut handler = Once {
        batch,
        reply: Some(actual),
    };
    assert_auth_reply(&mut handler as &mut dyn Conversation, batch, expected);
    assert!(handler.reply.is_none());
}

#[test]
fn passes_the_whole_batch_once_and_omits_display_slots() {
    let batch = [
        message(Info, b"Demo"),
        message(EchoOn, b"Color"),
        message(Error, b"Try again"),
        message(EchoOff, b"Shape"),
    ];
    let answers = || Answers(vec![b"blue".to_vec(), b"circle".to_vec()]);
    accepts(&batch, answers(), answers());
    accepts(&batch, Pending, Pending);
    accepts(&batch, Cancel, Cancel);
    accepts(&[batch[0]; 32], Answers(vec![]), Answers(vec![]));
    accepts(&[batch[2]], Cancel, Cancel);
}

#[test]
fn accepts_empty_and_maximum_length_bytes() {
    let batch = [message(EchoOff, b""), message(EchoOn, &[0xff; 511])];
    let answers = || Answers(vec![vec![], vec![0xfe; 511]]);
    accepts(&batch, answers(), answers());
}

#[track_caller]
fn rejects(batch: &[Message<'_>], expected: Reply, actual: Option<Reply>, reason: &str) {
    let should_call = actual.is_some();
    let mut handler = Once {
        batch,
        reply: Some(actual.unwrap_or(Cancel)),
    };
    super::assert_script_panic(
        reason,
        AssertUnwindSafe(|| assert_auth_reply(&mut handler, batch, expected)),
    );
    assert_eq!(handler.reply.is_none(), should_call);
}

#[test]
fn rejects_bad_batches_before_dispatch() {
    let prompt = message(EchoOn, b"Color");
    rejects(&[], Cancel, None, "invalid message count");
    rejects(&[prompt; 33], Cancel, None, "invalid message count");
    for text in [b"demo\0".as_slice(), &[1; 512]] {
        rejects(
            &[prompt, message(Error, text)],
            Cancel,
            None,
            "invalid message text at message 2",
        );
    }
}

#[test]
fn validates_each_side_before_comparison() {
    let batch = [message(EchoOn, b"Color"), message(EchoOff, b"Shape")];
    let display = [message(Info, b"Demo")];
    let check = |messages: &[Message<'_>], invalid: fn() -> Reply, reason| {
        rejects(
            messages,
            invalid(),
            None,
            &format!("expected reply: {reason}"),
        );
        rejects(
            messages,
            Cancel,
            Some(invalid()),
            &format!("handler reply: {reason}"),
        );
    };
    check(&batch, || Answers(vec![vec![]]), "wrong answer count");
    check(&display, || Answers(vec![vec![]]), "wrong answer count");
    check(&display, || Pending, "pending requires a prompt");
    check(
        &batch,
        || Answers(vec![vec![], vec![1; 512]]),
        "invalid answer 2",
    );
    check(
        &batch,
        || Answers(vec![vec![], vec![1, 0]]),
        "invalid answer 2",
    );
}

#[test]
fn locates_the_first_wrong_answer_in_a_mixed_batch() {
    let batch = [
        message(Info, b"Demo"),
        message(EchoOn, b"Color"),
        message(Error, b"Try again"),
        message(EchoOff, b"Shape"),
    ];
    let expected = || Answers(vec![vec![1], vec![2]]);
    rejects(
        &batch,
        expected(),
        Some(Answers(vec![vec![1], vec![3]])),
        "unexpected answers (first mismatch at answer 2, message 4)",
    );
    rejects(
        &batch,
        expected(),
        Some(Answers(vec![vec![3], vec![4]])),
        "unexpected answers (first mismatch at answer 1, message 2)",
    );
}

#[test]
fn validates_later_answers_before_reporting_a_mismatch() {
    let batch = [message(EchoOn, b"Color"), message(EchoOff, b"Shape")];
    rejects(
        &batch,
        Answers(vec![vec![1], vec![2]]),
        Some(Answers(vec![vec![3], vec![0]])),
        "handler reply: invalid answer 2",
    );
}

#[test]
fn detects_different_bytes_order_and_decisions() {
    let batch = [message(EchoOn, b"Color"), message(EchoOff, b"Shape")];
    let expected = || Answers(vec![vec![0xff], vec![1]]);
    for actual in [vec![vec![1], vec![0xff]], vec![vec![0xfe], vec![1]]] {
        rejects(
            &batch,
            expected(),
            Some(Answers(actual)),
            "unexpected answers (first mismatch at answer 1, message 1)",
        );
    }
    rejects(&batch, expected(), Some(Cancel), "unexpected reply");
    rejects(&batch, Cancel, Some(Pending), "unexpected reply");
}

#[test]
#[should_panic(expected = "synthetic handler panic")]
fn propagates_handler_panic() {
    struct Handler;
    impl Conversation for Handler {
        fn respond(&mut self, _: &[Message<'_>]) -> Reply {
            panic!("synthetic handler panic")
        }
    }
    assert_auth_reply(&mut Handler, &[message(Info, b"Demo")], Cancel);
}

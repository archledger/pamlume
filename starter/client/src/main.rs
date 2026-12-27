// SPDX-License-Identifier: MIT OR Apache-2.0

//! Test an application conversation with synthetic batches, without starting PAM.
#![forbid(unsafe_code)]

use pamlume::client::{Conversation, Message, Reply, Style, Style::*};

struct Demo;

impl Conversation for Demo {
    fn respond(&mut self, messages: &[Message<'_>]) -> Reply {
        match messages {
            [Message {
                style: Info,
                text: b"Forest",
            }, Message {
                style: EchoOn,
                text: b"Animal",
            }, Message {
                style: Error,
                text: b"Trail closed",
            }, Message {
                style: EchoOff,
                text: b"Shelter",
            }] => Reply::Answers(vec![b"fox".to_vec(), b"den".to_vec()]),
            [Message {
                style: Info,
                text: b"Forest",
            }, Message {
                style: Error,
                text: b"Trail closed",
            }] => Reply::Answers(vec![]),
            [Message {
                style: EchoOn,
                text: b"Map\xff",
            }] => Reply::Answers(vec![b"north".to_vec()]),
            [Message {
                style: EchoOff,
                text: b"Weather",
            }] => Reply::Pending,
            _ => Reply::Cancel,
        }
    }
}

fn message(style: Style, text: &[u8]) -> Message<'_> {
    Message { style, text }
}

fn mixed_batch() -> [Message<'static>; 4] {
    [
        message(Info, b"Forest"),
        message(EchoOn, b"Animal"),
        message(Error, b"Trail closed"),
        message(EchoOff, b"Shelter"),
    ]
}

// The pinned client accepts 1–32 messages. Its 512-byte limits for both
// text and answers include a terminating NUL omitted from these byte slices.
fn valid_bytes(bytes: &[u8]) -> bool {
    bytes.len() <= 511 && !bytes.contains(&0)
}

// Compare complete decisions without printing any message or answer bytes.
fn check_reply(handler: &mut impl Conversation, messages: &[Message<'_>], expected: Reply) {
    assert!((1..=32).contains(&messages.len()), "invalid message count");
    for message in messages {
        assert!(valid_bytes(message.text), "invalid message text");
    }

    let prompts = messages
        .iter()
        .filter(|m| matches!(m.style, EchoOn | EchoOff))
        .count();
    let reply = handler.respond(messages);
    match &reply {
        Reply::Answers(answers) => {
            assert!(answers.len() == prompts, "wrong answer count");
            for answer in answers {
                assert!(valid_bytes(answer), "invalid answer");
            }
        }
        // This synthetic authentication exercise only checks the decision.
        Reply::Pending => assert!(prompts > 0, "pending requires a prompt"),
        Reply::Cancel => {}
    }

    match (reply, expected) {
        (Reply::Answers(actual), Reply::Answers(want)) => {
            assert!(actual == want, "unexpected answers");
        }
        (Reply::Pending, Reply::Pending) | (Reply::Cancel, Reply::Cancel) => {}
        _ => panic!("unexpected decision"),
    }
}

fn main() {
    check_reply(
        &mut Demo,
        &mixed_batch(),
        Reply::Answers(vec![b"fox".to_vec(), b"den".to_vec()]),
    );
    println!("Synthetic conversation passed.");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn answers_only_prompts_in_order() {
        check_reply(
            &mut Demo,
            &mixed_batch(),
            Reply::Answers(vec![b"fox".to_vec(), b"den".to_vec()]),
        );
    }

    #[test]
    fn display_only_needs_no_answers() {
        let batch = [message(Info, b"Forest"), message(Error, b"Trail closed")];
        check_reply(&mut Demo, &batch, Reply::Answers(vec![]));
    }

    #[test]
    fn matches_non_utf8_bytes_exactly() {
        check_reply(
            &mut Demo,
            &[message(EchoOn, b"Map\xff")],
            Reply::Answers(vec![b"north".to_vec()]),
        );
        check_reply(&mut Demo, &[message(EchoOn, b"Map\xfe")], Reply::Cancel);
    }

    #[test]
    fn defers_a_known_prompt() {
        check_reply(&mut Demo, &[message(EchoOff, b"Weather")], Reply::Pending);
    }

    #[test]
    fn changed_style_cancels_the_batch() {
        let mut batch = mixed_batch();
        batch[3].style = EchoOn;
        check_reply(&mut Demo, &batch, Reply::Cancel);
    }

    #[test]
    fn changed_last_prompt_cancels_the_batch() {
        let mut batch = mixed_batch();
        batch[3].text = b"Unknown";
        check_reply(&mut Demo, &batch, Reply::Cancel);
    }

    struct Fixed(Reply);

    impl Conversation for Fixed {
        fn respond(&mut self, _: &[Message<'_>]) -> Reply {
            std::mem::replace(&mut self.0, Reply::Cancel)
        }
    }

    // Deliberately match the handler, even when the answer list is invalid.
    fn matching_answers(batch: &[Message<'_>], answers: Vec<Vec<u8>>) {
        let mut handler = Fixed(Reply::Answers(answers.clone()));
        check_reply(&mut handler, batch, Reply::Answers(answers));
    }

    #[test]
    #[should_panic(expected = "wrong answer count")]
    fn prompt_needs_an_answer_even_when_none_expected() {
        matching_answers(&[message(EchoOn, b"Animal")], vec![]);
    }

    #[test]
    #[should_panic(expected = "wrong answer count")]
    fn display_only_rejects_extra_answer() {
        matching_answers(&[message(Info, b"Forest")], vec![vec![]]);
    }

    #[test]
    #[should_panic(expected = "pending requires a prompt")]
    fn display_only_cannot_defer() {
        check_reply(
            &mut Fixed(Reply::Pending),
            &[message(Error, b"")],
            Reply::Pending,
        );
    }

    #[test]
    #[should_panic(expected = "invalid answer")]
    fn rejects_nul_in_last_answer() {
        matching_answers(&mixed_batch(), vec![vec![], b"a\0b".to_vec()]);
    }

    #[test]
    #[should_panic(expected = "invalid answer")]
    fn rejects_oversized_answer() {
        matching_answers(&mixed_batch(), vec![vec![1; 512], vec![]]);
    }

    #[test]
    fn accepts_empty_and_maximum_length_bytes() {
        let mut batch = [message(Info, b""); 32];
        batch[0] = message(EchoOn, b"");
        batch[31] = message(EchoOff, &[0xff; 511]);
        matching_answers(&batch, vec![vec![], vec![0xff; 511]]);
    }

    struct NeverCalled;

    impl Conversation for NeverCalled {
        fn respond(&mut self, _: &[Message<'_>]) -> Reply {
            panic!("invalid batch reached the handler")
        }
    }

    #[test]
    #[should_panic(expected = "invalid message count")]
    fn rejects_empty_batch() {
        check_reply(&mut NeverCalled, &[], Reply::Cancel);
    }

    #[test]
    #[should_panic(expected = "invalid message count")]
    fn rejects_oversized_batch() {
        check_reply(&mut NeverCalled, &[message(Info, b""); 33], Reply::Cancel);
    }

    #[test]
    #[should_panic(expected = "invalid message text")]
    fn rejects_nul_in_last_message() {
        let mut batch = mixed_batch();
        batch[3].text = b"a\0b";
        check_reply(&mut NeverCalled, &batch, Reply::Cancel);
    }

    #[test]
    #[should_panic(expected = "invalid message text")]
    fn rejects_oversized_message() {
        check_reply(&mut NeverCalled, &[message(Info, &[1; 512])], Reply::Cancel);
    }
}

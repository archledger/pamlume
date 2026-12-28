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

fn main() {
    match Demo.respond(&mixed_batch()) {
        Reply::Answers(answers) => {
            assert!(answers.len() == 2, "wrong answer count");
            assert!(
                answers[0] == b"fox" && answers[1] == b"den",
                "unexpected answers"
            );
        }
        _ => panic!("unexpected decision"),
    }
    println!("Synthetic conversation passed.");
}

#[cfg(test)]
mod tests {
    use super::*;
    use pamlume::client::assert_auth_reply;

    #[test]
    fn answers_only_prompts_in_order() {
        assert_auth_reply(
            &mut Demo,
            &mixed_batch(),
            Reply::Answers(vec![b"fox".to_vec(), b"den".to_vec()]),
        );
    }

    #[test]
    fn display_only_needs_no_answers() {
        let batch = [message(Info, b"Forest"), message(Error, b"Trail closed")];
        assert_auth_reply(&mut Demo, &batch, Reply::Answers(vec![]));
    }

    #[test]
    fn matches_non_utf8_bytes_exactly() {
        assert_auth_reply(
            &mut Demo,
            &[message(EchoOn, b"Map\xff")],
            Reply::Answers(vec![b"north".to_vec()]),
        );
        assert_auth_reply(&mut Demo, &[message(EchoOn, b"Map\xfe")], Reply::Cancel);
    }

    #[test]
    fn defers_a_known_prompt() {
        assert_auth_reply(&mut Demo, &[message(EchoOff, b"Weather")], Reply::Pending);
    }

    #[test]
    fn changed_style_cancels_the_batch() {
        let mut batch = mixed_batch();
        batch[3].style = EchoOn;
        assert_auth_reply(&mut Demo, &batch, Reply::Cancel);
    }

    #[test]
    fn changed_last_prompt_cancels_the_batch() {
        let mut batch = mixed_batch();
        batch[3].text = b"Unknown";
        assert_auth_reply(&mut Demo, &batch, Reply::Cancel);
    }

    struct Fixed(Reply);

    impl Conversation for Fixed {
        fn respond(&mut self, _: &[Message<'_>]) -> Reply {
            std::mem::replace(&mut self.0, Reply::Cancel)
        }
    }

    // Use a valid expectation so validation reaches the handler's reply.
    #[test]
    #[should_panic(expected = "handler reply: wrong answer count")]
    fn rejects_missing_prompt_answer() {
        assert_auth_reply(
            &mut Fixed(Reply::Answers(vec![])),
            &[message(EchoOn, b"Animal")],
            Reply::Cancel,
        );
    }

    #[test]
    #[should_panic(expected = "handler reply: wrong answer count")]
    fn display_only_rejects_extra_answer() {
        assert_auth_reply(
            &mut Fixed(Reply::Answers(vec![vec![]])),
            &[message(Info, b"Forest")],
            Reply::Cancel,
        );
    }

    #[test]
    #[should_panic(expected = "handler reply: pending requires a prompt")]
    fn display_only_cannot_defer() {
        assert_auth_reply(
            &mut Fixed(Reply::Pending),
            &[message(Error, b"")],
            Reply::Cancel,
        );
    }

    #[test]
    #[should_panic(expected = "handler reply: invalid answer 2")]
    fn rejects_nul_in_last_answer() {
        assert_auth_reply(
            &mut Fixed(Reply::Answers(vec![vec![], b"a\0b".to_vec()])),
            &mixed_batch(),
            Reply::Cancel,
        );
    }

    #[test]
    #[should_panic(expected = "handler reply: invalid answer 1")]
    fn rejects_oversized_answer() {
        assert_auth_reply(
            &mut Fixed(Reply::Answers(vec![vec![1; 512], vec![]])),
            &mixed_batch(),
            Reply::Cancel,
        );
    }

    #[test]
    fn accepts_empty_and_maximum_length_bytes() {
        let mut batch = [message(Info, b""); 32];
        batch[0] = message(EchoOn, b"");
        batch[31] = message(EchoOff, &[0xff; 511]);
        let answers = vec![vec![], vec![0xff; 511]];
        assert_auth_reply(
            &mut Fixed(Reply::Answers(answers.clone())),
            &batch,
            Reply::Answers(answers),
        );
    }

    #[test]
    #[should_panic(expected = "expected reply: wrong answer count")]
    fn rejects_invalid_expectation_before_dispatch() {
        assert_auth_reply(&mut NeverCalled, &mixed_batch(), Reply::Answers(vec![]));
    }

    struct NeverCalled;

    impl Conversation for NeverCalled {
        fn respond(&mut self, _: &[Message<'_>]) -> Reply {
            panic!("unexpected handler call")
        }
    }

    #[test]
    #[should_panic(expected = "invalid message count")]
    fn rejects_empty_batch() {
        assert_auth_reply(&mut NeverCalled, &[], Reply::Cancel);
    }

    #[test]
    #[should_panic(expected = "invalid message count")]
    fn rejects_oversized_batch() {
        assert_auth_reply(&mut NeverCalled, &[message(Info, b""); 33], Reply::Cancel);
    }

    #[test]
    #[should_panic(expected = "invalid message text at message 4")]
    fn rejects_nul_in_last_message() {
        let mut batch = mixed_batch();
        batch[3].text = b"a\0b";
        assert_auth_reply(&mut NeverCalled, &batch, Reply::Cancel);
    }

    #[test]
    #[should_panic(expected = "invalid message text at message 1")]
    fn rejects_oversized_message() {
        assert_auth_reply(&mut NeverCalled, &[message(Info, &[1; 512])], Reply::Cancel);
    }
}

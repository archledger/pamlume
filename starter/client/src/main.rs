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

// Compare complete decisions without printing any message or answer bytes.
fn check_reply(handler: &mut impl Conversation, messages: &[Message<'_>], expected: Reply) {
    match (handler.respond(messages), expected) {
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
}

// SPDX-License-Identifier: MIT OR Apache-2.0

use super::{conversation::prompt, Conversation, Message, Reply};
use crate::native::{client::PAM_MAX_RESP_SIZE, PAM_MAX_MSG_SIZE, PAM_MAX_NUM_MSG};

/// Checks one synthetic authentication batch with the `client` and
/// `test-support` features enabled.
///
/// After validating the batch and expected reply, calls
/// [`Conversation::respond`] exactly once with the whole batch. Checks the
/// returned reply and compares the decision and answer bytes in order.
///
/// Supply 1–32 messages. [`Reply::Answers`] needs one answer per prompt,
/// skipping display messages. Message text and answers each allow 0–511
/// bytes, including non-UTF-8 bytes but excluding NUL. [`Reply::Pending`]
/// requires a prompt. [`Reply::Cancel`] is valid for any valid batch.
///
/// This helper never starts PAM or tests native waiting or resumption.
/// Use synthetic data only. Its own diagnostics omit input and reply bytes,
/// but it neither controls handler output nor wipes memory.
///
/// ```
/// use pamlume::client::{assert_auth_reply, Conversation, Message, Reply, Style};
///
/// struct Demo;
/// impl Conversation for Demo {
///     fn respond(&mut self, messages: &[Message<'_>]) -> Reply {
///         match messages {
///             [Message { style: Style::EchoOn, text: b"Color" }] =>
///                 Reply::Answers(vec![b"blue".to_vec()]),
///             _ => Reply::Cancel,
///         }
///     }
/// }
///
/// let batch = [Message { style: Style::EchoOn, text: b"Color" }];
/// assert_auth_reply(&mut Demo, &batch, Reply::Answers(vec![b"blue".to_vec()]));
/// ```
///
/// # Panics
///
/// Panics before calling the handler for an invalid batch or expectation,
/// and afterwards for an invalid or mismatched reply. Handler panics propagate.
///
/// Positions start at one. For a batch of `Info`, `EchoOn`, `Error`, `EchoOff`,
/// a first mismatch at answer 2 points to message 4. Only prompts take answers.
/// Earlier development pins may report shorter diagnostics.
#[track_caller]
pub fn assert_auth_reply(
    handler: &mut (impl Conversation + ?Sized),
    messages: &[Message<'_>],
    expected: Reply,
) {
    assert!(
        (1..=PAM_MAX_NUM_MSG).contains(&messages.len()),
        "invalid message count"
    );
    for (index, message) in messages.iter().enumerate() {
        assert!(
            message.text.len() < PAM_MAX_MSG_SIZE && !message.text.contains(&0),
            "invalid message text at message {}",
            index + 1
        );
    }
    let prompt_positions = messages
        .iter()
        .enumerate()
        .filter_map(|(index, message)| prompt(message).then_some(index + 1));
    let prompts = prompt_positions.clone().count();
    check_reply(&expected, prompts, "expected reply");
    let actual = handler.respond(messages);
    check_reply(&actual, prompts, "handler reply");

    match (actual, expected) {
        (Reply::Answers(actual), Reply::Answers(expected)) => {
            for (index, message) in prompt_positions.enumerate() {
                assert!(
                    actual[index] == expected[index],
                    "unexpected answers (first mismatch at answer {}, message {message})",
                    index + 1
                );
            }
        }
        (Reply::Pending, Reply::Pending) | (Reply::Cancel, Reply::Cancel) => {}
        _ => panic!("unexpected reply"),
    }
}

#[track_caller]
fn check_reply(reply: &Reply, prompts: usize, side: &str) {
    match reply {
        Reply::Answers(answers) => {
            assert!(answers.len() == prompts, "{side}: wrong answer count");
            for (index, answer) in answers.iter().enumerate() {
                assert!(
                    answer.len() < PAM_MAX_RESP_SIZE && !answer.contains(&0),
                    "{side}: invalid answer {}",
                    index + 1
                );
            }
        }
        Reply::Pending => assert!(prompts > 0, "{side}: pending requires a prompt"),
        Reply::Cancel => {}
    }
}

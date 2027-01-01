// SPDX-License-Identifier: MIT OR Apache-2.0
//! Exercise the private stack's consumer policy with synthetic inputs.

use pamlume::{DisplaySink, Error, MessageOutcome, Status, UserAcquisition, UserSource};
use UserAcquisition::{Name, Pending, Silent};

#[cfg(all(feature = "client", feature = "test-support"))]
#[path = "interaction/auth_reply.rs"]
mod auth_reply;
#[path = "consumers/decision.rs"]
mod decision;
#[cfg(not(feature = "test-support"))]
#[path = "support/script.rs"]
mod script;
use decision::decide;
#[cfg(feature = "test-support")]
use pamlume::test_support::{assert_messages, Expectation, Script, Step};
#[cfg(not(feature = "test-support"))]
use script::{assert_messages, Expectation, Script, Step};

#[test]
fn same_decision_for_script_and_guest() {
    let prompt = Some(c"Probe %s: ");
    let bytes = c"\xffprobe";
    let mut first = Script::new([
        Step::User(prompt, Ok(Silent)),
        Step::User(prompt, Ok(Name(bytes.to_owned()))),
    ]);
    assert_eq!(decide(&mut first, prompt, bytes), Status::AUTHINFO_UNAVAIL);
    // A silent cache miss did not trigger another operation.
    assert_eq!(first.calls(), 1);
    assert_eq!(decide(&mut first, prompt, bytes), Status::PERM_DENIED);
    first.finish();

    for (outcome, expected) in [
        (Ok(Name(c"probe-user-42".to_owned())), Status::PERM_DENIED),
        (Ok(Pending), Status::INCOMPLETE),
        (Ok(Name(c"unexpected".to_owned())), Status::SERVICE_ERR),
        (Err(Error::Pam(Status::CONV_ERR)), Status::CONV_ERR),
        (Err(Error::Pam(Status::ABORT)), Status::ABORT),
        (Err(Error::UnknownStatus(99)), Status::SERVICE_ERR),
        (Err(Error::Pam(Status::INCOMPLETE)), Status::SERVICE_ERR),
    ] {
        let mut source = Script::new([Step::User(None, outcome)]);
        assert_eq!(decide(&mut source, None, c"probe-user-42"), expected);
        source.finish();
    }

    let mut empty = Script::new([Step::User(Some(c""), Ok(Name(c"".to_owned())))]);
    assert_eq!(decide(&mut empty, Some(c""), c""), Status::PERM_DENIED);
    empty.finish();
}

#[test]
fn deferral_is_explicit_and_transactions_are_independent() {
    let prompt = Some(c"Probe %s: ");
    let bytes = c"\xffprobe";
    let mut waiting = Script::new([
        Step::User(prompt, Ok(Pending)),
        Step::User(prompt, Ok(Name(bytes.to_owned()))),
    ]);
    let mut other = Script::new([Step::User(None, Err(Error::Pam(Status::CONV_ERR)))]);

    assert_eq!(decide(&mut waiting, prompt, bytes), Status::INCOMPLETE);
    assert_eq!(decide(&mut other, None, c"probe-user-42"), Status::CONV_ERR);
    other.finish();
    assert_eq!(waiting.calls(), 1);
    assert_eq!(decide(&mut waiting, prompt, bytes), Status::PERM_DENIED);
    waiting.finish();
}

#[test]
fn display_outcomes_are_independent() {
    let mut sink = Script::new([
        Step::Info(Ok(MessageOutcome::Pending)),
        Step::Error(Err(Error::Pam(Status::CONV_ERR))),
    ]);
    assert_eq!(sink.info(c"notice"), Ok(MessageOutcome::Pending));
    assert_eq!(sink.error(c"stop"), Err(Error::Pam(Status::CONV_ERR)));
    assert_eq!(sink.calls(), 2);
    sink.finish();
}

#[test]
fn user_and_display_operations_share_one_script() {
    let mut script = Script::new([
        Step::User(None, Ok(Pending)),
        Step::Info(Ok(MessageOutcome::Accepted)),
        Step::User(Some(c"retry"), Ok(Silent)),
        Step::Error(Err(Error::UnknownStatus(97))),
    ]);
    assert!(matches!(script.acquire_user(None), Ok(Pending)));
    assert_eq!(script.info(c"notice"), Ok(MessageOutcome::Accepted));
    assert!(matches!(script.acquire_user(Some(c"retry")), Ok(Silent)));
    assert_eq!(script.error(c"stop"), Err(Error::UnknownStatus(97)));
    assert_eq!(script.calls(), 4);
    script.finish();
}

#[track_caller]
fn assert_script_panic(expected: &str, operation: impl FnOnce() + std::panic::UnwindSafe) {
    let payload = std::panic::catch_unwind(operation).expect_err("expected script to panic");
    let message = payload
        .downcast_ref::<&str>()
        .copied()
        .or_else(|| payload.downcast_ref::<String>().map(String::as_str));
    assert!(message == Some(expected), "unexpected panic diagnostic");
}

#[test]
fn diagnostics_omit_synthetic_arguments_and_replies() {
    assert_script_panic("unexpected operation", || {
        let mut script = Script::new([Step::Error(Ok(MessageOutcome::Accepted))]);
        let _ = script.info(c"synthetic-notice");
    });
    assert_script_panic("unexpected operation", || {
        let mut script = Script::new([Step::Info(Ok(MessageOutcome::Accepted))]);
        let _ = script.error(c"synthetic-error");
    });
    let user_step = || {
        Step::User(
            Some(c"expected-prompt"),
            Ok(Name(c"synthetic-name".to_owned())),
        )
    };
    assert_script_panic("unexpected operation", || {
        let mut script = Script::new([user_step()]);
        let _ = script.acquire_user(Some(c"submitted-prompt"));
    });
    assert_script_panic("extra operation", || {
        let _ = Script::new([]).info(c"extra-notice");
    });
    assert_script_panic("missing operation", || Script::new([user_step()]).finish());
}

#[test]
#[should_panic(expected = "unexpected operation")]
fn rejects_wrong_style() {
    let mut sink = Script::new([Step::Info(Ok(MessageOutcome::Accepted))]);
    let _ = sink.error(c"stop");
}

#[test]
#[should_panic(expected = "unexpected operation")]
fn rejects_changed_prompt() {
    let mut source = Script::new([Step::User(None, Ok(Pending))]);
    let _ = source.acquire_user(Some(c""));
}

#[test]
#[should_panic(expected = "extra operation")]
fn rejects_repeated_calls() {
    let mut source = Script::new([Step::User(None, Ok(Pending))]);
    let _ = source.acquire_user(None);
    let _ = source.acquire_user(None);
}

#[test]
#[should_panic(expected = "missing operation")]
fn rejects_missing_calls() {
    Script::new([Step::User(None, Ok(Pending))]).finish();
}

#[test]
fn terminal_service_change_discards_state() {
    use decision::{next_marker, MarkerState};
    let prior = MarkerState {
        transaction: 1,
        user: 1,
        used: false,
    };
    let used = MarkerState {
        used: true,
        ..prior
    };
    assert_eq!(next_marker(1, 1, 0x8000, Some(prior), None), Some(used));
    // Policy inputs only. No handle, assignment, or typed lookup occurs here.
    for attempt in [Ok(c"other"), Ok(c"stack-data"), Err(Status::SYSTEM_ERR)] {
        for (bits, state, user) in [
            (0, None, 1),
            (0x8000, Some(prior), 1),
            (0x8001, Some(used), 3),
        ] {
            assert_eq!(next_marker(1, user, bits, state, Some(attempt)), None);
        }
    }
}

#[test]
fn same_key_rejects_stale_state() {
    use decision::{next_marker, MarkerState};
    let prior = MarkerState {
        transaction: 1,
        user: 1,
        used: false,
    };
    let used = MarkerState {
        used: true,
        ..prior
    };
    assert_eq!(next_marker(1, 1, 0, None, None), Some(prior));
    assert_eq!(next_marker(1, 3, 0x8000, Some(prior), None), None);
    assert_eq!(next_marker(1, 1, 0x8000, Some(used), None), None);
    assert_eq!(next_marker(1, 1, 0x8001, Some(used), None), None);
    assert_eq!(
        next_marker(1, 3, 0x8001, Some(used), None),
        Some(MarkerState { user: 3, ..prior })
    );
    assert_eq!(next_marker(3, 1, 0, Some(prior), None), None);
    assert_eq!(next_marker(3, 1, 0x8000, Some(prior), None), None);
    assert_eq!(next_marker(3, 3, 0x8001, Some(used), None), None);
}

#[test]
fn swapped_notices_only_pass_with_wildcard_text() {
    let notices = || {
        [
            Step::Info(Ok(MessageOutcome::Accepted)),
            Step::Info(Ok(MessageOutcome::Accepted)),
        ]
    };
    let swapped = |mut script: Script| {
        let _ = script.info(c"second");
        let _ = script.info(c"first");
        script.finish();
    };
    swapped(Script::new(notices()));
    assert_script_panic("unexpected operation", || {
        swapped(Script::new_with_display_text(
            notices(),
            [c"first", c"second"],
        ));
    });
}

#[test]
fn display_text_follows_mixed_steps_across_resumption() {
    let prompt = Some(c"Name: ");
    let mut script = Script::new_with_display_text(
        [
            Step::User(prompt, Ok(Silent)),
            Step::Info(Ok(MessageOutcome::Pending)),
            Step::Info(Ok(MessageOutcome::Accepted)),
            Step::User(prompt, Ok(Name(c"probe".to_owned()))),
            Step::Error(Ok(MessageOutcome::Silent)),
            Step::Error(Err(Error::UnknownStatus(97))),
        ],
        [c"50% %s", c"50% %s", c"", c"\xffstop"],
    );
    assert!(matches!(script.acquire_user(prompt), Ok(Silent)));
    assert_eq!(script.info(c"50% %s"), Ok(MessageOutcome::Pending));
    assert_eq!(script.calls(), 2);
    assert_eq!(script.info(c"50% %s"), Ok(MessageOutcome::Accepted));
    assert_eq!(decide(&mut script, prompt, c"probe"), Status::PERM_DENIED);
    assert_eq!(script.error(c""), Ok(MessageOutcome::Silent));
    assert_eq!(script.error(c"\xffstop"), Err(Error::UnknownStatus(97)));
    assert_eq!(script.calls(), 6);
    script.finish();
}

#[test]
fn checks_style_and_exact_bytes_before_returning_outcomes() {
    assert_script_panic("unexpected operation", || {
        let mut script =
            Script::new_with_display_text([Step::Info(Ok(MessageOutcome::Pending))], [c"notice"]);
        let _ = script.info(c"not");
    });
    assert_script_panic("unexpected operation", || {
        let mut script =
            Script::new_with_display_text([Step::Error(Ok(MessageOutcome::Silent))], [c""]);
        let _ = script.error(c"stop");
    });
    assert_script_panic("unexpected operation", || {
        let mut script = Script::new_with_display_text(
            [Step::Error(Err(Error::UnknownStatus(97)))],
            [c"\xffstop"],
        );
        let _ = script.error(c"\xfestop");
    });
    assert_script_panic("unexpected operation", || {
        let mut script =
            Script::new_with_display_text([Step::Error(Ok(MessageOutcome::Accepted))], [c"same"]);
        let _ = script.info(c"same");
    });
}

#[test]
fn construction_requires_one_text_per_display_step() {
    Script::new_with_display_text([], []).finish();
    assert_script_panic("missing display text", || {
        Script::new_with_display_text(
            [
                Step::Info(Ok(MessageOutcome::Accepted)),
                Step::Error(Ok(MessageOutcome::Silent)),
            ],
            [c"notice"],
        );
    });
    assert_script_panic("extra display text", || {
        Script::new_with_display_text([Step::User(None, Ok(Pending))], [c"unused"]);
    });
    assert_script_panic("extra display text", || {
        Script::new_with_display_text(
            [Step::Info(Ok(MessageOutcome::Accepted))],
            [c"notice", c"unused"],
        );
    });
}

#[test]
fn run_returns_a_moved_value_from_an_empty_script() {
    struct Token(u32);
    let token = Token(42);
    let result = Script::new([]).run(move |_| token);
    assert_eq!(result.0, 42);
}

#[test]
fn run_returns_an_error_after_the_last_step() {
    let script = Script::new([Step::Info(Err(Error::Pam(Status::CONV_ERR)))]);
    assert_eq!(
        script.run(|sink| sink.info(c"notice")),
        Err(Error::Pam(Status::CONV_ERR))
    );
}

#[test]
fn run_checks_for_skipped_steps_on_success() {
    assert_script_panic("missing operation", || {
        Script::new([Step::User(None, Ok(Pending))]).run(|_| ());
    });
}

#[test]
fn run_checks_for_skipped_steps_on_early_error() {
    assert_script_panic("missing operation", || {
        let script = Script::new([
            Step::Info(Err(Error::Pam(Status::CONV_ERR))),
            Step::Error(Ok(MessageOutcome::Accepted)),
        ]);
        let _ = script.run(|sink| {
            assert_eq!(sink.info(c"notice")?, MessageOutcome::Accepted);
            sink.error(c"stop")
        });
    });
}

#[test]
fn run_preserves_panics_with_steps_remaining() {
    assert_script_panic("unexpected operation", || {
        let script = Script::new_with_display_text(
            [
                Step::Info(Ok(MessageOutcome::Accepted)),
                Step::User(None, Ok(Pending)),
            ],
            [c"notice"],
        );
        let _ = script.run(|sink| sink.info(c"wrong"));
    });
    assert_script_panic("policy panic", || {
        Script::new([Step::User(None, Ok(Pending))]).run(|_| panic!("policy panic"));
    });
}

#[test]
fn run_leaves_pending_resumption_to_the_policy() {
    let script = Script::new([Step::User(None, Ok(Pending)), Step::User(None, Ok(Silent))]);
    script.run(|source| {
        assert!(matches!(source.acquire_user(None), Ok(Pending)));
        assert_eq!(source.calls(), 1);
        assert!(matches!(source.acquire_user(None), Ok(Silent)));
        assert_eq!(source.calls(), 2);
    });
}

#[test]
fn numbered_mismatches_identify_only_the_failed_call() {
    let script = Script::new_with_display_text(
        [
            Step::User(None, Ok(Silent)),
            Step::Error(Ok(MessageOutcome::Silent)),
        ],
        [c"expected"],
    )
    .with_step_numbers();
    assert_script_panic("unexpected operation at step 2", || {
        script.run(|sink| {
            assert!(matches!(sink.acquire_user(None), Ok(Silent)));
            let _ = sink.error(c"other");
        });
    });
    assert_script_panic("unexpected operation at step 1", || {
        let mut script = Script::new([Step::User(None, Ok(Pending))]).with_step_numbers();
        let _ = script.info(c"wrong kind");
    });
    assert_script_panic("unexpected operation at step 1", || {
        let mut script = Script::new([Step::User(None, Ok(Pending))]).with_step_numbers();
        let _ = script.acquire_user(Some(c"wrong prompt"));
    });
}

#[test]
fn numbering_preserves_progress_across_retries_and_extra_calls() {
    use std::panic::AssertUnwindSafe;

    assert_script_panic("extra operation at step 1", || {
        let _ = Script::new([]).with_step_numbers().info(c"extra");
    });
    let mut script = Script::new([Step::User(None, Ok(Pending)), Step::User(None, Ok(Silent))]);
    assert!(matches!(script.acquire_user(None), Ok(Pending)));
    let mut script = script.with_step_numbers().with_step_numbers();
    assert_eq!(script.calls(), 1);
    assert!(matches!(script.acquire_user(None), Ok(Silent)));
    assert_script_panic(
        "extra operation at step 3",
        AssertUnwindSafe(|| {
            let _ = script.info(c"extra");
        }),
    );
    assert_eq!(script.calls(), 3);
    script.finish();
}

#[test]
fn numbered_completion_checks_report_the_first_unused_step() {
    let script = || {
        Script::new([
            Step::Info(Err(Error::Pam(Status::CONV_ERR))),
            Step::Error(Ok(MessageOutcome::Accepted)),
        ])
        .with_step_numbers()
    };
    assert_script_panic("missing operation at step 2", || {
        let mut sink = script();
        let _ = sink.info(c"notice");
        sink.finish();
    });
    assert_script_panic("missing operation at step 2", || {
        let _ = script().run(|sink| sink.info(c"notice"));
    });
    assert_script_panic("policy panic", || {
        script().run(|_| panic!("policy panic"));
    });
    assert_eq!(
        script().run(|sink| {
            assert_eq!(sink.info(c"notice"), Err(Error::Pam(Status::CONV_ERR)));
            sink.error(c"stop")
        }),
        Ok(MessageOutcome::Accepted)
    );
}

#[test]
fn run_step_leaves_resumption_to_the_caller() {
    let script = Script::new([
        Step::User(None, Ok(Pending)),
        Step::User(None, Ok(Silent)),
        Step::Info(Err(Error::Pam(Status::CONV_ERR))),
    ]);
    script.run(|script| {
        let acquire = |s: &mut Script| s.acquire_user(None);
        assert!(matches!(script.run_step(acquire), Ok(Pending)));
        assert_eq!(script.calls(), 1);
        assert!(matches!(script.run_step(acquire), Ok(Silent)));
        let result = script.run_step(|sink| {
            let _ = sink.info(c"notice")?;
            Ok(())
        });
        assert_eq!(result, Err(Error::Pam(Status::CONV_ERR)));
    });
}

#[test]
fn run_step_returns_a_moved_value() {
    let token = String::from("token");
    let mut script = Script::new([Step::Info(Ok(MessageOutcome::Accepted))]);
    let result = script.run_step(move |sink| {
        assert_eq!(sink.info(c"notice"), Ok(MessageOutcome::Accepted));
        token
    });
    assert_eq!(result, "token");
    script.finish();
}

#[test]
fn run_step_checks_the_count_even_on_error() {
    assert_script_panic("missing operation in run_step", || {
        let _ = Script::new([]).run_step(|_| Err::<(), _>(Error::Pam(Status::CONV_ERR)));
    });
    assert_script_panic("extra operation in run_step", || {
        let mut script = Script::new([
            Step::Info(Ok(MessageOutcome::Pending)),
            Step::Info(Err(Error::Pam(Status::CONV_ERR))),
        ]);
        let _ = script.run_step(|sink| {
            assert_eq!(sink.info(c"notice")?, MessageOutcome::Pending);
            let _ = sink.info(c"notice")?;
            Ok::<_, Error>(())
        });
    });
}

#[test]
fn run_step_reports_the_first_missing_or_surplus_call_after_prior_progress() {
    let script = || Script::new((0..4).map(|_| Step::User(None, Ok(Pending)))).with_step_numbers();
    assert_script_panic("missing operation in run_step at step 2", || {
        let mut script = script();
        let _ = script.acquire_user(None).unwrap();
        script.run_step(|_| ());
    });
    assert_script_panic("extra operation in run_step at step 3", || {
        let mut script = script();
        let _ = script.acquire_user(None).unwrap();
        script.run_step(|source| {
            for _ in 0..3 {
                let _ = source.acquire_user(None).unwrap();
            }
        });
    });
    assert_script_panic("missing operation at step 2", || {
        let mut script = script();
        let _ = script.run_step(|source| source.acquire_user(None)).unwrap();
        script.finish();
    });
}

#[test]
fn run_step_preserves_immediate_panics() {
    assert_script_panic("policy panic", || {
        Script::new([]).run_step(|_| panic!("policy panic"));
    });
    assert_script_panic("unexpected operation", || {
        let _ = Script::new([Step::User(None, Ok(Pending))]).run_step(|sink| sink.info(c"other"));
    });
    assert_script_panic("extra operation", || {
        let _ = Script::new([]).run_step(|sink| sink.info(c"notice"));
    });
}

#[test]
fn inline_expectations_mix_text_checks_across_resumption() {
    let prompt = Some(c"Name: ");
    Script::from_expectations([
        Expectation::Step(Step::Info(Ok(MessageOutcome::Accepted))),
        Expectation::Step(Step::User(prompt, Ok(Name(c"probe".to_owned())))),
        Expectation::Info(c"\xff", Ok(MessageOutcome::Pending)),
        Expectation::Info(c"\xff", Ok(MessageOutcome::Accepted)),
        Expectation::Step(Step::Error(Ok(MessageOutcome::Silent))),
        Expectation::Error(c"", Err(Error::UnknownStatus(97))),
    ])
    .run(|script| {
        assert_eq!(script.info(c"progress"), Ok(MessageOutcome::Accepted));
        assert_eq!(decide(script, prompt, c"probe"), Status::PERM_DENIED);
        let notify = |sink: &mut Script| sink.info(c"\xff");
        assert_eq!(script.run_step(notify), Ok(MessageOutcome::Pending));
        assert_eq!(script.run_step(notify), Ok(MessageOutcome::Accepted));
        assert_eq!(script.error(c"warning"), Ok(MessageOutcome::Silent));
        assert_eq!(script.error(c""), Err(Error::UnknownStatus(97)));
    });
}

#[test]
fn inline_expectations_check_arguments_before_returning_results() {
    assert_script_panic("unexpected operation", || {
        let mut script =
            Script::from_expectations([Expectation::Info(c"\xff", Ok(MessageOutcome::Pending))]);
        let _ = script.info(c"\xfe");
    });
    assert_script_panic("unexpected operation", || {
        let mut script =
            Script::from_expectations([Expectation::Error(c"", Ok(MessageOutcome::Silent))]);
        let _ = script.error(c"other");
    });
    assert_script_panic("unexpected operation at step 2", || {
        let mut script = Script::from_expectations([
            Expectation::Step(Step::Info(Ok(MessageOutcome::Accepted))),
            Expectation::Error(c"expected", Err(Error::UnknownStatus(97))),
        ])
        .with_step_numbers();
        assert_eq!(script.info(c"progress"), Ok(MessageOutcome::Accepted));
        let _ = script.error(c"submitted");
    });
    assert_script_panic("unexpected operation", || {
        let mut script =
            Script::from_expectations([Expectation::Error(c"same", Ok(MessageOutcome::Accepted))]);
        let _ = script.info(c"same");
    });
    assert_script_panic("unexpected operation", || {
        let mut script =
            Script::from_expectations([Expectation::Step(Step::User(Some(c"Name: "), Ok(Silent)))]);
        let _ = script.acquire_user(None);
    });
}

#[test]
fn empty_expectations_require_no_calls() {
    Script::from_expectations([]).finish();
}

#[test]
fn assert_messages_accepts_empty_and_borrowed_batches() {
    use pamlume::Message::*;
    let bytes = c"\xff".to_owned();
    assert_messages(&[], &[]);
    assert_messages(
        &[Info(&bytes), Error(&bytes), EchoOn(&bytes), EchoOff(&bytes)],
        &[
            Info(c"\xff"),
            Error(c"\xff"),
            EchoOn(c"\xff"),
            EchoOff(c"\xff"),
        ],
    );
}

#[test]
fn assert_messages_reports_first_difference_without_contents() {
    use pamlume::Message::*;
    let expected = [Info(c"a"), Error(c"b"), EchoOn(c"\xff"), EchoOff(c"d")];
    let mut actual = expected;
    actual.swap(0, 1);
    assert_script_panic("wrong message count (expected 4, got 3)", || {
        assert_messages(&actual[..3], &expected)
    });
    assert_script_panic("unexpected style at message 1", || {
        assert_messages(&actual, &expected)
    });
    actual = expected;
    actual[1] = Info(c"b");
    assert_script_panic("unexpected style at message 2", || {
        assert_messages(&actual, &expected)
    });
    actual[1] = expected[1];
    actual[2] = EchoOn(c"\xfe");
    actual[3] = Error(c"e");
    assert_script_panic("unexpected text at message 3", || {
        assert_messages(&actual, &expected)
    });
}

#[test]
fn assert_messages_distinguishes_echo_modes_and_trailing_spaces() {
    use pamlume::Message::{EchoOff, EchoOn};
    let expected = [EchoOn(c"Sample label? "), EchoOff(c"Sample label? ")];
    let mut actual = expected;
    actual.swap(0, 1);
    assert_script_panic("unexpected style at message 1", || {
        assert_messages(&actual, &expected)
    });
    actual = expected;
    actual[1] = EchoOff(c"Sample label?");
    assert_script_panic("unexpected text at message 2", || {
        assert_messages(&actual, &expected)
    });
}

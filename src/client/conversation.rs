// SPDX-License-Identifier: MIT OR Apache-2.0

use super::{Cause, Conversation, Message, Reply, Step, Style};
use crate::{
    dispatch::guarded,
    native::{
        self, client::PAM_MAX_RESP_SIZE, MessageStyle, Response, PAM_MAX_MSG_SIZE, PAM_MAX_NUM_MSG,
    },
    Status,
};
use std::cell::{Cell, RefCell};
use std::ffi::{c_int, c_void, CStr};
use std::ptr::{self, NonNull};

fn clear(bytes: &mut [u8]) {
    for byte in bytes {
        // SAFETY: Exclusive access to each initialized byte.
        unsafe { ptr::write_volatile(byte, 0) }
    }
}

pub(super) struct Answers(pub(super) Vec<Vec<u8>>);

impl Drop for Answers {
    fn drop(&mut self) {
        for answer in &mut self.0 {
            clear(answer);
        }
    }
}

struct Request {
    batch: Vec<(Style, Vec<u8>)>,
    answers: Option<Answers>,
}
impl Drop for Request {
    fn drop(&mut self) {
        for (_, text) in &mut self.batch {
            clear(text);
        }
    }
}

// Recursive calls borrow only this shared state, never the active handler.
pub(super) struct State<C> {
    handler: RefCell<C>,
    request: Cell<Option<Request>>,
    // None refuses interaction both during teardown and while inside a callback.
    enabled: Cell<Option<Step>>,
    fault: Cell<Option<Cause>>,
}

impl<C: Conversation> State<C> {
    pub(super) fn new(handler: C) -> Self {
        Self {
            handler: RefCell::new(handler),
            request: Cell::new(None),
            enabled: Cell::new(None),
            fault: Cell::new(None),
        }
    }

    pub(super) fn into_handler(self) -> C {
        self.handler.into_inner()
    }

    pub(super) fn enable(&self, step: Step) {
        self.enabled.set(Some(step));
    }

    pub(super) fn supply(&self, answers: Answers) {
        if let Some(mut request) = self.request.take() {
            request.answers = Some(answers);
            self.request.set(Some(request));
        } else {
            self.fault.set(Some(Cause::Conversation));
        }
    }

    // Disable first, then reconcile the callback and application statuses.
    // A supplied but unconsumed response proves that replay never happened.
    pub(super) fn returned(&self, incomplete: bool) -> Option<Cause> {
        self.enabled.set(None);
        let fault = self.fault.take();
        let request = self.request.take();
        if fault.is_some() {
            return fault;
        }
        match request {
            Some(request) if incomplete && request.answers.is_none() => {
                self.request.set(Some(request));
                None
            }
            Some(_) => Some(Cause::Conversation),
            None if incomplete => Some(Cause::Native),
            None => None,
        }
    }

    pub(super) fn discard(&self) {
        self.enabled.set(None);
        self.request.set(None);
    }

    fn reject(&self, cause: Cause) {
        if self.fault.get().is_none() {
            self.fault.set(Some(cause));
        }
        self.enabled.set(None);
    }

    fn respond(&self, messages: &[Message<'_>], authentication: bool) -> Result<Batch, Status> {
        let answers = if let Some(mut request) = self.request.take() {
            let same = request
                .batch
                .iter()
                .map(|(style, text)| (*style, text.as_slice()))
                .eq(messages.iter().map(|m| (m.style, m.text)));
            if !same {
                return Err(Status::CONV_ERR);
            }
            request.answers.take().ok_or(Status::CONV_ERR)?
        } else {
            let mut handler = self
                .handler
                .try_borrow_mut()
                .map_err(|_| Status::CONV_ERR)?;
            match handler.respond(messages) {
                Reply::Answers(answers) => Answers(answers),
                Reply::Cancel => {
                    self.reject(Cause::Cancelled);
                    return Err(Status::CONV_ERR);
                }
                Reply::Pending if authentication && messages.iter().any(prompt) => {
                    let batch = messages
                        .iter()
                        .map(|m| (m.style, m.text.to_vec()))
                        .collect();
                    self.request.set(Some(Request {
                        batch,
                        answers: None,
                    }));
                    return Err(Status::CONV_AGAIN);
                }
                Reply::Pending => return Err(Status::CONV_ERR),
            }
        };
        if self.fault.get().is_some() {
            return Err(Status::CONV_ERR);
        }
        Batch::new(messages, &answers)
    }
}

pub(super) fn prompt(message: &Message<'_>) -> bool {
    matches!(message.style, Style::EchoOff | Style::EchoOn)
}

fn valid<T>(p: *const T) -> bool {
    !p.is_null() && p.is_aligned()
}

/// # Safety
/// Valid non-null aligned input points to a stable, initialized message.
/// Recognized text is readable in one allocation through the first NUL
/// (or the scan limit) and remains immutable for the borrow.
unsafe fn decode<'a>(input: *const native::Message) -> Option<Message<'a>> {
    if !valid(input) {
        return None;
    }
    // SAFETY: The caller guarantees the aligned structure is readable.
    let input = unsafe { &*input };
    let style = match input.style {
        native::PAM_PROMPT_ECHO_OFF => Style::EchoOff,
        native::PAM_PROMPT_ECHO_ON => Style::EchoOn,
        code if code == MessageStyle::Info as c_int => Style::Info,
        code if code == MessageStyle::Error as c_int => Style::Error,
        _ => return None,
    };
    let base = input.message.cast::<u8>();
    if base.is_null() {
        return None;
    }
    // A short string need not have an entire 512-byte allocation.
    for i in 0..PAM_MAX_MSG_SIZE {
        // SAFETY: Read one byte at a time, never past the first NUL.
        if unsafe { base.add(i).read() } == 0 {
            // SAFETY: Exactly these bytes were just inspected and remain live.
            let text = unsafe { std::slice::from_raw_parts(base, i) };
            return Some(Message { style, text });
        }
    }
    None
}

/// # Safety
/// Reject nulls, misalignment and out-of-range counts before access.
/// For valid shapes, data must point to the matching live State<C>, output
/// must be a disjoint writable slot and the vector must contain count
/// initialized pointers in one allocation. Each aligned non-null message
/// must satisfy decode's contract throughout this synchronous call.
pub(super) unsafe extern "C" fn callback<C: Conversation>(
    count: c_int,
    input: *mut *const native::Message,
    out: *mut *mut Response,
    data: *mut c_void,
) -> c_int {
    let Some(data) = NonNull::new(data.cast::<State<C>>()) else {
        return Status::CONV_ERR.code();
    };
    if !data.is_aligned() {
        return Status::CONV_ERR.code();
    }
    // SAFETY: The private descriptor keeps the aligned, initialized state
    // live and shared for the duration of this synchronous callback.
    let state = unsafe { data.as_ref() };
    let Some(step) = state.enabled.take() else {
        state.reject(Cause::Conversation);
        return Status::CONV_ERR.code();
    };
    let code = guarded(|| {
        let len = count as usize;
        if !(1..=PAM_MAX_NUM_MSG).contains(&len)
            || !valid(input)
            || !valid(out)
            || std::alloc::Layout::array::<*const native::Message>(len).is_err()
        {
            return Status::CONV_ERR;
        }
        // SAFETY: Count and extent checked. Native storage remains unchanged.
        let pointers = unsafe { std::slice::from_raw_parts(input, len) };
        let mut messages = [Message {
            style: Style::Info,
            text: &[],
        }; PAM_MAX_NUM_MSG];
        for (slot, &p) in messages.iter_mut().zip(pointers) {
            // SAFETY: The vector's entries meet decode's contract through return.
            let Some(message) = (unsafe { decode(p) }) else {
                return Status::CONV_ERR;
            };
            *slot = message;
        }
        let response = state.respond(&messages[..len], step == Step::Authenticate);
        if state.fault.get().is_some() {
            return Status::CONV_ERR;
        }
        let batch = match response {
            Ok(batch) => batch,
            Err(status) => return status,
        };
        let base = batch.base.as_ptr();
        std::mem::forget(batch);
        // SAFETY: All fallible work and disposal finished. Publish exactly once.
        unsafe { out.write(base) };
        Status::SUCCESS
    });
    if code == Status::SUCCESS.code() {
        state.enable(step);
    } else if code != Status::CONV_AGAIN.code() {
        state.reject(Cause::Conversation);
        if code != Status::BUF_ERR.code() {
            return Status::CONV_ERR.code();
        }
    }
    code
}

#[cfg(not(test))]
fn allocate(size: usize) -> Result<NonNull<u8>, Status> {
    unsafe extern "C" {
        fn malloc(size: usize) -> *mut c_void;
    }
    // SAFETY: Nonzero checked extent, uniquely owned until free or transfer.
    NonNull::new(unsafe { malloc(size) }.cast()).ok_or(Status::BUF_ERR)
}

#[cfg(test)]
fn allocate(size: usize) -> Result<NonNull<u8>, Status> {
    if tests::FAIL_AT.get() == 0 {
        return Err(Status::BUF_ERR);
    }
    assert_ne!(tests::PANIC_AT.get(), 0, "synthetic conversion");
    tests::FAIL_AT.set(tests::FAIL_AT.get() - 1);
    tests::PANIC_AT.set(tests::PANIC_AT.get() - 1);
    Ok(native::probe::tracked(size))
}

// One array owns each non-null string from initialization until transfer.
struct Batch {
    base: NonNull<Response>,
    len: usize,
}

impl Batch {
    fn new(messages: &[Message<'_>], answers: &Answers) -> Result<Self, Status> {
        let len = messages.len();
        if messages.iter().filter(|m| prompt(m)).count() != answers.0.len()
            || answers
                .0
                .iter()
                .any(|a| a.len() >= PAM_MAX_RESP_SIZE || a.contains(&0))
        {
            return Err(Status::CONV_ERR);
        }
        let layout = std::alloc::Layout::array::<Response>(len).map_err(|_| Status::BUF_ERR)?;
        let base = allocate(layout.size())?.cast::<Response>();
        // SAFETY: malloc aligns the entire array. Zero initializes each code
        // and null pointer as well as the padding, before any string allocation.
        unsafe { base.as_ptr().write_bytes(0, len) };
        let batch = Self { base, len };
        let prompts = messages.iter().enumerate().filter(|(_, m)| prompt(m));
        for ((i, _), answer) in prompts.zip(&answers.0) {
            let text = allocate(answer.len() + 1)?.as_ptr();
            // SAFETY: Each fresh allocation covers the bytes plus terminator.
            // The unique in-bounds slot takes ownership before the next allocation.
            unsafe {
                text.copy_from_nonoverlapping(answer.as_ptr(), answer.len());
                text.add(answer.len()).write(0);
                (*base.as_ptr().add(i)).response = text.cast();
            }
        }
        Ok(batch)
    }
}

impl Drop for Batch {
    fn drop(&mut self) {
        // SAFETY: Only the unpublished guard accesses these initialized slots.
        let slots = unsafe { std::slice::from_raw_parts(self.base.as_ptr(), self.len) };
        for slot in slots {
            if let Some(text) = NonNull::new(slot.response) {
                // SAFETY: An initialized slot uniquely owns one terminated
                // string of at most 512 bytes. End the read before wiping.
                unsafe {
                    let len = CStr::from_ptr(text.as_ptr()).to_bytes().len();
                    clear(std::slice::from_raw_parts_mut(text.cast().as_ptr(), len));
                    native::release(text);
                }
            }
        }
        // SAFETY: Slots are no longer borrowed and all padding was initialized.
        unsafe {
            clear(std::slice::from_raw_parts_mut(
                self.base.cast().as_ptr(),
                self.len * size_of::<Response>(),
            ));
            native::release(self.base);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::native::probe;
    use std::ffi::CString;

    thread_local! {
        pub(super) static FAIL_AT: Cell<usize> = const { Cell::new(usize::MAX) };
        pub(super) static PANIC_AT: Cell<usize> = const { Cell::new(usize::MAX) };
    }

    struct Handler(Option<Reply>);
    impl Conversation for Handler {
        fn respond(&mut self, messages: &[Message<'_>]) -> Reply {
            if messages.len() == 4 {
                assert!(
                    messages[0].style == Style::Info
                        && messages[1].style == Style::EchoOff
                        && messages[2].style == Style::Error
                        && messages[3].style == Style::EchoOn
                );
                assert!(messages[2].text == [0xff]);
            }
            self.0.take().unwrap()
        }
    }
    fn mixed() -> [native::Message; 4] {
        [4, 1, 3, 2].map(|style| native::Message {
            style,
            message: c"\xff".as_ptr(),
        })
    }
    fn valid() -> Reply {
        Reply::Answers(vec![vec![], vec![0xff; 511]])
    }

    fn placeholder() -> Response {
        Response {
            response: ptr::null_mut(),
            code: -1,
        }
    }

    fn invoke<C: Conversation>(
        state: &State<C>,
        input: &[native::Message],
        expected: Status,
    ) -> *mut native::Response {
        let mut vector: Vec<_> = input.iter().map(ptr::from_ref).collect();
        let mut storage = placeholder();
        let sentinel = ptr::from_mut(&mut storage);
        let mut out = sentinel;
        // SAFETY: All pointers refer to synchronous, stable, disjoint test
        // storage. The descriptor accesses state only through shared borrows.
        let result = unsafe {
            callback::<C>(
                input.len() as i32,
                vector.as_mut_ptr(),
                &mut out,
                ptr::from_ref(state).cast_mut().cast(),
            )
        };
        assert_eq!(result, expected.code());
        if expected == Status::SUCCESS {
            assert!(!out.is_null() && out != sentinel);
            out
        } else {
            assert_eq!(out, sentinel);
            ptr::null_mut()
        }
    }
    fn run(input: &[native::Message], reply: Reply, status: Status) -> *mut native::Response {
        let state = State::new(Handler(Some(reply)));
        state.enable(Step::Authenticate);
        invoke(&state, input, status)
    }
    #[test]
    fn failed_allocations_and_conversion_unwind_release_everything() {
        for n in 0..3 {
            FAIL_AT.set(n);
            run(
                &mixed(),
                Reply::Answers(vec![vec![0xff; 511], vec![]]),
                Status::BUF_ERR,
            );
            if n > 0 {
                assert_eq!(probe::finish(), (n, n));
            }
        }
        FAIL_AT.set(usize::MAX);
        PANIC_AT.set(2);
        run(
            &mixed(),
            Reply::Answers(vec![vec![0xff; 511], vec![]]),
            Status::CONV_ERR,
        );
        assert_eq!(probe::finish(), (2, 2));
    }
    #[test]
    fn mixed_transfer_and_maximum_count() {
        let out = run(&mixed(), valid(), Status::SUCCESS);
        assert_eq!(probe::counts(), (0, 0));
        // SAFETY: Success transferred four initialized slots and their strings.
        unsafe {
            for i in 0..4 {
                let slot = &*out.add(i);
                assert_eq!(slot.code, 0);
                if i % 2 == 0 {
                    assert!(slot.response.is_null());
                } else {
                    let base = NonNull::new(slot.response).unwrap();
                    let answer = std::ffi::CStr::from_ptr(base.as_ptr());
                    assert!(answer.to_bytes() == vec![0xff; if i == 1 { 0 } else { 511 }]);
                    native::release(base);
                }
            }
            native::release(NonNull::new(out).unwrap());
        }
        assert_eq!(probe::finish().0, 3);
        let text = CString::new(vec![0xff; 511]).unwrap();
        let input = std::array::from_fn::<_, 32, _>(|_| native::Message {
            style: 4,
            message: text.as_ptr(),
        });
        let out = run(&input, Reply::Answers(Vec::new()), Status::SUCCESS);
        // SAFETY: All 32 display-only slots form a single transferred allocation.
        unsafe { native::release(NonNull::new(out).unwrap()) }
        assert_eq!(probe::finish().0, 1);
    }

    #[test]
    fn invalid_messages_and_answers() {
        let text = CString::new(vec![1; 512]).unwrap();
        for (len, style, message) in [
            (0, 4, c"x".as_ptr()),
            (33, 4, c"x".as_ptr()),
            (1, 4, ptr::null()),
            (1, 4, text.as_ptr()),
            (1, 7, c"x".as_ptr()),
            (1, 99, c"x".as_ptr()),
        ] {
            let input: Vec<_> = (0..len)
                .map(|_| native::Message { style, message })
                .collect();
            let state = State::new(Handler(Some(Reply::Answers(vec![]))));
            state.enable(Step::Authenticate);
            invoke(&state, &input, Status::CONV_ERR);
            assert!(state.handler.borrow().0.is_some());
        }
        for answers in [
            vec![],
            vec![vec![], vec![0]],
            vec![vec![1; 512], vec![]],
            vec![vec![]; 3],
        ] {
            run(&mixed(), Reply::Answers(answers), Status::CONV_ERR);
        }
    }

    #[test]
    fn malformed_slots_do_not_call_handler_or_touch_output() {
        let message = native::Message {
            style: 2,
            message: c"probe".as_ptr(),
        };
        let mut vector = [ptr::from_ref(&message); 2];
        let input = vector.as_mut_ptr();
        let mut storage = placeholder();
        let sentinel = ptr::from_mut(&mut storage);
        let mut slots = [sentinel; 2];
        let out = slots.as_mut_ptr();
        let state = State::new(Handler(Some(Reply::Cancel)));
        let data = ptr::from_ref(&state).cast_mut().cast::<c_void>();
        let mut null_entry = ptr::null();
        let mut unaligned_entry = ptr::from_ref(&message).wrapping_byte_add(1);
        for (count, vector, result, context) in [
            (-1, input, out, data),
            (1, ptr::null_mut(), out, data),
            (1, input.wrapping_byte_add(1), out, data),
            (1, &mut null_entry, out, data),
            (1, &mut unaligned_entry, out, data),
            (1, input, ptr::null_mut(), data),
            (1, input, out.wrapping_byte_add(1), data),
            (1, input, out, ptr::null_mut()),
            (1, input, out, data.wrapping_byte_add(1)),
        ] {
            state.enable(Step::Authenticate);
            // SAFETY: Aligned non-null arguments are live and disjoint.
            // The callback explicitly rejects the other shapes before access.
            let code = unsafe { callback::<Handler>(count, vector, result, context) };
            assert_eq!(code, Status::CONV_ERR.code());
            assert_eq!(slots, [sentinel; 2]);
            assert!(state.handler.borrow().0.is_some());
            let fault = state.returned(false);
            assert_eq!(fault, (context == data).then_some(Cause::Conversation));
        }
    }

    #[test]
    fn replay_requires_exact_order_styles_and_count() {
        for (index, style, len) in [(0, 3, 4), (1, 2, 4), (3, 2, 3)] {
            let state = State::new(Handler(Some(Reply::Pending)));
            state.enable(Step::Authenticate);
            invoke(&state, &mixed(), Status::CONV_AGAIN);
            assert_eq!(state.returned(true), None);
            state.supply(Answers(vec![vec![], vec![]]));
            state.enable(Step::Authenticate);
            let mut replay = mixed();
            replay[index].style = style;
            invoke(&state, &replay[..len], Status::CONV_ERR);
            assert_eq!(state.returned(false), Some(Cause::Conversation));
        }
    }

    #[test]
    fn replay_rejects_extra_display_message_with_unchanged_prompt_count() {
        let state = State::new(Handler(Some(Reply::Pending)));
        state.enable(Step::Authenticate);
        invoke(&state, &mixed(), Status::CONV_AGAIN);
        assert_eq!(state.returned(true), None);
        state.supply(Answers(vec![vec![1], vec![2]]));
        state.enable(Step::Authenticate);
        let mut replay = Vec::from(mixed());
        replay.push(native::Message {
            style: MessageStyle::Info as c_int,
            message: c"notice".as_ptr(),
        });
        invoke(&state, &replay, Status::CONV_ERR);
        assert_eq!(state.returned(false), Some(Cause::Conversation));
    }

    #[test]
    fn replay_rejects_reordered_prompts_with_identical_styles() {
        let mut prompts = [c"first", c"second"].map(|text| native::Message {
            style: native::PAM_PROMPT_ECHO_ON,
            message: text.as_ptr(),
        });
        let state = State::new(Handler(Some(Reply::Pending)));
        state.enable(Step::Authenticate);
        invoke(&state, &prompts, Status::CONV_AGAIN);
        assert_eq!(state.returned(true), None);

        state.supply(Answers(vec![vec![1], vec![2]]));
        state.handler.borrow_mut().0 = Some(Reply::Cancel);
        state.enable(Step::Authenticate);
        prompts.swap(0, 1);
        invoke(&state, &prompts, Status::CONV_ERR);
        assert_eq!(state.fault.get(), Some(Cause::Conversation));
        assert!(state.handler.borrow().0.is_some());
    }

    #[test]
    fn recursive_or_panicking_handler_cannot_publish() {
        struct Bomb;
        impl Drop for Bomb {
            fn drop(&mut self) {
                panic!("payload");
            }
        }
        struct Recursive(Cell<*const State<Self>>);
        impl Conversation for Recursive {
            fn respond(&mut self, _: &[Message<'_>]) -> Reply {
                // SAFETY: The optional pointer is set just before entry and
                // the outer state stays live through nested shared access.
                if let Some(state) = unsafe { self.0.get().as_ref() } {
                    invoke(state, &mixed(), Status::CONV_ERR);
                    valid()
                } else {
                    std::panic::panic_any(Bomb)
                }
            }
        }
        for recurse in [false, true] {
            let state = State::new(Recursive(Cell::new(ptr::null())));
            if recurse {
                state.handler.borrow().0.set(ptr::from_ref(&state));
            }
            state.enable(Step::Authenticate);
            invoke(&state, &mixed(), Status::CONV_ERR);
            assert_eq!(state.fault.get(), Some(Cause::Conversation));
            invoke(&state, &mixed(), Status::CONV_ERR);
        }
    }
}

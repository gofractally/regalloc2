/*
 * Released under the terms of the Apache 2.0 license with LLVM
 * exception. See `LICENSE` for details.
 */

//! Deterministic cancellation, for tests.
//!
//! A real cancellation comes from another thread at an arbitrary moment. To
//! test every place the allocator can be abandoned, a test instead arms a
//! per-thread countdown: the allocator's N-th look at its cancellation flag
//! on this thread, and every later one, reports "cancelled".

use core::cell::Cell;
use std::thread_local;

thread_local! {
    static COUNTDOWN: Cell<u64> = const { Cell::new(u64::MAX) };
}

/// Makes the `n`-th (zero-based) cancellation check on this thread, and all
/// after it, report cancellation; `None` disarms.
pub fn set_countdown(n: Option<u64>) {
    COUNTDOWN.with(|c| c.set(n.unwrap_or(u64::MAX)));
}

pub(crate) fn countdown_expired() -> bool {
    COUNTDOWN.with(|c| match c.get() {
        u64::MAX => false,
        0 => true,
        n => {
            c.set(n - 1);
            false
        }
    })
}

//! Fuzz the `ion` register allocator.

use crate::{checker, fuzzing::func, ion};
use arbitrary::{Arbitrary, Result, Unstructured};
use core::cell::RefCell;
use core::sync::atomic::AtomicBool;
use std::thread_local;

/// `ion`-specific options for generating functions.
const OPTIONS: func::Options = func::Options {
    reused_inputs: true,
    fixed_regs: true,
    fixed_nonallocatable: true,
    clobbers: true,
    fixed_def_clobbers: true,
    reftypes: true,
    callsite_ish_constraints: true,
    cold_blocks: true,
    ..func::Options::DEFAULT
};

/// A convenience wrapper to generate a [`func::Func`] with `ion`-specific
/// options enabled.
#[derive(Clone, Debug)]
pub struct TestCase {
    func: func::Func,
    annotate: bool,
    check_ssa: bool,
}

impl Arbitrary<'_> for TestCase {
    fn arbitrary(u: &mut Unstructured) -> Result<TestCase> {
        let func = func::Func::arbitrary_with_options(u, &OPTIONS)?;
        let annotate = bool::arbitrary(u)?;
        let check_ssa = bool::arbitrary(u)?;
        Ok(TestCase {
            func,
            annotate,
            check_ssa,
        })
    }
}

static NEVER: AtomicBool = AtomicBool::new(false);

/// Test a single function with the `ion` allocator.
///
/// This also:
/// - optionally creates annotations
/// - optionally verifies the incoming SSA
/// - runs the [`checker`].
pub fn check(t: TestCase) {
    let TestCase {
        func,
        annotate,
        check_ssa,
    } = &t;
    log::trace!("func:\n{func:?}");

    let env = func::machine_env();
    thread_local! {
        // We test that ctx is cleared properly between runs.
        static CTX: RefCell<ion::Ctx> = RefCell::default();
    }

    CTX.with(|ctx| {
        let mut ctx = ctx.borrow_mut();
        let result = ion::run(func, &env, &mut ctx, *annotate, *check_ssa, &NEVER);
        if let Some(expected) = func.expected_fail() {
            // The oracle currently returns only the payload-free TooManyLiveRegs variant.
            assert!(
                matches!(&result, Err(actual) if core::mem::discriminant(actual) == core::mem::discriminant(&expected)),
                "expected {:?}, got {:?}",
                expected,
                result
            );
        } else {
            result.expect("regalloc did not succeed");
            let mut checker = checker::Checker::new(func, &env);
            checker.prepare(&ctx.output);
            checker.run().expect("checker failed");
        }
    });
}

#[test]
fn smoke() {
    arbtest::arbtest(|u| {
        let test_case = TestCase::arbitrary(u)?;
        check(test_case);
        Ok(())
    })
    .budget_ms(1_000);
}

/// Abandons the allocation of one function at each place the allocator
/// looks at its cancellation flag (all of the first 64, then a spread of the
/// rest), and checks that it reports `Cancelled`, and that the same context
/// then allocates the function as if nothing had happened.
pub fn check_cancel(t: TestCase) {
    use crate::fuzzing::cancel::set_countdown;
    use crate::RegAllocError;

    let TestCase {
        func,
        annotate,
        check_ssa,
    } = &t;
    if func.expected_fail().is_some() {
        return;
    }
    let env = func::machine_env();

    let mut fresh = ion::Ctx::default();
    ion::run(func, &env, &mut fresh, *annotate, *check_ssa, &NEVER)
        .expect("regalloc did not succeed");
    let expected = std::format!("{:?}", fresh.output);

    let mut ctx = ion::Ctx::default();
    let mut n = 0u64;
    loop {
        set_countdown(Some(n));
        let result = ion::run(func, &env, &mut ctx, *annotate, *check_ssa, &NEVER);
        set_countdown(None);
        let cancelled = match result {
            Ok(()) => false,
            Err(RegAllocError::Cancelled) => true,
            Err(e) => panic!("unexpected error {:?} with cancellation at check {}", e, n),
        };
        if cancelled {
            // The same context must still work.
            ion::run(func, &env, &mut ctx, *annotate, *check_ssa, &NEVER)
                .expect("regalloc did not succeed after a cancelled run");
        }
        assert_eq!(
            expected,
            std::format!("{:?}", ctx.output),
            "output differs after cancellation at check {}",
            n
        );
        if !cancelled {
            // The countdown outlived the run: every check site was passed.
            break;
        }
        n = if n < 64 { n + 1 } else { n + n / 3 };
    }

    // A flag that is already set stops the run before it starts.
    let set = AtomicBool::new(true);
    assert!(matches!(
        ion::run(func, &env, &mut ctx, *annotate, *check_ssa, &set),
        Err(RegAllocError::Cancelled)
    ));
}

#[test]
fn cancel_smoke() {
    arbtest::arbtest(|u| {
        let test_case = TestCase::arbitrary(u)?;
        check_cancel(test_case);
        Ok(())
    })
    .budget_ms(1_000);
}

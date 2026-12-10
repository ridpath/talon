// Unit testing framework.
//
// A small Rust-level test runner for the Talon codebase: register named test
// closures, run them, and collect the results. Assertions return
// `Result<(), String>` so a failing check carries a message into the report
// instead of panicking the runner.

use std::fmt::Debug;

/// One registered test: a name and the closure that exercises it.
struct TestCase {
    name: String,
    run: Box<dyn Fn() -> Result<(), String> + Send + Sync>,
}

/// A single failing test, with the reason it failed.
#[derive(Debug, Clone)]
pub struct TestFailure {
    pub name: String,
    pub error: String,
}

/// The outcome of a [`TestFramework::run`].
#[derive(Debug, Clone, Default)]
pub struct TestReport {
    pub passed: usize,
    pub failed: usize,
    pub failures: Vec<TestFailure>,
}

impl TestReport {
    /// True when every registered test passed.
    pub fn is_green(&self) -> bool {
        self.failed == 0
    }
}

/// A unit testing framework.
///
/// Tests are registered with [`TestFramework::test`] and executed in
/// registration order by [`TestFramework::run`]. A test fails when its closure
/// returns `Err`; the error string is recorded, not lost.
#[derive(Default)]
pub struct TestFramework {
    tests: Vec<TestCase>,
}

impl TestFramework {
    pub fn new() -> Self {
        Self::default()
    }

    /// Register a test. Returns `self` so registrations can be chained.
    pub fn test<F>(&mut self, name: impl Into<String>, run: F) -> &mut Self
    where
        F: Fn() -> Result<(), String> + Send + Sync + 'static,
    {
        self.tests.push(TestCase {
            name: name.into(),
            run: Box::new(run),
        });
        self
    }

    /// How many tests are registered.
    pub fn len(&self) -> usize {
        self.tests.len()
    }

    /// Whether no tests are registered.
    pub fn is_empty(&self) -> bool {
        self.tests.is_empty()
    }

    /// Run every registered test and collect the results.
    pub fn run(&self) -> TestReport {
        let mut report = TestReport::default();
        for case in &self.tests {
            match (case.run)() {
                Ok(()) => report.passed += 1,
                Err(error) => {
                    report.failed += 1;
                    report.failures.push(TestFailure {
                        name: case.name.clone(),
                        error,
                    });
                }
            }
        }
        report
    }
}

/// Assert that `actual` equals `expected`.
pub fn assert_eq<T>(actual: T, expected: T) -> Result<(), String>
where
    T: PartialEq + Debug,
{
    if actual == expected {
        Ok(())
    } else {
        Err(format!("assert_eq failed: {:?} != {:?}", actual, expected))
    }
}

/// Assert that a condition holds.
pub fn assert_true(condition: bool, message: impl Into<String>) -> Result<(), String> {
    if condition {
        Ok(())
    } else {
        Err(format!("assert_true failed: {}", message.into()))
    }
}

/// Assert that `haystack` contains `needle`.
pub fn assert_contains(haystack: &str, needle: &str) -> Result<(), String> {
    if haystack.contains(needle) {
        Ok(())
    } else {
        Err(format!(
            "assert_contains failed: {:?} does not contain {:?}",
            haystack, needle
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_passing_test_is_counted() {
        let mut fw = TestFramework::new();
        fw.test("passes", || Ok(()));
        let report = fw.run();
        assert_eq!(report.passed, 1);
        assert_eq!(report.failed, 0);
        assert!(report.is_green());
    }

    #[test]
    fn a_failing_test_is_recorded_with_its_message() {
        let mut fw = TestFramework::new();
        fw.test("fails", || Err("boom".to_string()));
        let report = fw.run();
        assert_eq!(report.passed, 0);
        assert_eq!(report.failed, 1);
        assert!(!report.is_green());
        assert_eq!(report.failures[0].name, "fails");
        assert_eq!(report.failures[0].error, "boom");
    }

    #[test]
    fn tests_run_in_registration_order_and_keep_going() {
        let mut fw = TestFramework::new();
        fw.test("a", || Ok(()));
        fw.test("b", || Err("second fails".to_string()));
        fw.test("c", || Ok(()));
        let report = fw.run();
        assert_eq!(report.passed, 2);
        assert_eq!(report.failed, 1);
        assert_eq!(report.failures[0].name, "b");
    }

    #[test]
    fn assertions_report_values_not_just_failure() {
        assert_eq!(assert_eq(1, 2).unwrap_err(), "assert_eq failed: 1 != 2");
        assert!(assert_true(false, "no").unwrap_err().contains("no"));
        assert!(assert_contains("abc", "z").unwrap_err().contains("does not contain"));
    }
}

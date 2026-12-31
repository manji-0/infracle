//! When to give up a calculation: a deadline, or a flag another thread raises. The bounds
//! (`Bounds`, `Config`) count nodes and states, not time, so they do not bound how long a check
//! runs (docs/lsp.md). The CLI never stops; the language server stops at its deadline, on a
//! cancel, and when the model changes.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Instant;

#[derive(Clone, Debug, Default)]
pub struct Stop {
    deadline: Option<Instant>,
    flag: Option<Arc<AtomicBool>>,
    /// How many checks hold yet, for a test that must not read the clock.
    #[cfg(test)]
    left: Option<Arc<std::sync::atomic::AtomicUsize>>,
}

/// A calculation was given up. Its check is not decided.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Stopped;

impl Stop {
    /// Never stops.
    pub fn never() -> Self {
        Stop::default()
    }

    /// Stops at `deadline`, if any, or once `flag` is raised.
    pub fn new(deadline: Option<Instant>, flag: Arc<AtomicBool>) -> Self {
        Stop {
            deadline,
            flag: Some(flag),
            #[cfg(test)]
            left: None,
        }
    }

    /// Stops at the check after `checks` of them.
    #[cfg(test)]
    pub fn after(checks: usize) -> Self {
        Stop {
            left: Some(Arc::new(checks.into())),
            ..Stop::default()
        }
    }

    /// Whether this is [`Stop::never`]: no deadline and no flag, so [`Stop::check`] always holds.
    pub fn is_never(&self) -> bool {
        self.deadline.is_none() && self.flag.is_none()
    }

    pub fn check(&self) -> Result<(), Stopped> {
        #[cfg(test)]
        if let Some(left) = &self.left {
            let less = |n: usize| n.checked_sub(1);
            let had = left.try_update(Ordering::Relaxed, Ordering::Relaxed, less);
            return had.map(|_| ()).map_err(|_| Stopped);
        }
        let raised = self
            .flag
            .as_ref()
            .is_some_and(|f| f.load(Ordering::Relaxed));
        let late = self.deadline.is_some_and(|d| Instant::now() >= d);
        if raised || late {
            Err(Stopped)
        } else {
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn a_stop_holds_until_its_flag_or_its_deadline() {
        assert_eq!(Stop::never().check(), Ok(()));
        assert!(Stop::never().is_never());
        let flag = Arc::new(AtomicBool::new(false));
        let stop = Stop::new(None, Arc::clone(&flag));
        assert!(!stop.is_never());
        assert_eq!(stop.check(), Ok(()));
        flag.store(true, Ordering::Relaxed);
        assert_eq!(stop.check(), Err(Stopped));
        let past = Instant::now() - Duration::from_millis(1);
        let late = Stop::new(Some(past), Arc::new(AtomicBool::new(false)));
        assert_eq!(late.check(), Err(Stopped));
    }
}

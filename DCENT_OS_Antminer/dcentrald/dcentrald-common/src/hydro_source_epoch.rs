// SPDX-License-Identifier: GPL-3.0-only
//! Process-local publication lifetime for a cooling source.
//!
//! These types can invalidate a software evaluation. They carry no measured
//! value, physical identity, gate reset, hardware control or work permission.
//! Only the actual evaluator retains the epoch; its source receives a weak,
//! deny-only revoker. A binding and copied revision never retain that owner.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Weak};

/// Unique lifetime of one evaluator's source binding. It cannot be cloned.
/// A machine-word counter avoids introducing a 64-bit-atomic requirement in
/// common code on 32-bit platforms; exhaustion still permanently refuses.
#[derive(Debug)]
pub struct CoolingSourceEpoch {
    revision: Arc<AtomicUsize>,
    alive: Arc<()>,
}

/// Read-only identity against which an evaluator's copied revision is checked.
#[derive(Clone, Debug)]
pub struct CoolingSourceBinding {
    revision: Weak<AtomicUsize>,
    alive: Weak<()>,
}

/// A copied software revision; it contains no sensor value or permission.
#[derive(Clone, Debug)]
pub struct CoolingSourceRevision {
    binding: CoolingSourceBinding,
    revision: usize,
}

/// Creator-issued source handle. Every operation either denies or observes.
#[derive(Clone, Debug)]
pub struct CoolingSourceRevoker {
    revision: Weak<AtomicUsize>,
    alive: Weak<()>,
}

fn invalidate(revision: &AtomicUsize) {
    // Saturation is permanent refusal, never reuse of an ancient revision.
    let _ = revision.fetch_update(Ordering::AcqRel, Ordering::Acquire, |value| {
        Some(value.saturating_add(1))
    });
}

impl CoolingSourceEpoch {
    /// Create a new evaluator-local lifetime, unrelated to any other source.
    pub fn new() -> Self {
        Self {
            revision: Arc::new(AtomicUsize::new(0)),
            alive: Arc::new(()),
        }
    }

    /// Borrow this exact identity without retaining the evaluator's lifetime.
    pub fn binding(&self) -> CoolingSourceBinding {
        CoolingSourceBinding {
            revision: Arc::downgrade(&self.revision),
            alive: Arc::downgrade(&self.alive),
        }
    }

    /// Capture before acquisition, so a revoke during copying cannot be blessed
    /// by reading a newer revision at the end of the same evaluation.
    pub fn snapshot(&self) -> CoolingSourceRevision {
        CoolingSourceRevision {
            binding: self.binding(),
            revision: self.revision.load(Ordering::Acquire),
        }
    }

    /// Give the producer a handle that can only invalidate this evaluator.
    pub fn revoker(&self) -> CoolingSourceRevoker {
        CoolingSourceRevoker {
            revision: Arc::downgrade(&self.revision),
            alive: Arc::downgrade(&self.alive),
        }
    }

    /// Invalidate evaluations on an evaluator lifecycle change.
    pub fn invalidate(&self) {
        invalidate(&self.revision);
    }
}

impl Default for CoolingSourceEpoch {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for CoolingSourceEpoch {
    fn drop(&mut self) {
        self.invalidate();
    }
}

impl CoolingSourceBinding {
    /// Validate at a decision's revision load. A later invalidation cannot
    /// validate another decision; the owner's independent fuse/STOP still run.
    pub fn validates(&self, observation: &CoolingSourceRevision) -> bool {
        if !Weak::ptr_eq(&self.revision, &observation.binding.revision)
            || !Weak::ptr_eq(&self.alive, &observation.binding.alive)
            || observation.revision == usize::MAX
        {
            return false;
        }
        let Some(_owner) = self.alive.upgrade() else {
            return false;
        };
        let Some(revision) = self.revision.upgrade() else {
            return false;
        };
        revision.load(Ordering::Acquire) == observation.revision
    }
}

impl CoolingSourceRevoker {
    /// Invalidate the actual creator if it still exists. Never rearm or reset.
    /// The return value only lets a producer prune dead subscriptions.
    pub fn revoke(&self) -> bool {
        let Some(_owner) = self.alive.upgrade() else {
            return false;
        };
        let Some(revision) = self.revision.upgrade() else {
            return false;
        };
        invalidate(&revision);
        true
    }

    /// Observe whether this handle still has its actual creator.
    pub fn is_live(&self) -> bool {
        self.alive.strong_count() != 0
    }

    /// Deduplicate subscriptions by actual private identity, never text.
    pub fn same_source(&self, other: &Self) -> bool {
        Weak::ptr_eq(&self.revision, &other.revision) && Weak::ptr_eq(&self.alive, &other.alive)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn actual_creator_revokes_copied_revision_and_a_new_snapshot_is_distinct() {
        let owner = CoolingSourceEpoch::new();
        let binding = owner.binding();
        let first = owner.snapshot();
        assert!(binding.validates(&first));
        assert!(owner.revoker().revoke());
        assert!(!binding.validates(&first));
        assert!(binding.validates(&owner.snapshot()));
        assert!(!binding.validates(&first));
    }

    #[test]
    fn equal_counter_values_never_make_foreign_sources_equivalent() {
        let owner = CoolingSourceEpoch::new();
        let foreign = CoolingSourceEpoch::new();
        let first = owner.snapshot();
        assert!(!foreign.binding().validates(&first));
        assert!(!owner.revoker().same_source(&foreign.revoker()));
        assert!(foreign.revoker().revoke());
        assert!(owner.binding().validates(&first));
    }

    #[test]
    fn copied_binding_revision_and_revoker_do_not_retain_a_dropped_creator() {
        let owner = CoolingSourceEpoch::new();
        let binding = owner.binding();
        let first = owner.snapshot();
        let revoker = owner.revoker();
        assert!(revoker.is_live());
        drop(owner);
        assert!(!binding.validates(&first));
        assert!(!revoker.is_live());
        assert!(!revoker.revoke());
    }

    #[test]
    fn exhausted_revision_permanently_refuses_and_cannot_wrap() {
        let owner = CoolingSourceEpoch::new();
        owner.revision.store(usize::MAX - 1, Ordering::Release);
        let first = owner.snapshot();
        assert!(owner.binding().validates(&first));
        assert!(owner.revoker().revoke());
        assert!(!owner.binding().validates(&first));
        assert!(!owner.binding().validates(&owner.snapshot()));
        owner.invalidate();
        assert_eq!(owner.revision.load(Ordering::Acquire), usize::MAX);
        assert!(!owner.binding().validates(&owner.snapshot()));
    }

    #[test]
    fn producer_thread_revocation_is_visible_before_a_later_decision() {
        let owner = CoolingSourceEpoch::new();
        let first = owner.snapshot();
        let revoker = owner.revoker();
        assert!(std::thread::spawn(move || revoker.revoke()).join().unwrap());
        assert!(!owner.binding().validates(&first));
    }
}

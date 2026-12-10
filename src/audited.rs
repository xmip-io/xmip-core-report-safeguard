//! What Xmip records of what happens, and how long it is kept.

use report::kept::{NO_RETENTION_SAID, RETENTION_OUTSIDE, audit_storage};
use report::{Action, Finding, Installation, Requirement};

/// What happens logged: the audit every Xmip program keeps, each record
/// chained to the one before it. Evidence, resting on where the node keeps
/// its audit.
pub struct Audited {
    /// What the regulation asks, in its own few words: unique within it.
    pub name: &'static str,
    /// Where the regulation says it.
    pub citation: &'static str,
}

impl Requirement for Audited {
    fn name(&self) -> &'static str {
        self.name
    }

    fn citation(&self) -> &'static str {
        self.citation
    }

    fn probe(&self, installation: &dyn Installation) -> Finding {
        Finding::evidence(
            "Every Xmip program records what it does, every command with the identity that gave \
             it, and every failure, through xmip-core-audit; each record carries the digest of \
             the one before it in its writer's chain, so a record deleted, changed or reordered \
             is found (ADR-0062, ADR-0070).",
            audit_storage(installation),
        )
    }
}

/// Something kept for as long as a regulation says: a node reads no
/// retention window (open problem 463), so always a gap, which the
/// retention schedule and the archive close.
pub struct Retained {
    /// What is kept, in a few words: unique within its regulation.
    pub name: &'static str,
    /// Where the regulation says it.
    pub citation: &'static str,
    /// What the regulation asks kept, and for how long, in a sentence.
    pub asks: &'static str,
    /// What the organization keeps outside Xmip, in a sentence.
    pub keep: &'static str,
}

impl Requirement for Retained {
    fn name(&self) -> &'static str {
        self.name
    }

    fn citation(&self) -> &'static str {
        self.citation
    }

    fn probe(&self, _: &dyn Installation) -> Finding {
        Finding::gap(
            format!("{} {NO_RETENTION_SAID}", self.asks),
            Vec::new(),
            vec![
                Action::outside(RETENTION_OUTSIDE),
                Action::outside(self.keep),
            ],
        )
    }
}

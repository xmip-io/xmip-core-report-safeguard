//! What Xmip records of what happens, and how long it is kept.

use std::time::Duration;

use report::kept::{audit_kept, audit_kept_for, audit_storage, set_window};
use report::{Action, Finding, Installation, Requirement};

/// What happens logged: the audit every Xmip program keeps, each record
/// chained to the one before it. Evidence, resting on where the node keeps
/// its audit.
#[derive(Clone, Copy, Debug)]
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

    fn probe<'a>(&'a self, installation: &'a dyn Installation) -> Finding<'a> {
        Finding::evidence(
            "Every Xmip program records what it does, every command with the identity that gave \
             it, and every failure, through xmip-core-audit; each record carries the digest of \
             the one before it in its writer's chain, so a record deleted, changed or reordered \
             is found (ADR-0062, ADR-0070).",
            audit_storage(installation),
        )
    }
}

/// The audit kept for as long as a regulation says: evidence where the
/// node's `[retention] audit` is at least that long, a gap where it is
/// shorter or says nothing.
#[derive(Clone, Copy, Debug)]
pub struct Retained {
    /// What is kept, in a few words: unique within its regulation.
    pub name: &'static str,
    /// Where the regulation says it.
    pub citation: &'static str,
    /// How long at the least, or any period set in advance.
    pub at_least: Option<Duration>,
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

    fn probe<'a>(&'a self, installation: &'a dyn Installation) -> Finding<'a> {
        let behind = audit_kept(installation);
        match audit_kept_for(installation, self.at_least) {
            Ok(kept) => Finding::evidence(format!("{} {kept}", self.asks), behind),
            Err(missing) => Finding::gap(
                format!("{} {missing}", self.asks),
                behind,
                vec![set_window(self.at_least), Action::outside(self.keep)],
            ),
        }
    }
}

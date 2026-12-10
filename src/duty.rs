//! A duty the organization carries outside Xmip: shown as a gap closed
//! outside, never left out and never answered by guess (ADR-0072 clause 7).

use report::{Action, Finding, Installation, Requirement};

/// A duty its regulation lays on the organization, which no node's
/// configuration can show: always a gap, its one action saying what the
/// organization does.
#[derive(Clone, Copy, Debug)]
pub struct Duty {
    /// What it asks, in a few words: unique within its regulation.
    pub name: &'static str,
    /// Where the regulation says it.
    pub citation: &'static str,
    /// What Xmip holds of it, and what it does not, in a sentence or two.
    pub says: &'static str,
    /// What the organization does outside Xmip, in a sentence.
    pub action: &'static str,
}

impl Requirement for Duty {
    fn name(&self) -> &'static str {
        self.name
    }

    fn citation(&self) -> &'static str {
        self.citation
    }

    fn probe<'a>(&'a self, _: &'a dyn Installation) -> Finding<'a> {
        Finding::gap(self.says, Vec::new(), vec![Action::outside(self.action)])
    }
}

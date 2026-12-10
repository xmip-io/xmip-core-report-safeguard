//! Security updates: Xmip fetches none by itself, and the operator checks
//! each release before installing it.

use report::{Action, Behind, Finding, Installation, Requirement};

/// Security updates applied. A gap: the operator installs each release,
/// and checks that it is Xmip's outside Xmip (open problem 280).
#[derive(Clone, Copy, Debug)]
pub struct Patched {
    /// Where the regulation asks it.
    pub citation: &'static str,
}

impl Requirement for Patched {
    fn name(&self) -> &'static str {
        "Security updates"
    }

    fn citation(&self) -> &'static str {
        self.citation
    }

    fn probe<'a>(&'a self, _: &'a dyn Installation) -> Finding<'a> {
        Finding::gap(
            "Xmip fetches and applies no update by itself (ADR-0045): the installation's \
             operator installs each Xmip release, and every update of the machines the nodes \
             run on. A Xmip release carries no signature over it as a whole and no list of \
             what it holds (open problem 280).",
            vec![Behind::Record("ADR-0045")],
            vec![
                Action::outside(
                    "Install each Xmip release that fixes a vulnerability, and each update of \
                     the machines the nodes run on, by the organization's own procedure.",
                ),
                Action::outside(
                    "Before installing a release, check that it is Xmip's from where it was \
                     obtained, and record what it holds from its sources, for the inventory \
                     of the software the nodes run.",
                ),
            ],
        )
    }
}

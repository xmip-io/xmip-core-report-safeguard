//! Security updates: offline first, with optional approved software intake.

use report::{Action, Behind, Finding, Installation, Requirement};

/// Security updates applied. Approved-node intake and distribution remain
/// unbuilt (problem 673), as does release signing (problem 280).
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
            "Offline first does not forbid updates (ADR-0045). The organization may use \
             screened media or permit a designated online node to obtain software from \
             approved sources, for itself and other nodes, after vetting and approval. \
             Internet access alone authorizes no update. That intake and distribution \
             workflow is not built (open problem 673). Today the operator installs reviewed \
             releases by the organization's procedure. Release signing and the software \
             inventory remain open (problem 280).",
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

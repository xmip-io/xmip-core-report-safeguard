//! What protects what is kept beyond Xmip's own encryption: a backup kept
//! apart, and cryptography an authority approved.

use report::kept::Kept;
use report::{Action, Finding, Installation, Requirement};

/// What is kept, backed up and restored: a standby copies, and is no
/// backup. A gap closed outside Xmip, resting on the Storage nodes listed.
#[derive(Clone, Copy, Debug)]
pub struct Backup {
    /// Where the regulation asks it.
    pub citation: &'static str,
}

impl Requirement for Backup {
    fn name(&self) -> &'static str {
        "Backup and restore"
    }

    fn citation(&self) -> &'static str {
        self.citation
    }

    fn probe<'a>(&'a self, installation: &'a dyn Installation) -> Finding<'a> {
        Finding::gap(
            "A standby Storage node copies its primary's writes behind it (ADR-0056), so what \
             the installation keeps outlives the loss of one machine. A standby is no backup: a \
             mistake written on the primary is copied to each standby. Backing up the Storage \
             nodes' databases, keeping the copies apart from them and testing their restore is \
             done outside Xmip.",
            vec![Kept::of(installation).nodes],
            vec![Action::outside(
                "Back up each Storage node's databases on a schedule, keep the copies apart from \
                 the nodes, and test that they restore.",
            )],
        )
    }
}

/// Cryptography an authority approved: Xmip's is not on its list, so a gap
/// closed outside Xmip.
#[derive(Clone, Copy, Debug)]
pub struct ApprovedCryptography {
    /// Where the regulation asks it.
    pub citation: &'static str,
    /// Who approves, as the regulation names it: `Försvarsmakten`.
    pub approves: &'static str,
}

impl Requirement for ApprovedCryptography {
    fn name(&self) -> &'static str {
        "Approved cryptography"
    }

    fn citation(&self) -> &'static str {
        self.citation
    }

    fn probe<'a>(&'a self, _: &'a dyn Installation) -> Finding<'a> {
        Finding::gap(
            format!(
                "Xmip's TLS and the sealing of what it keeps use the cryptography Xmip is built \
                 with (ADR-0063), which is not among the products {} has approved. Where the \
                 information's classification asks it, an approved product protects it.",
                self.approves
            ),
            Vec::new(),
            vec![Action::outside(format!(
                "Protect the classified information with a cryptographic product {} has \
                 approved, around the Locations' wires and the Storage nodes, as its \
                 classification asks.",
                self.approves
            ))],
        )
    }
}

#![forbid(unsafe_code)]
//! The safeguards more than one regulation asks of an installation, each
//! probed once here for every regulation module that cites it (ADR-0072,
//! amendment 2026-12-09).
//!
//! NIS2, DORA, Säkerhetsskyddslagen, KSF, the rules for EU classified
//! information and the EHDS — and GDPR its audit, PDL its second factor —
//! each ask an installation the same things in
//! their own words: that what happens is logged, that each caller is known
//! and holds only its role, that a second factor is asked, that what is
//! kept is backed up, that security updates are applied, that approved
//! cryptography protects what the law classifies, that what is kept is
//! kept as long as the law says, and duties the organization carries
//! outside Xmip. Each requirement here takes the citation its regulation
//! gives it, and the probe is this one: a regulation module names the
//! safeguard and cites it, and never probes it again. Where, and under
//! whose keys, what Xmip keeps is kept is xmip-core-report-exposure's
//! probe, and what crosses each Location's wire xmip-core-report's
//! (`report::encryption_in_transit`), which these regulations cite as they
//! stand.
//!
//! What a probe finds is evidence or a gap, never a verdict: whether an
//! installation meets a regulation is its owner's legal judgment (ADR-0072
//! clause 8).

mod access;
mod audited;
mod duty;
mod protection;
mod update;

pub use access::{Identified, Roles, SecondFactor};
pub use audited::{Audited, Retained};
pub use duty::Duty;
pub use protection::{ApprovedCryptography, Backup};
pub use update::Patched;

#[cfg(test)]
mod tests;

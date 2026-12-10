//! Who reaches a node: each caller known by an identity of its own, holding
//! only its role, and the second factor, required where the operator's
//! identity is held.

use report::granted::granted;
use report::{Action, Behind, Finding, Installation, Requirement};

/// Each caller known by an identity of its own. Evidence, resting on the
/// records that say how.
#[derive(Clone, Copy, Debug)]
pub struct Identified {
    /// Where the regulation asks it.
    pub citation: &'static str,
}

impl Requirement for Identified {
    fn name(&self) -> &'static str {
        "Unique identities"
    }

    fn citation(&self) -> &'static str {
        self.citation
    }

    fn probe<'a>(&'a self, _: &'a dyn Installation) -> Finding<'a> {
        Finding::evidence(
            "Every caller is known by an identity of its own: a person by the operator \
             certificate issued to them (ADR-0034), a program by the account its process runs as \
             (ADR-0009), and each node by its own certificate in Xmip's mutual TLS (ADR-0063). \
             Every act is audited with the identity that gave it (ADR-0062).",
            ["ADR-0009", "ADR-0034", "ADR-0063"]
                .map(Behind::Record)
                .to_vec(),
        )
    }
}

/// Access by role: each caller named in `[operate]` holds its role, and one
/// no list names holds none. Evidence, resting on the lists.
#[derive(Clone, Copy, Debug)]
pub struct Roles {
    /// Where the regulation asks it.
    pub citation: &'static str,
}

impl Requirement for Roles {
    fn name(&self) -> &'static str {
        "Access by role"
    }

    fn citation(&self) -> &'static str {
        self.citation
    }

    fn probe<'a>(&'a self, installation: &'a dyn Installation) -> Finding<'a> {
        let behind = granted(installation);
        if behind.is_empty() {
            return Finding::evidence(
                "No role list of [operate] names anyone, and a caller no list names holds no \
                 role (ADR-0009): no one is granted this node's operating acts.",
                behind,
            );
        }
        Finding::evidence(
            "Each caller holding a role on this node is named in [operate], as an observer, an \
             operator or a developer, and holds what that role allows and no more; a caller no \
             list names holds no role (ADR-0009). A role is granted for the node as a whole.",
            behind,
        )
    }
}

/// A second factor: Xmip asks none of its own (open problem 464), so always
/// a gap, closed today where the operator's identity is held.
#[derive(Clone, Copy, Debug)]
pub struct SecondFactor {
    /// Where the regulation asks it.
    pub citation: &'static str,
}

impl Requirement for SecondFactor {
    fn name(&self) -> &'static str {
        "Multifactor authentication"
    }

    fn citation(&self) -> &'static str {
        self.citation
    }

    fn probe<'a>(&'a self, _: &'a dyn Installation) -> Finding<'a> {
        Finding::gap(
            "An operator reaches what a node keeps by an operator certificate or the account its \
             process runs as (ADR-0009); Xmip asks no second factor of its own.",
            Vec::new(),
            vec![Action::outside(
                "Require the second factor where the operator's identity is held: the operator \
                 certificate's key in a smart card or the TPM, unlocked by a PIN (ADR-0034), or a \
                 sign-in with a second factor to the account the process runs as.",
            )],
        )
    }
}

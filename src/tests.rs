use report::fixture::{Composed, LOCATIONS, held_to_its_words};
use report::kept::RETENTION_OUTSIDE;
use report::{Action, Behind, Probed, Regulation, Regulations, Requirement, State};

use crate::{
    ApprovedCryptography, Audited, Backup, Duty, Identified, Patched, Retained, Roles, SecondFactor,
};

/// A regulation citing every safeguard, as a regulation module does.
struct Cited;

const REQUIREMENTS: &[&dyn Requirement] = &[
    &Audited {
        name: "Security events logged",
        citation: "Article 1",
    },
    &Retained {
        name: "Logs kept a year",
        citation: "Article 2",
        asks: "Article 2 asks the logs kept a year.",
        keep: "Keep the logs a year.",
    },
    &Identified {
        citation: "Article 3",
    },
    &Roles {
        citation: "Article 4",
    },
    &SecondFactor {
        citation: "Article 5",
    },
    &Backup {
        citation: "Article 6",
    },
    &ApprovedCryptography {
        citation: "Article 7",
        approves: "the authority",
    },
    &Duty {
        name: "Incidents reported",
        citation: "Article 8",
        says: "Reporting an incident is the organization's.",
        action: "Report each significant incident.",
    },
    &Patched {
        citation: "Article 9",
    },
];

impl Regulation for Cited {
    fn name(&self) -> &'static str {
        "Cited"
    }

    fn title(&self) -> &'static str {
        "A regulation citing every safeguard"
    }

    fn requirements(&self) -> &[&dyn Requirement] {
        REQUIREMENTS
    }
}

const AUDITED: &str = "[audit]\nstorage = \"sqlite\"\nconnection = \"a.sqlite\"\n";

fn probed(tables: &str) -> Probed {
    Composed::of(tables).probed_with(Box::new(Cited))
}

#[test]
fn every_safeguard_names_itself_once_cites_and_judges_nothing() {
    held_to_its_words(&Regulations::default().with(Box::new(Cited)).expect("held"));
}

#[test]
fn what_is_logged_and_who_is_known_are_evidence_and_the_rest_gaps() {
    let probed = probed(&format!("{AUDITED}{LOCATIONS}"));
    let states: Vec<(&str, State)> = probed.rows().map(|row| (row.name, row.state)).collect();
    assert_eq!(
        states,
        [
            ("Security events logged", State::Evidence),
            ("Logs kept a year", State::Gap),
            ("Unique identities", State::Evidence),
            ("Access by role", State::Evidence),
            ("Multifactor authentication", State::Gap),
            ("Backup and restore", State::Gap),
            ("Approved cryptography", State::Gap),
            ("Incidents reported", State::Gap),
            ("Security updates", State::Gap),
        ]
    );
    let logged = &probed
        .requirement("Security events logged")
        .expect("found")
        .finding;
    assert_eq!(
        logged.behind(),
        [Behind::setting("audit.storage", "sqlite")]
    );
}

#[test]
fn a_retention_says_what_is_asked_and_both_ways_on() {
    let probed = probed("");
    let kept = &probed
        .requirement("Logs kept a year")
        .expect("found")
        .finding;
    assert!(
        kept.says()
            .starts_with("Article 2 asks the logs kept a year. ")
    );
    assert_eq!(kept.actions()[0], Action::outside(RETENTION_OUTSIDE));
    assert_eq!(kept.actions()[1], Action::outside("Keep the logs a year."));
}

#[test]
fn access_by_role_rests_on_each_list_that_names_anyone() {
    let operate = "[operate]\nobservers = [\"desk\"]\noperators = [\"ops-1\", \"ops-2\"]\n";
    let probed = probed(operate);
    let roles = &probed.requirement("Access by role").expect("found").finding;
    assert_eq!(
        roles.behind(),
        [
            Behind::setting("operate.observers", "desk"),
            Behind::setting("operate.operators", "ops-1, ops-2"),
        ]
    );
    let none = self::probed("");
    let closed = &none.requirement("Access by role").expect("found").finding;
    assert_eq!(closed.state(), State::Evidence);
    assert!(
        closed.says().contains("no one is granted"),
        "{}",
        closed.says()
    );
}

#[test]
fn the_approver_is_named_in_what_is_found_and_what_closes_it() {
    let probed = probed("");
    let approved = &probed
        .requirement("Approved cryptography")
        .expect("found")
        .finding;
    assert!(approved.says().contains("the authority has approved"));
    assert!(matches!(
        &approved.actions()[0],
        Action::Outside { says } if says.contains("the authority has")
    ));
}

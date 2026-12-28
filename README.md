# xmip-core-report-safeguard

What several regulations ask alike, one probe each, every regulation
giving its own citation and, where it names the requirement, its own name
(ADR-0072, amendment 2026-12-09): NIS2, DORA, EHDS, EUCI,
Säkerhetsskyddslagen and KSF, and GDPR its audit and PDL its second
factor. One rule has one implementation, and a regulation added later
cites it rather than writing it again.

| Item | What it is |
| --- | --- |
| `Identified` | Unique identities: evidence behind the records `ADR-0009`, `ADR-0034` and `ADR-0063` |
| `Roles` | Access by role: evidence behind each role list of `[operate]` that names anyone |
| `SecondFactor` | Multifactor authentication: a gap closed where the operator's identity is held (open problem 464) |
| `Audited` | What is logged, by the regulation's own name: evidence behind `[audit] storage` (ADR-0062, ADR-0070) |
| `Retained` | What is kept, by the regulation's own name and period: evidence where `[retention] audit` is at least that long, else a gap |
| `Backup` | Backup and restore: a gap closed outside Xmip, behind `storage.nodes` |
| `ApprovedCryptography` | Approved cryptography, by the authority the regulation names: a gap closed outside Xmip |
| `Patched` | Security updates: a gap behind the record `ADR-0045`, each release checked outside Xmip (open problem 280) |
| `Duty` | A duty the regulation's subject carries, by its name: a gap closed outside Xmip |
| `tests.rs` | Every state of every probe |

The exposure requirements are `xmip-core-report-exposure`'s, and
encryption in transit `xmip-core-report`'s.

`architecture.toml` carries the maturity.

## Verification

The included workflow is manual-only and calls the versioned shared workflow at
`xmip-io/.github@v1`.

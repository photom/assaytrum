# ADR 0119: DKIM2 targets spec-12, dns-04 and authres-03 behind an unstable feature

- Status: Accepted
- Date: 2026-12-23
- Supersedes: ADR 0006
- Affects: the DKIM2 code, the Cargo features of `crates/assaytrum`, the public API's semver promise, and the citations of the drafts

## Context

DKIM2 is IETF work in progress, not an RFC. Three drafts define it:

| Draft | Date | What it defines |
|---|---|---|
| `draft-ietf-dkim-dkim2-spec-12` | 20 December 2026 | The protocol itself |
| `draft-ietf-dkim-dkim2-dns-04` | 16 December 2026 | Key records and the Domain Policy Record. Spec-12 cites this revision as [DKIMKEYS] |
| `draft-gondwana-dkim2-authres-03` | 18 December 2026 | The `dkim2` method for Authentication-Results. Spec-12 cites this revision as [AUTHRESULTS]. It is an individual draft, not a working group document |

The three texts fit together. Authres-03 was written for spec-11, and its six result values are the six output states of spec-12 §14.1. According to spec-12's list of changes, spec-12 adds a case in which a body may change while the From field stays, and names `i=` and `m=` values in a more uniform way. Neither touches the output states.

Revisions change header fields, recipes and verification steps, so code written for one revision can fail against another. assaytrum's users still want to try DKIM2 now, and the demo is a good place to show it.

## Options considered

- (a) Wait for the RFC before writing any DKIM2 code.
- (b) Follow each new draft revision as it appears.
- (c) Pin one revision of each draft, put DKIM2 behind a Cargo feature that is exempt from semver, and move to new revisions as deliberate changes.

## Decision

Option (c), with the three revisions above. The maintainer chose them.

- assaytrum implements `draft-ietf-dkim-dkim2-spec-12`, with `draft-ietf-dkim-dkim2-dns-04` for key records and the Domain Policy Record, and `draft-gondwana-dkim2-authres-03` for Authentication-Results.
- DKIM2 code compiles only with the Cargo feature `unstable-dkim2`. The `unstable-` prefix tells users the feature is outside the semver promise: its API and behavior can change in any release.
- The maintainer decides whether and when assaytrum moves to a newer revision of any of the three drafts. The move updates the scenarios and the tests, and a new ADR supersedes this one and names the new set.
- When DKIM2 becomes an RFC, a new ADR moves it out of the unstable feature.
- The code, the documents and the trace cite the section numbers of this set. An accepted ADR keeps the revision and the section numbers that it cites. Most sections of the DKIM2 draft have the same number in spec-09, which older ADRs cite, and in spec-12. These differ:

| Section | In spec-09 | In spec-12 |
|---|---|---|
| The ML-DSA-44 signing algorithm | §3.4 | §3.5 |
| Other algorithms | §3.5 | §3.6 |
| Selectors | §3.6 | §3.7 |
| Key management | §3.7 | §3.8 |
| Domain Policy Record | §3.8 | §3.9 |

## Consequences

Positive:

- Users and the demo can try DKIM2 today.
- The rest of the crate keeps its semver promise while the drafts change.
- Spec-12 sends readers to dns-04 and authres-03 by revision, so a reader of spec-12 finds the texts that assaytrum implements.

Negative:

- Mail signed under other draft revisions may fail to verify. A system that follows spec-09 may change the body and keep the From field, which spec-12 §11.2 forbids except in three cases. The trace names the revision with each section that it cites, so its reader can tell which rule applied.
- Each move to a new revision costs a review of the drafts against the code and the scenarios.

## References

- [draft-ietf-dkim-dkim2-spec-12](https://datatracker.ietf.org/doc/html/draft-ietf-dkim-dkim2-spec-12)
- [draft-ietf-dkim-dkim2-dns-04](https://datatracker.ietf.org/doc/html/draft-ietf-dkim-dkim2-dns-04)
- [draft-gondwana-dkim2-authres-03](https://datatracker.ietf.org/doc/html/draft-gondwana-dkim2-authres-03)
- [requirements.md: DKIM2](https://github.com/photom/assaytrum/blob/79ffebc94d50d0ef5700e25e166422262d6f8d88/docs/reference/requirements.md#dkim2)

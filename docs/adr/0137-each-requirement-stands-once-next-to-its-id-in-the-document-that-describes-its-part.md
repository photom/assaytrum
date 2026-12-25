# ADR 0137: Each requirement stands once, next to its ID, in the document that describes its part

- Status: Accepted
- Date: 2026-12-25
- Affects: `docs/`, the link check in CI, and everyone who changes a rule of assaytrum

## Context

A requirement is a rule that assaytrum follows, with an ID such as SPF-006. Scenarios, tests, doc comments and ADRs cite these IDs.

A design document can't describe its part of assaytrum without the rules for it. When a separate document, `requirements.md`, lists them as well, each rule stands twice, and every change of a rule needs two edits. An edit that misses one of them leaves two different rules: [ADR 0125](0125-dkim2-signing-stops-when-the-earlier-fields-the-chain-of-custody-the-from-field-or-a-body-change-breaks-a-rule-hashes-with-sha-256-and-writes-its-tags-in-a-fixed-order.md) gives a new Message-Instance one hash set, `sha256`, but the [last version of the list](https://github.com/photom/assaytrum/blob/79ffebc94d50d0ef5700e25e166422262d6f8d88/docs/reference/requirements.md#dkim2) says that signing offers `sha512` too.

## Options considered

- (a) Keep the list and the design documents, and compare both at every change.
- (b) Keep the list as the only statement of the rules. The design documents only cite the IDs.
- (c) State each rule in the design document of its part, next to its ID, and have no list.
- (d) As (c), and give up the IDs. A scenario then links to a section.

Option (a) keeps the double work. With (b), a reader of a design document needs the list open beside it. With (d), a scenario or a test can't name the one rule that it checks, because a section holds several.

## Decision

Option (c).

- Each requirement ID has a home: one section that states the rule and names the ID next to it. The homes are the design documents, the trace format, the page of trace codes, and the rules of the test scenarios.
- A scenario, a test, an ADR or another reference document cites the ID, and doesn't state the rule again. A how-to guide or an explanation may say in its own words what the rule means for its reader. Where the two differ, the home counts.
- A link whose text is an ID leads to its home. The link check in CI makes sure that all links to an ID have the same target, and that the section there holds the ID.
- An ID keeps its number when its rule moves. A new requirement takes a new number, and no number is used twice.
- `docs/reference/design/README.md` lists the prefixes and the documents that hold their rules.
- The words of an accepted ADR stay as they are. Where an ADR names `requirements.md`, its link leads to the last version of that file at a fixed commit.

## Consequences

- A change of a rule is one edit.
- No page shows all requirements together. A reader who looks for an ID follows any link to it, or the table of prefixes.
- When a section with requirements gets another heading, the links to it need new targets, and the link check lists them.
- The link check only looks for the ID in the section. A reviewer has to check that the text there states the whole rule, and that no other document states it again.
- The API pages of the versions 0.1.0 and 0.1.1 on docs.rs keep one link to `requirements.md` on `main`, which is dead.

## References

- [Detailed design: Requirements](../reference/design/README.md#requirements)
- [Test scenarios](../testing/README.md)
- [ADR 0052](0052-the-api-reference-is-rustdoc-published-on-github-pages.md), the link check

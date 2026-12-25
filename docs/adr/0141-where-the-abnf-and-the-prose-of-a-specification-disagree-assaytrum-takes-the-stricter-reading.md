# ADR 0141: Where the ABNF and the prose of a specification disagree, assaytrum takes the stricter reading

- Status: Accepted
- Date: 2026-12-25
- Affects: every parser and check that implements a specification with two readings

## Context

A specification often states a rule twice, once in ABNF and once in prose, and the two can differ. One of them then accepts input that the other refuses. RFC 6376 §2.11, for example, lets folding white space go "at arbitrary locations" in a quoted-printable value, while its ABNF has none between `=` and the two digits.

assaytrum reads mail and DNS records from anyone (SAF-001). When it accepts what another verifier refuses, an attacker can write input that gives two results. [ADR 0010](0010-header-parsers-follow-the-abnf-and-never-repair-input.md) already has the parsers of header fields follow the ABNF and repair nothing. No record says what to do when the prose is the stricter of the two, or in a DNS record.

## Options considered

- (a) Follow the ABNF.
- (b) Follow the prose.
- (c) Take the reading that accepts less.
- (d) Take the reading that accepts more.

## Decision

Option (c), for each question that comes up from now on. A departure from it needs an ADR that gives the reason.

Two decisions are deliberate exceptions:

- [ADR 0073](0073-a-dmarc-record-may-start-with-white-space-and-a-piece-that-is-no-tag-is-skipped.md): a DMARC record may start with white space, which the ABNF of RFC 9989 §4.8 doesn't allow, and a piece that is no tag is skipped. The domain owner still gets the published policy.
- [ADR 0140](0140-a-domain-spec-may-end-in-a-macro-and-a-dot.md): a `domain-spec` in an SPF record may end in a macro and a dot, because RFC 7208 §7.3 has every implementation accept the dot.

The decisions accepted before this one stay as they are, also where they take the wider reading, as [ADR 0024](0024-dmarc-tag-names-keep-their-case-white-space-around-a-value-is-not-part-of-it-and-a-repeated-tag-is-invalid.md) does for the place of `p` in RFC 7489 mode.

Options (a) and (b) take the wider reading whenever the chosen text is the looser one. Option (d) gives an attacker the most room.

## Consequences

Positive:

- A new disagreement has a default answer.

Negative:

- assaytrum can refuse input that a verifier with the other reading accepts.

## References

- [RFC 6376 §2.11](https://www.rfc-editor.org/rfc/rfc6376.html#section-2.11)
- [RFC 9989 §4.8](https://www.rfc-editor.org/rfc/rfc9989.html#section-4.8)
- [RFC 7208 §7.3](https://www.rfc-editor.org/rfc/rfc7208.html#section-7.3)
- [ADR 0010](0010-header-parsers-follow-the-abnf-and-never-repair-input.md)
- [Parsers: Rules of every parser](../reference/design/parsers.md#rules-of-every-parser), SAF-001

# ADR 0140: A `domain-spec` may end in a macro and a dot

- Status: Accepted
- Date: 2026-12-25
- Affects: the SPF record parser

## Context

Mechanisms and modifiers of an SPF record name their target with a `domain-spec`. Two passages of RFC 7208 differ about a dot at its end:

- The ABNF of §7.1 allows the dot after a top label, as in `a:mail.void.test.`, and has no place for one after a macro, as in `a:%{d}.`: `domain-end = ( "." toplabel [ "." ] ) / macro-expand`.
- The prose of §7.3 speaks of every domain name: "trailing dots SHOULD NOT be published, although they MUST be accepted by implementations conforming to this document."

A record with a syntax error gives `permerror` for all mail of its domain (RFC 7208 §4.6), so the choice decides the result of a record such as `v=spf1 exists:%{i}._spf.%{d}. -all`. Both passages allow the same record with `_spf.void.test.` in place of `_spf.%{d}.`.

## Options considered

- (a) Accept a dot after a macro at the end of a `domain-spec`, as after a top label.
- (b) Follow the ABNF, and give `permerror` for a record with such a dot.

## Decision

Option (a). A `domain-spec` ends in a macro or in a dot and a top label, and one more dot can follow either.

- §7.3 says MUST and makes no exception for a name that ends in a macro.
- The dot doesn't change the name that SPF asks about, since a DNS question leaves out one dot at the end (DNS-008). Accepting it therefore lets no client pass that the record doesn't name.
- Option (b) would give `permerror` for mail that the domain authorizes.

This is an exception to [ADR 0141](0141-where-the-abnf-and-the-prose-of-a-specification-disagree-assaytrum-takes-the-stricter-reading.md), because the stricter reading breaks a MUST and protects nobody.

## Consequences

Positive:

- A publisher who ends each name in a dot, as in a zone file, gets the result that the record states.

Negative:

- A verifier that holds the record to the ABNF gives `permerror` where assaytrum evaluates it.

## References

- [RFC 7208 §4.6](https://www.rfc-editor.org/rfc/rfc7208.html#section-4.6), [§7.1](https://www.rfc-editor.org/rfc/rfc7208.html#section-7.1) and [§7.3](https://www.rfc-editor.org/rfc/rfc7208.html#section-7.3)
- [SPF design: Record grammar](../reference/design/spf.md#record-grammar), REC-013
- [DNS design: Question names](../reference/design/dns.md#question-names), DNS-008

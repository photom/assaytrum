# ADR 0084: DKIM2 compares address literals in the chain of custody as written, without regard to case

- Status: Accepted
- Date: 2026-12-13
- Affects: the DKIM2 chain-of-custody check and the trace

## Context

The chain-of-custody check compares MAIL FROM and RCPT TO with the decoded `mf=` and `rt=` of the highest DKIM2-Signature (draft-09 §12.2, §14.4). Draft-09 says that local parts match exactly and that "the domains are compared without regard to case and need to match exactly". [ADR 0016](0016-dkim2-compares-local-parts-as-written-and-ignores-source-routes.md) compares local parts as written.

RFC 5321 §4.1.3 lets an address literal stand in place of the domain, and the draft says nothing about how two literals compare. §7.2 step 2 says that a domain literal never matches, but only for the relaxed domain match. One address can be written as more than one literal: an IPv6 address has several text forms (RFC 4291 §2.2), and the tag `IPv6` can be written in any case. assaytrum#229 records the question.

## Options considered

- (a) As written, without regard to ASCII case, as a domain compares.
- (b) As addresses: IPv4 and IPv6 literals compare by the address they hold, and a General-address-literal as text without regard to case.
- (c) Never: a path with a literal host fails, as in the relaxed domain match.

## Decision

Option (a).

- Two address literals match when their text, brackets included, is the same without regard to ASCII case. `[IPv6:::1]` matches `[ipv6:::1]` and doesn't match `[IPv6:0::1]`.
- A literal never matches a domain.

The signer writes `mf=` and `rt=` and sends MAIL FROM and RCPT TO itself, so it can give both the same bytes, as ADR 0016 argues for local parts. The draft asks for an exact match, and (a) keeps the one allowance it gives domains, the case of letters.

## Consequences

Positive:
- A signer that records the literal it sends passes the check.
- The comparison treats a literal the way it treats a domain.

Negative:
- A signer that sends one text form of an IPv6 address and records another fails the check.
- A verifier that compares addresses, or that never matches literals, gives a different result for the same message.

## References

- [draft-ietf-dkim-dkim2-spec-09 §7.2](https://datatracker.ietf.org/doc/html/draft-ietf-dkim-dkim2-spec-09#section-7.2), [§12.2](https://datatracker.ietf.org/doc/html/draft-ietf-dkim-dkim2-spec-09#section-12.2) and [§14.4](https://datatracker.ietf.org/doc/html/draft-ietf-dkim-dkim2-spec-09#section-14.4)
- [RFC 5321 §4.1.3](https://www.rfc-editor.org/rfc/rfc5321.html#section-4.1.3) and [RFC 4291 §2.2](https://www.rfc-editor.org/rfc/rfc4291.html#section-2.2)
- [ADR 0016](0016-dkim2-compares-local-parts-as-written-and-ignores-source-routes.md), local parts and source routes
- [assaytrum#229](https://github.com/photom/assaytrum/issues/229)
- [DKIM2 design: The envelope comparison](../reference/design/dkim2.md#the-envelope-comparison)

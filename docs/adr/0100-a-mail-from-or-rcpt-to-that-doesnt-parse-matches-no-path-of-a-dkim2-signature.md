# ADR 0100: A MAIL FROM or RCPT TO that doesn't parse matches no path of a DKIM2 signature

- Status: Superseded by ADR 0102
- Date: 2026-12-19
- Affects: the DKIM2 chain-of-custody check and the `dkim2.envelope` step

## Context

The chain-of-custody check compares MAIL FROM and each RCPT TO with the decoded `mf=` and `rt=` of the highest DKIM2-Signature (draft-09 §12.2, §14.4). The envelope address parser reads the envelope values (ADS-020, ADS-021) and the decoded `mf=` and `rt=` (ADS-024), each within `Limits.address_size`. A DKIM2-Signature field whose `mf=` or `rt=` doesn't parse gives PERMERROR before the chain of custody runs, so every path that the check compares parsed.

The verifying caller passes MAIL FROM and RCPT TO as it received them, and `Check::envelope` doesn't check their syntax. SPF takes such a MAIL FROM as written and gives none (ADS-020, ADS-023). The draft says nothing about an envelope value that isn't a path.

## Options considered

- (a) The value matches no path: the chain of custody fails at the envelope with the string of §14.4 for MAIL FROM or RCPT TO.
- (b) The check rejects an envelope with such a value when it checks DKIM2, with a new validation rule and error.
- (c) PERMERROR with a text of assaytrum's own (ADR 0093) and a new reason.

## Decision

Option (a).

- A MAIL FROM or RCPT TO that doesn't parse, or that is longer than `Limits.address_size`, matches no path of `mf=` or `rt=`. The chain of custody fails with `FAIL: DKIM2-Signature i=<x> MAIL FROM <value> did not match` or `FAIL: DKIM2-Signature i=<x> RCPT TO <value> did not match`, with the value as the verifying caller gave it.
- RCPT TO values are checked in the caller's order, so the first one that matches no path names the failure, whether it parses or not.
- The `dkim2.envelope` step names the rule of RFC 5321 that the value broke, or the limit, and the byte where the parser stopped.
- A highest signature whose `nd=` names a domain that the caller signs as compares no envelope, so the message still awaits the caller's signature.

The parser reads the same octets the same way, so a value that doesn't parse can't be written as any path that does, and the exact match of §12.2 fails. A value that isn't a path has no local part or domain for the comparison rules to compare. Matching nothing gives the result that the comparison gives for any other value that matches no path, and the draft's string covers it. Option (b) would make a caller repair or drop a value that SPF, in the same check, takes as written, and option (c) adds a reason and a text for a case that the draft's strings already cover.

A value over `Limits.address_size` gives FAIL with the reason of its step, as a From field over a limit does (ADR 0092). ADR 0098 keeps the reason `Limit` for a PERMERROR, and the step names the limit.

## Consequences

Positive:
- The caller passes the envelope it received, for SPF and DKIM2 alike.
- The result and its string stay in the draft's words.

Negative:
- The string doesn't say that the value didn't parse. Only the trace says it.
- A verifier that rejects such an envelope gives an error where assaytrum gives FAIL.

## References

- [draft-ietf-dkim-dkim2-spec-09 §12.2](https://datatracker.ietf.org/doc/html/draft-ietf-dkim-dkim2-spec-09#section-12.2) and [§14.4](https://datatracker.ietf.org/doc/html/draft-ietf-dkim-dkim2-spec-09#section-14.4)
- [RFC 5321 §4.1.1.2, §4.1.1.3 and §4.1.2](https://www.rfc-editor.org/rfc/rfc5321.html#section-4.1.2)
- [ADR 0092](0092-dkim2-from-fields-change-when-their-hash-form-changes-need-exactly-one-address-with-a-domain-and-combine-their-checks-as-sig-all.md), a From field over a limit
- [ADR 0098](0098-a-dkim2-permerror-that-a-limit-decides-has-the-reason-limit-also-where-the-draft-gives-it-a-string.md), the reason `Limit`
- [DKIM2 design: The envelope comparison](../reference/design/dkim2.md#the-envelope-comparison)

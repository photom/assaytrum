# ADR 0095: DKIM2 signatures combine as sig-all, and the lowest i= with the combined state gives the string

- Status: Accepted
- Date: 2026-12-16
- Affects: the DKIM2 signature check and its result strings

## Context

Draft-09 §13 says: "The signatures in each DKIM2-Signature header field are checked over the Message-Instance header fields numbered up to and including its m= value and the DKIM2-Signature header fields numbered below its i= value. The message is a Fully Verified DKIM2 Message only when all of these give a PASS." §14.6 combines the sig-sets of one signature by `sig-all` and `sig-any`, and [ADR 0090](0090-a-dkim2-signature-string-names-the-set-that-decides-and-an-rsa-key-under-1024-bits-is-too-short.md) picks the set whose string that signature's result carries.

The draft doesn't say which state the signatures give together when two of them don't pass with different states, such as TEMPERROR for `i=1`, whose key couldn't be fetched, and FAIL for `i=2`. Nor does it say which signature's string the result carries. §14.6 notes that "if a retry could result in a PASS then TEMPERROR is reported". §14.1 lets a verifier stop once the outcome is known.

## Options considered

- (a) As `sig-all` in §14.6 step 6, as [ADR 0092](0092-dkim2-from-fields-change-when-their-hash-form-changes-need-exactly-one-address-with-a-domain-and-combine-their-checks-as-sig-all.md) combines the From checks: FAIL when any signature fails, TEMPERROR when every signature that doesn't pass is TEMPERROR, otherwise PERMERROR. The signature with the lowest `i=` whose result is the combined one gives the string.
- (b) The signature with the lowest `i=` that doesn't pass gives its state and its string, as the timestamps and the chain of custody stop at the lowest `i=`.
- (c) As `sig-any` in §14.6 step 7: TEMPERROR when any signature is TEMPERROR, then FAIL, then PERMERROR.

## Decision

Option (a).

- The signatures pass when every DKIM2-Signature passes.
- Otherwise the result is FAIL when a signature fails, TEMPERROR when every signature that doesn't pass is TEMPERROR, and PERMERROR otherwise.
- The result carries the string that ADR 0090 gives the signature with the lowest `i=` whose result is the combined one, or no string when that signature has none, as for a limit.

§13 requires every signature to pass, and `sig-all` is the combination of the draft in which every member has to pass. A retry can't turn a FAIL or a PERMERROR into a PASS. TEMPERROR tells the sender that a retry may pass, so it fits only when every signature that doesn't pass could pass on a retry, which is what the note in §14.6 asks. When the key of `i=1` couldn't be fetched and `i=2` fails, options (b) and (c) would both report TEMPERROR for a message that no retry can make pass. The lowest `i=` follows ADR 0092.

## Consequences

Positive:
- The signatures and the From checks combine by one rule.
- TEMPERROR is reported only when a retry of the key questions could give PASS.

Negative:
- A TEMPERROR or a PERMERROR is known only once every signature has been checked.
- With several signatures that don't pass, the string names one of them. The trace records every signature.

## References

- [draft-ietf-dkim-dkim2-spec-09 §13](https://datatracker.ietf.org/doc/html/draft-ietf-dkim-dkim2-spec-09#section-13), [§14.1](https://datatracker.ietf.org/doc/html/draft-ietf-dkim-dkim2-spec-09#section-14.1) and [§14.6](https://datatracker.ietf.org/doc/html/draft-ietf-dkim-dkim2-spec-09#section-14.6)
- [ADR 0090](0090-a-dkim2-signature-string-names-the-set-that-decides-and-an-rsa-key-under-1024-bits-is-too-short.md), the string of one signature
- [ADR 0092](0092-dkim2-from-fields-change-when-their-hash-form-changes-need-exactly-one-address-with-a-domain-and-combine-their-checks-as-sig-all.md), the From checks combined as `sig-all`
- [DKIM2 design: The signatures](../reference/design/dkim2.md#the-signatures)

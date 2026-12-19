# ADR 0102: A MAIL FROM or RCPT TO that doesn't parse matches no path of a DKIM2 signature, and its string shows at most address_size octets of it with no control octet

- Status: Accepted
- Date: 2026-12-19
- Supersedes: ADR 0100
- Affects: the DKIM2 chain-of-custody check, its strings, and the `dkim2.envelope` step

## Context

The chain-of-custody check compares MAIL FROM and each RCPT TO with the decoded `mf=` and `rt=` of the highest DKIM2-Signature (draft-09 §12.2, §14.4). The envelope address parser reads the envelope values (ADS-020, ADS-021) and the decoded `mf=` and `rt=` (ADS-024), each within `Limits.address_size`. A DKIM2-Signature field whose `mf=` or `rt=` doesn't parse gives PERMERROR before the chain of custody runs, so every path that the check compares parsed.

The verifying caller passes MAIL FROM and RCPT TO as it received them, and `Check::envelope` doesn't check their syntax. SPF takes such a MAIL FROM as written and gives none (ADS-020, ADS-023). The draft says nothing about an envelope value that isn't a path.

The strings of §14.4 for MAIL FROM and RCPT TO hold the value: `FAIL: DKIM2-Signature i=<x> MAIL FROM <value> did not match`. `Dkim2Result::text` and `draft_text` promise that no value in them holds a control character below U+0020, and that a value is at most as long as the limit on its input, so that a caller can put the text into an SMTP reply. A value that parses meets both: the parser rejects control octets and values over `address_size`. A value that doesn't parse can hold any octets, and nothing bounds its length, since `Check::envelope` bounds only the number of RCPT TO paths.

## Options considered

- (a) The value matches no path, and the chain of custody fails at the envelope with the string of §14.4. The string shows at most `address_size` octets of the value, with each octet below U+0020 as U+FFFD.
- (b) As (a), with the value whole and as given in the string, and the promise of `Dkim2Result::text` narrowed for such a value.
- (c) As (a), with a text of assaytrum's own that leaves out the value, and no draft string (ADR 0103).
- (d) The check rejects an envelope with such a value when it checks DKIM2, with a new validation rule and error.
- (e) PERMERROR with a text of assaytrum's own (ADR 0103) and a new reason.

## Decision

Option (a).

- A MAIL FROM or RCPT TO that doesn't parse, or that is longer than `Limits.address_size`, matches no path of `mf=` or `rt=`. The chain of custody fails with `FAIL: DKIM2-Signature i=<x> MAIL FROM <value> did not match` or `FAIL: DKIM2-Signature i=<x> RCPT TO <value> did not match`.
- `<value>` holds the first `address_size` octets of the value as the verifying caller gave it, or all of them when there are fewer. Each octet below U+0020 shows as U+FFFD, as an octet sequence that isn't UTF-8 already does. A value that parses shows whole and unchanged.
- RCPT TO values are checked in the caller's order, so the first one that matches no path names the failure, whether it parses or not.
- The `dkim2.envelope` step names the rule of RFC 5321 that the value broke, or the limit, and the byte where the parser stopped. Its `sent` parameter keeps the whole value, and its `draft_text` the string as the result gives it.
- A highest signature whose `nd=` names a domain that the caller signs as compares no envelope, so the message still awaits the caller's signature.

The parser reads the same octets the same way, so a value that doesn't parse can't be written as any path that does, and the exact match of §12.2 fails. A value that isn't a path has no local part or domain for the comparison rules to compare. Matching nothing gives the result that the comparison gives for any other value that matches no path, and the draft's string covers it.

The string keeps the draft's words, and the value in it keeps the promise of `Dkim2Result::text`. `address_size` already bounds every value that parses, so it bounds the rest too. U+FFFD is the mark that the string already uses for an octet that isn't UTF-8, and the trace keeps the whole value for a reader who needs it. Option (b) leaves the caller to clean every text before an SMTP reply, (c) drops the draft's string for a case that it covers, (d) would make a caller repair or drop a value that SPF, in the same check, takes as written, and (e) adds a reason and a text for a case that the draft's strings already cover.

A value over `Limits.address_size` gives FAIL with the reason of its step, as a From field over a limit does (ADR 0092). ADR 0098 keeps the reason `Limit` for a PERMERROR, and the step names the limit.

## Consequences

Positive:
- The caller passes the envelope it received, for SPF and DKIM2 alike.
- The result and its string stay in the draft's words, and every text of a DKIM2 result keeps the same promise.

Negative:
- The string doesn't say that the value didn't parse, or that it was cut. Only the trace says it.
- Two values that differ only past `address_size` octets, or only in their control octets, give the same string.
- A verifier that rejects such an envelope gives an error where assaytrum gives FAIL.

## References

- [draft-ietf-dkim-dkim2-spec-09 §12.2](https://datatracker.ietf.org/doc/html/draft-ietf-dkim-dkim2-spec-09#section-12.2) and [§14.4](https://datatracker.ietf.org/doc/html/draft-ietf-dkim-dkim2-spec-09#section-14.4)
- [RFC 5321 §4.1.1.2, §4.1.1.3 and §4.1.2](https://www.rfc-editor.org/rfc/rfc5321.html#section-4.1.2)
- [ADR 0092](0092-dkim2-from-fields-change-when-their-hash-form-changes-need-exactly-one-address-with-a-domain-and-combine-their-checks-as-sig-all.md), a From field over a limit
- [ADR 0103](0103-a-dkim2-result-other-than-pass-carries-a-text-in-the-drafts-words-where-it-has-them-and-in-assaytrums-own-otherwise.md), the texts of a result
- [ADR 0098](0098-a-dkim2-permerror-that-a-limit-decides-has-the-reason-limit-also-where-the-draft-gives-it-a-string.md), the reason `Limit`
- [DKIM2 design: The envelope comparison](../reference/design/dkim2.md#the-envelope-comparison)

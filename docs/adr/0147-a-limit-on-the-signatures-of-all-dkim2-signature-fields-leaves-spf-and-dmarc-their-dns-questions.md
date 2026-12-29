# ADR 0147: A limit on the signatures of all DKIM2-Signature fields leaves SPF and DMARC their DNS questions

- Status: Accepted
- Date: 2026-12-29
- Affects: SAF-002, `Limits.dkim2_sig_set_count`, the order of the checks of the DKIM2 fields, the `limit` parameter of `dkim2.fields`, version 1.2 of the trace format, THR-033

## Context

All kinds of check share `Limits.dns_question_count`, 512 by default. When a check has asked that many questions, it refuses the next one, and the kind that needed it gives its permanent error.

One DKIM2-Signature field can hold many signatures in its `s=` tag, each with a selector of its own (draft-12 §10.9). Draft-12 places no limit on them, and §20 refers implementers to RFC 4732 for ways to handle denial of service. assaytrum limited the fields, to 32, and the size of a field, to 65,536 octets, but not the signatures in the fields. One field within that size can name more than 512 selectors, enough to use up all questions.

The DKIM2 key questions go out when the header section ends, and DMARC asks for its record later. SPF still has questions at that time when an answer that it waits for comes after the header section. So a sender that forges a From field of a domain with `p=reject` could add one DKIM2-Signature field with 520 selectors, and DMARC gave `permerror` in place of `fail`, as did SPF when its answers came late. An operator that rejects a message on `fail` and accepts it on `permerror` would have accepted the forged message.

## Options considered

- (a) A limit on the signatures of each DKIM2-Signature field. A message can have 32 of these fields, so the sum stays high: with 16 for each field it is 512, which is every question of the check.
- (b) A limit on the signatures of all DKIM2-Signature fields together.
- (c) A share of `dns_question_count` for each kind of check. Every kind would keep its questions, but a caller would have one more number to set for each kind, and DKIM2 would still ask up to its share for a message that no signer writes.
- (d) DKIM2 asks its questions after all others. DMARC needs the results of SPF and DKIM, so DKIM2 would wait for several rounds of answers, for every message that has DKIM2 fields.
- (e) A higher `dns_question_count`. A field of 65,536 octets holds thousands of selectors, and a header section of 1,048,576 octets holds 16 such fields, so the number would have to allow tens of thousands of DNS queries for one message.

## Decision

(b). `Limits.dkim2_sig_set_count` counts the signatures in the `s=` tags of all DKIM2-Signature fields of a message together. Its default is 64, which is two signatures for each of the 32 fields that `dkim2_signature_count` allows, and its range is 1 to 10,000.

The check of this limit comes after each field has passed its own checks and before the numbering of the fields. A message over the limit gives PERMERROR with the reason `Limit`, the text `PERMERROR: more than <limit> signatures in the DKIM2-Signature fields` and no string of the draft. Draft-12 §14.1 lets PERMERROR stand for a message that is unacceptable for a local policy reason. DKIM2 asks no question for such a message.

DKIM2 signing holds the message with its new fields to the same limit, as it does with the other counts, because a verifier with the same limits would refuse the message.

The reference page of the limits gives the most questions that each kind can ask within the default limits. The sum, 492, stays under `dns_question_count`, and a test compares the two.

## Consequences

### Positive

- With the default limits, no message can keep SPF, DKIM or DMARC from asking their questions.
- The number of signatures that DKIM2 verifies for one message is limited too.
- The trace has a `dkim2.field` step for each field of a message over the limit, since each field was read.

### Negative

- A message that passed 32 systems, some of which wrote more than two signatures, can go over the limit. The caller can raise it.
- A caller that raises `dkim_signature_count`, `dkim2_sig_set_count` or `message_instance_count` has to raise `dns_question_count` as well. `Limits::validate` doesn't check this, because a caller that runs only some kinds of check needs fewer questions.
- The trace format gets a new minor version, 1.2, because the parameter `limit` of `dkim2.fields` has a new keyword.

## References

- [draft-ietf-dkim-dkim2-spec-12 §10.9](https://datatracker.ietf.org/doc/html/draft-ietf-dkim-dkim2-spec-12#section-10.9), [§14.1](https://datatracker.ietf.org/doc/html/draft-ietf-dkim-dkim2-spec-12#section-14.1) and [§20](https://datatracker.ietf.org/doc/html/draft-ietf-dkim-dkim2-spec-12#section-20)
- [RFC 4732](https://www.rfc-editor.org/rfc/rfc4732.html), Internet Denial-of-Service Considerations
- [RFC 7208 §4.6.4](https://www.rfc-editor.org/rfc/rfc7208.html#section-4.6.4) and [RFC 9989 §4.10](https://www.rfc-editor.org/rfc/rfc9989.html#section-4.10), the limits on the questions of SPF and DMARC
- [ADR 0098](0098-a-dkim2-permerror-that-a-limit-decides-has-the-reason-limit-also-where-the-draft-gives-it-a-string.md), the reason of a PERMERROR that a limit decides

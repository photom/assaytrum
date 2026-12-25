# ADR 0075: From fields that DMARC can't read as one domain are a threat result

- Status: Accepted
- Date: 2026-12-06
- Affects: DMARC evaluation (DMC-002, ADS-005, ADS-012), the public DMARC types, the check results, the header limits (SAF-002), Authentication-Results, and the trace
- Supersedes: [ADR 0074](0074-a-from-field-that-gives-dmarc-no-single-readable-domain-is-a-threat-result.md)

## Context

RFC 9989 §5.3.1 takes the Author Domain from the RFC5322.From header field: "If zero or more than one domain is extracted from the RFC5322.From header field, then DMARC validation is not possible and the process terminates." RFC 7489 §6.6.1 lists messages with several From fields, several From addresses, or no From field, and says they "are typically rejected".

§11.5 of RFC 9989, "Denial of DMARC Processing Attacks", describes how an attacker uses that rule: "an attacker can craft messages with multiple RFC5322.From domains, including the spoofed domain, in an effort to bypass DMARC validation and get the fraudulent message to be displayed by the victim's Mail User Agent (MUA) with the spoofed domain successfully shown to the victim." The domain owner's `p=reject` then never applies. §11.5 asks the receiver "to recognize such messages as the threats they might be and handle them appropriately". It gives two ways. A receiver "may make a negative disposition decision for the message prior to and instead of its being subjected to DMARC processing", or it can "apply the DMARC mechanism to each domain found in the RFC5322.From field as the Author Domain and apply the most strict policy selected among the checks that fail", with a limit on the number of domains: "If not all Author Domains are processed, then the DMARC evaluation is incomplete." §4.2 says "A message without a single, properly formed RFC5322.From header field does not comply with [RFC5322], and handling such a message is outside of the scope of this specification."

Six kinds of message give DMARC no single readable domain:

- a From field that names more than one domain;
- more than one From field;
- a domain literal next to a readable domain;
- a domain with no lookup form;
- a From field that doesn't parse;
- a header section that reaches `header_fields`, `header_field_size` or `header_section_size` (SAF-002). The header section splitter stops there, so assaytrum can't rule out a second From field past the cut.

The sender controls every one of them, the size of the header section included. An attacker can pad the header section next to a spoofed From field until it reaches a header limit.

The second way of §11.5 needs an opt-in that evaluates each domain, and a limit on the number of domains.

A mail reader can show a domain for each of these messages. A reader may show `From: <ceo@bank.test`, which lacks its `>`, as a message from `bank.test`. A From field whose only mailboxes hold domain literals shows no domain that a domain owner could protect.

## Options considered

- (A) A distinct DMARC result marks such a message as a §11.5 threat, and assaytrum evaluates no policy for it. The verifying caller decides what to do, and the docs recommend rejecting it, the first way of §11.5.
- (B) assaytrum evaluates every readable domain, applies the strictest failing policy, and records in the trace which mailboxes it couldn't evaluate and that the evaluation is incomplete, the second way of §11.5.

## Decision

Option (A).

- These messages get the DMARC outcome `threat`:
  - a From field that names more than one domain, or several From fields that together do;
  - more than one From field, even when they name one domain;
  - a domain literal next to a readable domain;
  - a mailbox whose domain has no lookup form, alone or next to others;
  - a From field that doesn't parse, alone or next to others, including a field over the `comment_depth`, `mailboxes` or `address_size` limit;
  - a header section that reaches a header limit, with the limit named.
- The reason lists every case the From fields show. After a header limit, it also lists the cases of the From fields that the splitter read before it stopped. assaytrum evaluates no policy, asks no DNS question for DMARC, and gives no author domain.
- Three cases keep "not applied", since none of them shows a domain that a domain owner could protect:
  - no From field, with the reason `NoFrom`;
  - one From field with no mailbox, such as an empty group (RFC 6854), with the reason `NoMailbox`;
  - one From field that holds only domain literals, with the reason `DomainLiteral`.
- Two From fields of only domain literals get `threat` on the ground of RFC 5322 §3.6 alone, which allows exactly one From field. They show no domain that could be spoofed.
- assaytrum has no opt-in for evaluating several author domains and no limit on their number. `CheckResults::dmarc` holds at most one result, as an `Option`.
- A DMARC `permerror` with the reason `Limit` comes only from a limit that DMARC's own steps reach, such as `dns_questions`.
- Authentication-Results writes `dmarc=permerror reason="From field threat"` without `header.from`. RFC 9989 §9.2 and RFC 7489 §11.2 register no result for this case, and `permerror` is the registered result for an error that a later attempt won't fix.
- The trace records which From fields don't parse, every case the `dmarc.author` step found, the header limit when one stopped the splitter, and each mailbox with its domain as written, including a domain with no lookup form. The `dmarc.result` step has the outcome `threat` and cites RFC 9989 §11.5.
- The guide for verifying callers recommends rejecting a message whose DMARC outcome is `threat`.

Option (B) leaves three problems:

- A From field that doesn't parse still escapes. §11.5 offers the per-domain approach for "a syntactically valid multi-valued RFC5322.From field", and assaytrum can't name the domain a reader sees in a field that doesn't parse.
- §11.5 warns that evaluating many domains "will expose the Mail Receiver to a form of denial-of-service attack", and says that limiting the number of Author Domains avoids it. Once a limit exists, an attacker can put enough domains ahead of the spoofed one that assaytrum never evaluates it, and "the DMARC evaluation is incomplete". The verifying caller would then need to reject an incomplete result as well.
- It adds an opt-in, a limit, an incomplete result and their tests.

Option (A) gives the verifying caller one result to reject, whatever the attacker put in the From field or the header section. A header limit that ended DMARC as `permerror` would let a caller that rejects only `threat` pass a padded message, so a header limit is a threat case.

## Consequences

Positive:

- No From field that a reader can read as a protected domain ends as plain "not applied".
- The verifying caller rejects these messages by one outcome, as §11.5's first way describes, without parsing the From field itself.
- The check asks no DNS question for these messages, so a From field with many domains costs nothing, and assaytrum needs no limit on the number of author domains.
- Padding the header section until it reaches a header limit gives `threat`, not an error a caller might let through.

Negative:

- A verifying caller that ignores the `threat` outcome gets no policy for the message. For a domain literal next to a readable domain, that is weaker than ADR 0013, which applied DMARC to the readable domain, unless the caller rejects the threat.
- A message with two From fields that name one domain gets `threat`, though DMARC could evaluate that domain. RFC 5322 §3.6 allows exactly one From field.
- A U-label with an uppercase letter, such as `Bücher.test`, has no lookup form (ADS-002, DOM-004), so a From field that holds one gives `threat`.
- A legitimate message whose header section reaches a header limit gives `threat` too. A verifying caller avoids that by raising the header limits.
- assaytrum offers no evaluation of each domain, the second way of §11.5.

## References

- [RFC 9989 §4.2, §5.3.1, §9.2 and §11.5](https://www.rfc-editor.org/rfc/rfc9989.html#section-11.5)
- [RFC 7489 §6.6.1 and §11.2](https://www.rfc-editor.org/rfc/rfc7489.html#section-6.6.1)
- [RFC 5322 §3.4.1 and §3.6](https://www.rfc-editor.org/rfc/rfc5322.html#section-3.6)
- [RFC 5891 §5.4](https://www.rfc-editor.org/rfc/rfc5891.html#section-5.4)
- [Limits](../reference/design/limits.md)
- [ADR 0056](0056-authentication-results-map-each-typed-reason-to-one-result-value.md)
- [requirements.md: DMARC](https://github.com/photom/assaytrum/blob/79ffebc94d50d0ef5700e25e166422262d6f8d88/docs/reference/requirements.md#dmarc)

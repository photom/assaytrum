# ADR 0076: DMARC asks whether the author domain exists when `np` can change the policy, and needs the answer only when the result rests on it

- Status: Accepted
- Date: 2026-12-07
- Supersedes: [ADR 0050](0050-dmarc-asks-whether-the-author-domain-exists-when-np-can-change-the-policy-and-needs-the-answer-only-for-a-message-that-fails.md)
- Affects: DMARC policy discovery in RFC 9989 mode, the check's DNS questions, the DMARC result, the trace, and snapshots

## Context

RFC 9989 §4.7 defines the `np` tag, the policy for subdomains that don't exist. §3.2.13 says that a domain doesn't exist when "the response code received for a query for a domain name is NXDOMAIN", and that its subdomains don't exist either, as in RFC 8020. Appendix A.4 adds that any resource record makes a domain exist, and that a NODATA response means the name exists without records of the type asked. RFC 9989 doesn't say which query a receiver uses to test the author domain.

The questions of policy discovery don't answer it. They ask for TXT records at `_dmarc.` followed by the author domain and its parents (§4.10). An NXDOMAIN for `_dmarc.random123.void.invalid` says only that this name doesn't exist, and nothing about `random123.void.invalid`.

The test matters only in some cases. Under [ADR 0023](0023-dmarc-follows-rfc-9989-section-4-10-1-for-invalid-policy-tags-and-section-4-7-for-nonexistent-subdomains.md), a subdomain that exists takes `sp`, then `p`, and a subdomain that doesn't exist takes `np`, then `sp`, then `p`. If the DMARC Policy Record has no valid `np`, both cases take the same tag. If policy discovery finds a record at the author domain itself, that domain exists. RFC 7489 has no `np`.

The answer matters only for a message that fails. A message passes the DMARC mechanism check when an authenticated identifier aligns with the author domain (§5.3.5), and the policy applies only to a message that fails (§5.3.6). §5.3.6 also says that a message whose required DNS queries don't complete can neither pass nor fail. For a message with an aligned identifier, the question about the author domain isn't required, because its answer changes only the policy tag that would apply to a failure. DMC-011 already gives `temperror` for a missing public suffix only when the result depends on it.

Relaxed alignment compares organizational domains (§4.4), which a tree walk finds (§4.10.2), or in RFC 7489 mode a public suffix answer. When one that alignment needs is unknown, after a failed TXT question or a missing public suffix, alignment can't tell whether an identifier aligns, so assaytrum can't tell whether the message passes or fails, and the result is `temperror` (§5.3.6).

RFC 9989 erratum 8995, still Reported, proposes that a DNSSEC compact denial (RFC 9824) also proves that a name doesn't exist. [assaytrum#3](https://github.com/photom/assaytrum/issues/3) tracks it.

## Options considered

When to ask:
- (a) Ask one question at the author domain, only when the record that policy discovery found sits above the author domain and has a valid `np`.
- (b) Ask the question for every message, next to the first `_dmarc` question, once the header fields are complete.

For the type of the question: A, AAAA, MX or TXT. Any of them tells NXDOMAIN from NODATA.

What a temporary failure gives:
- (c) `temperror` for every message.
- (d) `temperror` only when no authenticated identifier aligns with the author domain. When one aligns, the result is `pass`, and it says that the policy tag couldn't be determined.

When the question fails and alignment can't tell whether an identifier aligns:
- (e) The result is `temperror` with alignment's reason, the organizational domain that is unknown, and the policy tag is undetermined.
- (f) The result is `temperror` with the failed A question as its reason.

## Decision

Options (a), (d) and (e), with an A question.

- In RFC 9989 mode, the check asks for A records at the author domain only when policy discovery found the DMARC Policy Record at a name above the author domain, and that record has a valid `np`. Otherwise `np` can't change the policy, and the check asks nothing. The question goes out as soon as policy discovery finds the record, so a milter can resolve it while the body arrives.
- An answer that the name doesn't exist (DNS-002) means the author domain doesn't exist, and `np` applies. An answer with records, or with no records of that type, means the author domain exists, and `sp` or `p` applies (ADR 0023).
- A temporary failure for the question gives `temperror` when no authenticated identifier aligns with the author domain, as a temporary failure during policy discovery does (GEN-005). When one aligns, the result is `pass` (§5.3.5). The result then says that the policy tag couldn't be determined, and it still lists each policy tag as published (REC-032).
- When the question fails and an organizational domain that relaxed alignment needs is unknown, the result is `temperror` with alignment's reason, and the policy tag is undetermined. The A answer matters only for a message that fails, and alignment can't tell whether this one does. The policy step records the outcome `undetermined` and doesn't decide the result.
- assaytrum counts only NXDOMAIN as proof, as RFC 9989 §3.2.13 says, until erratum 8995 is settled.
- The trace records the question, the answer and whether the author domain exists, or the temporary failure and whether the result needed the answer. A snapshot keeps the answer like any other.
- RFC 7489 mode asks no such question.

Option (b) adds a question to nearly every message, though the answer changes the policy only for records with `np`. Option (a) costs one more round of questions, after policy discovery, for the messages that need it. Resolvers often hold A records in their caches, so the question costs little. Option (c), which ADR 0046 chose, turns a message that passes into `temperror` over an answer that can't change its result. Option (f) would name as the reason a question whose answer the result may not need, while the unknown organizational domain decides it either way.

## Consequences

Positive:
- `np` applies as RFC 9989 defines it, with a question whose answer the trace shows.
- Most messages send no extra question.
- A message with an aligned identifier keeps its `pass` when the question fails.
- When alignment can't tell, the reason names the failure that decides the result.

Negative:
- A message whose policy depends on `np` waits for one more round of DNS.
- Under a wildcard record, every subdomain exists in DNS, so `np` never applies there.
- A DMARC result can name no policy tag, so a caller that logs the policy tag handles that case.

## References

- [RFC 9989 §3.2.13](https://www.rfc-editor.org/rfc/rfc9989.html#section-3.2.13), [§4.7](https://www.rfc-editor.org/rfc/rfc9989.html#section-4.7), [§4.10](https://www.rfc-editor.org/rfc/rfc9989.html#section-4.10), [§5.3.5](https://www.rfc-editor.org/rfc/rfc9989.html#section-5.3.5), [§5.3.6](https://www.rfc-editor.org/rfc/rfc9989.html#section-5.3.6) and [Appendix A.4](https://www.rfc-editor.org/rfc/rfc9989.html#appendix-A.4)
- [RFC 8020 §2](https://www.rfc-editor.org/rfc/rfc8020.html#section-2)
- [RFC 9989 erratum 8995](https://www.rfc-editor.org/errata/eid8995) and [assaytrum#3](https://github.com/photom/assaytrum/issues/3)
- [RFC 9989 §4.4](https://www.rfc-editor.org/rfc/rfc9989.html#section-4.4) and [§4.10.2](https://www.rfc-editor.org/rfc/rfc9989.html#section-4.10.2)
- [ADR 0023](0023-dmarc-follows-rfc-9989-section-4-10-1-for-invalid-policy-tags-and-section-4-7-for-nonexistent-subdomains.md)
- [requirements.md: DMARC, DNS records](https://github.com/photom/assaytrum/blob/79ffebc94d50d0ef5700e25e166422262d6f8d88/docs/reference/requirements.md#dns-records)

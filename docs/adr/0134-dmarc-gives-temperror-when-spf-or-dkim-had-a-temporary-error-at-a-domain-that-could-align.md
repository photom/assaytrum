# ADR 0134: DMARC gives `temperror` when SPF or DKIM had a temporary error at a domain that could align

- Status: Accepted
- Date: 2026-12-25
- Affects: the DMARC result and its reasons in both modes, the questions of relaxed alignment, the trace, Authentication-Results fields, the demo, and what the verifying caller does with `temperror`

## Context

DMARC passes when an authenticated identifier aligns with the author domain (RFC 9989 §5.3.5). SPF and DKIM give those identifiers, and each can end without an answer: SPF with `temperror` (RFC 7208 §2.6.6), and a DKIM signature with TEMPFAIL when its key can't be fetched (RFC 6376 §6.1.2). This record calls such a result an unfinished result.

A message whose only hope of passing was an unfinished result hasn't failed. Two specifications say so:

- RFC 9989 §5.3.6: "If one or more DNS queries required to perform DMARC validation on the message do not complete due to temporary or permanent DNS errors, the message cannot be considered to pass or fail the DMARC mechanism check." The policy of the domain owner then can't be applied.
- RFC 7489 §6.6.2: if neither mechanism passes for an aligned identifier "and one or both of them fail due to a temporary error, the Receiver evaluating the message is unable to conclude that the DMARC mechanism had a permanent failure; they therefore cannot apply the advertised DMARC policy".

GEN-005 asks for the same: a temporary DNS failure never turns into a pass or a fail.

The sender chooses the MAIL FROM domain and the `d=` and `s=` of each signature. A sender can add a signature with `d=x.attacker.test`, whose key question fails because the sender runs the DNS of `attacker.test`. If any unfinished result gave `temperror`, that signature would turn every `fail` into `temperror`. [ADR 0077](0077-the-caller-answers-public-suffix-questions-in-rfc-7489-mode-and-relaxed-alignment-asks-only-about-identifiers-that-can-align.md) prevents this for identifiers that passed: alignment asks only about the ones that can align.

SPF and DKIM also end with permanent errors, `permerror` (RFC 7208 §2.6.7) and PERMFAIL. RFC 9989 §5.3.6 names "temporary or permanent DNS errors" together, so this record has to say which of the two rules a permanent error falls under.

## Options considered

What an unfinished result does when no aligned identifier passed:

- (a) Nothing. The message fails, as if SPF or DKIM had said no.
- (b) It gives `temperror`, whatever its domain.
- (c) It gives `temperror` when its domain could align with the author domain.

How to find out whether its domain could align in relaxed mode:

- (d) Compare the organizational domains of both, as for an identifier that passed.
- (e) Find the author domain's organizational domain, and ask whether the unfinished result's domain is that domain or below it.

What a permanent error does:

- (f) It gives no identifier, so the message fails unless another identifier aligns.
- (g) It gives `temperror` or `permerror`, as RFC 9989 §5.3.6 could be read.

## Decision

Options (c), (e) and (f), in both modes.

When DMARC has no aligned identifier that passed, it looks at each unfinished result:

- In strict mode, the result could align when its domain is the author domain.
- In relaxed mode, it could align when its domain is the author domain, or is the author domain's organizational domain or below it. A domain that ends in a different label from the author domain can't align.
- assaytrum finds the author domain's organizational domain for this, and asks nothing about the unfinished result's domain.
- When the author domain's organizational domain is unknown, assaytrum can't tell whether the result could align.
- When an identifier that passed has the author domain itself, the message passes whatever the unfinished results are, so assaytrum asks nothing for them.

DMARC's result is the first of these that holds:

1. `pass`, when an identifier that passed aligns.
2. `temperror` with the reason `UnfinishedResult`, when an unfinished result could align. The reason names the first one by its position in the trace, SPF before DKIM.
3. The result for an unknown organizational domain, when an identifier or an unfinished result needed it: `temperror`, or `permerror` when the check refused the question.
4. `fail`.

In cases 2 and 3 assaytrum can't tell whether the message fails, so the result doesn't rest on the question whether the author domain exists. If that question fails, the policy tag is undetermined, as [ADR 0076](0076-dmarc-asks-whether-the-author-domain-exists-when-np-can-change-the-policy-and-needs-the-answer-only-when-the-result-rests-on-it.md) says for case 3.

The rules read the SPF and DKIM results alone. They are the same for results of this check and for earlier results that the verifying caller passes.

A permanent error gives no identifier and isn't an unfinished result, so a message with an SPF `permerror` and nothing else that aligns gets `fail`:

- RFC 9989 §5.3.6 speaks of queries that "do not complete". Behind a `permerror` the queries completed, and "the domain's published records could not be correctly interpreted" (RFC 7208 §2.6.7). Behind a PERMFAIL the key record is missing or unusable, and the signature "failed and should not be reconsidered" (RFC 6376 §6.1).
- A query that doesn't complete reaches assaytrum as a temporary failure whatever caused it, because an answer is a list of records, no records, a name that doesn't exist, or a temporary failure (DNS-002). SPF and DKIM then give an unfinished result.
- §5.3.5 makes a message fail when it has no authenticated identifier that aligns.
- A later attempt gives the same result until the owner of the record changes it, so a message deferred for a permanent error would come back for days and never get an answer.
- RFC 7489 §6.6.2 keeps the advertised policy from applying only after a temporary error, and leaves a permanent DNS error to the receiver. The verifying caller still sees the `permerror` in the SPF result.

A limit of the check, such as `dns_question_count`, also ends SPF with `permerror` and a signature with PERMFAIL. The sender decides how many questions its records and signatures need, so a limit doesn't give `temperror` either.

assaytrum reports the `temperror`, and the verifying caller decides what happens to the message (GEN-006). The documentation tells it to defer the message with a 4xx reply, which RFC 9989 §7.2 calls the best way when a receiver can't apply the policy, and never to treat the message as if it had passed.

Option (a) contradicts both specifications: one unanswered DNS question makes a caller that applies `p=reject` reject a good message. Option (b) lets a sender escape the policy of any domain. Option (d) asks for `_dmarc` records at names below a domain whose DNS has just failed to answer, so the check would wait for more questions that probably fail, and a failure there gives `temperror` too. Option (g) lets a sender escape for good with a subdomain whose SPF record is broken, because no later attempt changes the result.

## Consequences

Positive:
- A DNS outage at the domain of a good message gives `temperror`, and a caller that defers accepts the message once DNS answers again.
- An unfinished result outside the author domain's organizational domain can't change `fail`, and assaytrum asks nothing about its domain.
- The reason and the trace name the SPF or DKIM result to look at.

Negative:
- A sender can still get `temperror` in place of `fail`: it names a subdomain of the author domain whose DNS is broken, or a selector whose name nobody answers for. A caller that treats `temperror` as a pass lets such a message in, so the threat model and the guide warn about it.
- A message with an unfinished result at another domain below the same last label waits for the walk or the suffix answer that finds the author domain's organizational domain.
- With option (e), a record with `psd=n` between the two domains, which would keep the result from ever aligning, gives `temperror` where a later attempt gives `fail`.

## References

- [RFC 9989 §5.3.5](https://www.rfc-editor.org/rfc/rfc9989.html#section-5.3.5), [§5.3.6](https://www.rfc-editor.org/rfc/rfc9989.html#section-5.3.6), [§4.10.2](https://www.rfc-editor.org/rfc/rfc9989.html#section-4.10.2) and [§7.2](https://www.rfc-editor.org/rfc/rfc9989.html#section-7.2)
- [RFC 7489 §6.6.2](https://www.rfc-editor.org/rfc/rfc7489.html#section-6.6.2)
- [RFC 7208 §2.6.6](https://www.rfc-editor.org/rfc/rfc7208.html#section-2.6.6) and [§2.6.7](https://www.rfc-editor.org/rfc/rfc7208.html#section-2.6.7)
- [RFC 6376 §6.1](https://www.rfc-editor.org/rfc/rfc6376.html#section-6.1) and [§6.1.2](https://www.rfc-editor.org/rfc/rfc6376.html#section-6.1.2)
- [requirements.md: DMARC](https://github.com/photom/assaytrum/blob/79ffebc94d50d0ef5700e25e166422262d6f8d88/docs/reference/requirements.md#dmarc), GEN-005 and DNS-002
- [Handle DMARC temporary errors](../how-to/handle-dmarc-temporary-errors.md)

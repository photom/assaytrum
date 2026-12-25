# Handle DMARC temporary errors

Use this guide when your program acts on assaytrum's DMARC result, for example a milter that decides whether to accept a message. A DMARC result with the outcome `temperror` says that assaytrum couldn't find out whether the message passes or fails, because something it needed didn't answer. RFC 9989 §5.3.6 says that such a message "cannot be considered to pass or fail", so the policy of the domain owner doesn't apply to it. The steps are yours to take ([ADR 0134](../adr/0134-dmarc-gives-temperror-when-spf-or-dkim-had-a-temporary-error-at-a-domain-that-could-align.md)).

## Contents

- [What kept DMARC from an answer](#what-kept-dmarc-from-an-answer)
- [Defer the message](#defer-the-message)
- [Never treat it as a pass](#never-treat-it-as-a-pass)
- [When you can't defer](#when-you-cant-defer)
- [Related](#related)

## What kept DMARC from an answer

Read the reason of the result:

| Reason | What happened | Where to look |
|---|---|---|
| `TemporaryFailure` | A DNS question of DMARC itself failed | The reason names the question |
| `UnfinishedResult` | No aligned identifier passed, and SPF or a DKIM signature had a temporary error at a domain that could have aligned | The reason holds the position of the SPF or DKIM result. Its own reason names the question that failed |
| `SuffixUnavailable` | In RFC 7489 mode, your program had no public suffix for a domain | The [list that your program answers from](answer-public-suffix-questions.md). A later attempt helps only after you fix it |

SPF and DKIM can have temporary errors while DMARC gives another outcome. An aligned identifier that passed gives `pass` whatever else failed. A result at a domain that can't align, such as a signature of a mailing list, leaves `fail` as it is.

## Defer the message

1. If your program answers during the SMTP session, reply to the message with a 4xx code. RFC 9989 §7.2 says that deferring "is best done with a 4xy SMTP reply code". When SPF had the temporary error, RFC 7208 §8.6 asks for 451 and the enhanced status code 4.4.3.
2. Keep no result. The sending server tries again (RFC 5321 §4.5.4.1), and your program then checks the message from the start with new DNS answers.

A sending server retries for days before it gives up, so a short DNS outage delays the message and doesn't lose it. If the outage lasts longer, the sender learns from its own server that the message wasn't delivered.

## Never treat it as a pass

A sender can cause this result on purpose. It writes your bank's domain into the From field. In MAIL FROM it names a subdomain of the bank whose DNS is broken, or it adds a DKIM signature with a selector below the bank's domain that nobody answers for. SPF or DKIM then can't finish, at a domain that could align. assaytrum has no way to tell such a message from a good one during an outage.

If you accept every message with `temperror`, that sender gets past `p=reject`. A deferred message stays out for as long as the DNS name doesn't answer.

## When you can't defer

If your program sees the message after your server has accepted it, treat it as a message that DMARC didn't authenticate. Quarantine it or give it to your other filters, and don't show the author domain as verified. RFC 9989 §5.3.6 leaves the handling to you, because the policy of the domain owner can't be applied.

Don't reject the message with a 5xx reply for `temperror` alone. The sending server then stops trying, and a good message is lost to a short DNS outage.

## Related

- [Requirements: DMARC](../reference/requirements.md#dmarc), DMC-013
- [DMARC design: Unfinished results](../reference/design/dmarc.md#unfinished-results)
- [Answer DNS questions](answer-dns-questions.md), for the failures that your resolver reports
- [Handle DMARC test modes](handle-dmarc-test-modes.md) and [Handle DMARC threats](handle-dmarc-threats.md)
- [RFC 9989 §5.3.6](https://www.rfc-editor.org/rfc/rfc9989.html#section-5.3.6) and [§7.2](https://www.rfc-editor.org/rfc/rfc9989.html#section-7.2)
- [RFC 7489 §6.6.2](https://www.rfc-editor.org/rfc/rfc7489.html#section-6.6.2)

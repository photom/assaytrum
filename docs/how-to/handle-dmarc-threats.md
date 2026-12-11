# Handle DMARC threats

Use this guide when your program acts on assaytrum's DMARC result, for example a milter that decides whether to reject a message. A DMARC result with the outcome `threat` marks a message whose From fields give no single domain that DMARC can evaluate. RFC 9989 §11.5 calls this a denial of DMARC processing attack. assaytrum evaluates no policy for such a message ([ADR 0075](../adr/0075-from-fields-that-dmarc-cant-read-as-one-domain-are-a-threat-result.md)), so these steps are yours to take.

## Contents

- [Why these messages are threats](#why-these-messages-are-threats)
- [What the result tells you](#what-the-result-tells-you)
- [Reject the message](#reject-the-message)
- [Related](#related)

## Why these messages are threats

An attacker who wants to spoof a domain with `p=reject` can put a second address, a second From field, or an address you can't parse next to the spoofed one. RFC 9989 §5.3.1 then lets DMARC stop, and the domain owner's policy never applies. The attacker can also pad the header section until it reaches one of assaytrum's header limits, so that assaytrum stops reading before it can rule out a second From field. Either way, the reader's mail program can still show the spoofed domain.

## What the result tells you

The result has no author domain, no policy tag and no alignment. Its reason lists each case the From fields show:

- more than one domain, in one From field or across several
- more than one From field, even with one domain
- a domain literal next to a domain that isn't a literal
- a domain with no lookup form
- a From field that doesn't parse, including one over the `comment_depth`, `mailbox_count` or `address_size` limit
- a header section that reached `header_field_count`, `header_field_size` or `header_section_size`, with the limit named

The trace names each From field and mailbox, and which From fields don't parse, so you can see what the sender wrote.

A message with no From field, a group with no address, or one From field with only domain literals isn't a threat. It shows no domain that a domain owner could protect, and assaytrum reports that DMARC wasn't applied.

A legitimate message with a very large header section also gets `threat` when it reaches a header limit. If such mail reaches you, raise the header limits in the check's `Limits` ([Limits](../reference/design/limits.md#limits-of-a-check-or-a-signing)).

## Reject the message

RFC 9989 §11.5 allows you to "make a negative disposition decision for the message prior to and instead of its being subjected to DMARC processing", and RFC 7489 §6.6.1 reports that such messages "are typically rejected". Reject a message whose DMARC outcome is `threat`, or quarantine it if you can't reject at your stage of delivery. If you accept it, no domain owner's policy has run on it.

RFC 7489 §6.6.1 reports that messages with no From field "are typically rejected, since that form is forbidden under RFC 5322". The reason `NoFrom` lets you reject them too. The same list says that a From field with no meaningful domain, such as an empty group, is "typically ignored", so the RFC gives no such ground for `NoMailbox`.

## Related

- [Requirements: DMARC](../reference/requirements.md#dmarc)
- [DMARC design: Author domain](../reference/design/dmarc.md#author-domain)
- [Handle DMARC test modes](handle-dmarc-test-modes.md)
- [RFC 9989 §5.3.1](https://www.rfc-editor.org/rfc/rfc9989.html#section-5.3.1) and [§11.5](https://www.rfc-editor.org/rfc/rfc9989.html#section-11.5)
- [RFC 7489 §6.6.1](https://www.rfc-editor.org/rfc/rfc7489.html#section-6.6.1)

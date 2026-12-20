# ADR 0104: DKIM signing writes d= and s= in U-labels only when the header section already holds UTF-8

- Status: Accepted
- Date: 2026-12-20
- Affects: VAL-220 and VAL-221 of `Signing::new`, and the `d=` and `s=` of each DKIM-Signature field that a signing writes

## Context

RFC 6376 §3.5 says that IDNs in the `d=`, `i=` and `s=` tags of a DKIM-Signature field MUST be A-labels. RFC 8616 §5 relaxes this only for internationalized message header fields (RFC 6532), where IDNs SHOULD be U-labels and A-labels remain valid. The hash then uses the domain name in the form it has in the header field.

RFC 8616 §5 doesn't say how a signer tells a message with internationalized header fields. The signing caller gives the domain and the selector in `DkimSigning` before the message arrives, so `Signing::new` can't tell which form the field needs. The signing reads the whole header section before it writes the field. On the verifying side, assaytrum reads every DKIM-Signature field with UTF-8 allowed, because a field that holds UTF-8 is itself an internationalized header field (RFC 6532 §3).

## Options considered

- (a) `Signing::new` accepts A-labels or U-labels in the domain and the selector. The signing writes them as given when the message has internationalized header fields, and in A-labels otherwise.
- (b) `Signing::new` accepts both forms, and the field always carries A-labels.
- (c) `Signing::new` refuses any domain or selector with an octet outside ASCII, so the signing caller passes A-labels.

## Decision

Option (a). The maintainer chose it, with this test for the message: a message has internationalized header fields when the header section that the signing caller gives holds an octet outside ASCII. The DKIM-Signature field that the signing writes doesn't count.

- VAL-220 reads `DkimSigning.domain` and VAL-221 reads `DkimSigning.selector` with UTF-8 allowed, as the verifier reads `d=` and `s=`. Each needs a lookup form, and so does the key name that they make together.
- The A-label form of a domain or a selector is its lookup form ([ADR 0012](0012-assaytrum-converts-domain-names-to-a-labels-with-its-own-rfc-5891-code.md)).
- The header hash covers `d=` and `s=` in the form that the field carries.

The test errs on the safe side both ways. A header section in ASCII always gets A-labels, which RFC 6376 §3.5 requires. A header section that already holds UTF-8 is an RFC 6532 message, whether or not `d=` adds more.

## Consequences

Positive:
- A message with internationalized header fields gets U-labels, as RFC 8616 §5 recommends, and every other message gets the A-labels that RFC 6376 §3.5 requires.
- The signing caller can give a domain or a selector in either form.

Negative:
- Two messages signed with the same options can carry `d=` and `s=` in different forms.
- A message whose header section holds UTF-8 only in a field that the signature doesn't cover still gets U-labels.

## References

- [RFC 6376 §3.5](https://www.rfc-editor.org/rfc/rfc6376.html#section-3.5)
- [RFC 8616 §5](https://www.rfc-editor.org/rfc/rfc8616.html#section-5)
- [RFC 6532 §3](https://www.rfc-editor.org/rfc/rfc6532.html#section-3)
- [ADR 0012](0012-assaytrum-converts-domain-names-to-a-labels-with-its-own-rfc-5891-code.md), the lookup form
- [DKIM](../reference/design/dkim.md#signing)

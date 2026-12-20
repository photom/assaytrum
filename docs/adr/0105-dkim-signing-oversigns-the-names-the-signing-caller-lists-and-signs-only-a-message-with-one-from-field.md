# ADR 0105: DKIM signing oversigns the names the signing caller lists, and signs only a message with one From field

- Status: Accepted
- Date: 2026-12-20
- Affects: `DkimSigning.oversign`, VAL-229 of `Signing::new`, the `h=` of each DKIM-Signature field that a signing writes, and `SignatureError`

## Context

`DkimSigning.oversign` was one flag that oversigned every name in `DkimSigning.headers`: `h=` named each field once more than the message had it, so a field of that name added later breaks the signature (RFC 6376 §8.15). The flag was off by default, although THR-005 says that assaytrum's own signatures oversign.

The default list of names to sign holds the Resent-* fields, which RFC 5322 §3.6.6 says are added when a user reintroduces a message, and the List-* fields, which a mailing list adds (RFC 6377 §3.3). With the flag on, either addition breaks the signature.

Three more points about `h=` were open:

- RFC 6376 §3.5 compares header field names without regard to case, so `From` and `from` in `DkimSigning.headers` name the same fields. The design didn't say whether such a name counts once or once per listing, or in which case `h=` writes it.
- RFC 6376 §5.4 says From MUST be included in `h=`, and §3.5 says the list MUST NOT be empty. A message with no From field breaks both, because `h=` names only the listed fields that the message has, plus the oversigned ones.
- RFC 5322 §3.6 allows exactly one From field. DMARC can't evaluate a message with no From domain or with more than one (RFC 9989 §5.3.1), and RFC 7489 §6.6.1 says such messages are typically rejected.

## Options considered

For oversigning:

- (a) Keep the flag, off by default.
- (b) A list of names to oversign, with a default that leaves out the fields that a resender or a list adds.

For a name that the oversign list holds and the list to sign doesn't, or that is DKIM-Signature:

- (c) `Signing::new` refuses it.
- (d) The signing ignores it.

For a message without exactly one From field:

- (e) Sign it, and name `from` in `h=` anyway.
- (f) Stop DKIM signing with an error.

## Decision

Options (b), (c) and (f). The maintainer chose them.

- `DkimSigning.oversign` is a list of names. The default is From, Reply-To, Subject, To and Cc. Adding one of these fields changes who the message claims to come from, whom it addresses, or what it says (RFC 6376 §8.15).
- VAL-229: each name in `oversign` is a name of `headers`, compared without regard to case, and isn't DKIM-Signature. Otherwise `Signing::new` gives `signing_options.oversign_invalid`, with the place of the entry and the name. An extra `dkim-signature` would select the new signature's own field at verification and break it (DKS-006, [ADR 0028](0028-dkim-h-selection-counts-the-signatures-own-dkim-signature-field.md)). The signing side stays strict, so a name that the signing can't oversign is a configuration error.
- A name in `oversign` that the message lacks is still oversigned: `h=` names it once, so a field of that name can't be added later.
- A name listed more than once counts once, and keeps the place of its first listing. `h=` names each field as often as the message has it, plus one when it is oversigned, and writes the names in ASCII lowercase.
- DKIM signing stops unless the header section holds exactly one From field. The error is `SignatureError::FromCount`, code `signature.from_count`, with the count of From fields, raised at the end of the header section. The reason doesn't depend on oversigning: a message without exactly one From field breaks RFC 5322 §3.6, and DMARC can't evaluate it, so a signature over it serves no one.

## Consequences

Positive:
- A From, Reply-To, Subject, To or Cc field added after signing breaks the signature by default, so THR-005 holds as written.
- A resender or a mailing list can still add Resent-* and List-* fields without breaking the signature.
- `h=` never comes out empty and always names `from`, as RFC 6376 §3.5 and §5.4 require.

Negative:
- A signing caller who wants every listed field oversigned has to repeat the list in `oversign`.
- A message with no From field or with several gets no DKIM signature, even when the signing caller wants one.

## References

- [RFC 6376 §3.5](https://www.rfc-editor.org/rfc/rfc6376.html#section-3.5)
- [RFC 6376 §5.4](https://www.rfc-editor.org/rfc/rfc6376.html#section-5.4)
- [RFC 6376 §8.15](https://www.rfc-editor.org/rfc/rfc6376.html#section-8.15)
- [RFC 5322 §3.6](https://www.rfc-editor.org/rfc/rfc5322.html#section-3.6) and [§3.6.6](https://www.rfc-editor.org/rfc/rfc5322.html#section-3.6.6)
- [RFC 6377 §3.3](https://www.rfc-editor.org/rfc/rfc6377.html#section-3.3)
- [RFC 7489 §6.6.1](https://www.rfc-editor.org/rfc/rfc7489.html#section-6.6.1)
- [RFC 9989 §5.3.1](https://www.rfc-editor.org/rfc/rfc9989.html#section-5.3.1)
- [ADR 0028](0028-dkim-h-selection-counts-the-signatures-own-dkim-signature-field.md)
- [DKIM](../reference/design/dkim.md#signing)

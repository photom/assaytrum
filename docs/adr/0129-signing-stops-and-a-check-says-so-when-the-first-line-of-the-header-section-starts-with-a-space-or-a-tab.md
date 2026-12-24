# ADR 0129: Signing stops, and a check says so, when the first line of the header section starts with a space or a tab

- Status: Accepted
- Date: 2026-12-24
- Affects: `SignatureError`, DKIM signing and DKIM2 signing, `CheckResults`, and what the verifying caller does before it adds an Authentication-Results field

## Context

A caller puts new header fields above the first line of the header section: the signing caller its signature fields, and the verifying caller an Authentication-Results field, which RFC 8601 §4.1 puts at the top of the message. A valid header section starts with a field name, but a broken or hostile one can start with a line such as ` AAAA`. RFC 5322 §2.2.3 folds a field by putting a CRLF in front of a space or a tab, so that line becomes part of the new field above it.

For a signature field, the effect depends on the line:

- A line that breaks the grammar of the new field makes the signature a syntax error.
- With a line such as ` ; x=1`, the field stays valid, and gets a tag that the signature doesn't cover. Every verifier fails the signature.
- A line of only white space leaves a DKIM signature with `relaxed` header canonicalization intact, and a DKIM2 signature too, because both forms remove that white space. A `simple` DKIM signature fails.

In each case, a signing that doesn't look at the line reports success. RFC 6376 §3.8 says that "Signers and Verifiers SHOULD take reasonable steps to ensure that the messages they are processing are valid according to [RFC5322]".

For an Authentication-Results field, a line such as ` ; dmarc=pass` adds a result that the sender chose to the field of the verifying caller. `AuthenticationResults::generate` takes the results of a check and never sees the message. The check has the header section, unless its only kinds are SPF kinds, which read the envelope alone.

## Options considered

For signing:

- (a) DKIM signing and DKIM2 signing both stop with an error of its own for any such line.
- (b) As (a), but a line of only white space doesn't stop DKIM signing with `relaxed` header canonicalization, or DKIM2 signing.
- (c) Sign, and tell the signing caller about the case.

For a check:

- (d) The reference of `generate` tells the verifying caller to look at the first line of the message.
- (e) `CheckResults` says whether the line starts that way, and the reference of `generate` points to that field.
- (f) As (e), and `generate` returns an error for such a message.

## Decision

Options (a) and (e). The maintainer chose both.

- When the first line of the header section starts with a space or a tab, each kind of signing stops at the end of the header section with `SignatureError::FirstLineFolded`, code `signature.first_line_folded`.
- A header limit comes first, because the header section isn't complete then. Every other check of the header section comes later.
- `CheckResults::first_line_folded` holds `Some(true)` for such a header section and `Some(false)` for any other, also when a header limit stopped the check. It holds `None` when the check took no header section, which is the case for a check with only SPF kinds. The verifying caller then looks at the line itself.
- The line changes no result of the check. The verifying caller decides what to do with the message (GEN-006).

Option (b) depends on the canonicalization, and RFC 5322 §3.2.2 forbids a folded line of only white space anyway: only its obsolete syntax (§4.2) has one. With option (c), the signing caller learns about the failed signatures from the receivers.

With option (d), each verifying caller has to know the rule and read the message for it, although the check has read that line already. With option (f), `generate` would refuse a field that is safe when the verifying caller puts another field between the two.

## Consequences

Positive:

- No signature goes out that the message itself breaks.
- The rule is one look at the first octet, the same for a check, for both kinds of signing and for every canonicalization.
- The verifying caller learns about the line from the value that it passes to `generate`, at every trace level.

Negative:

- A message whose header section starts with a line of only white space gets no signature, although some signatures would survive.
- A verifying caller that doesn't read `first_line_folded` lets a sender write into its Authentication-Results field.

## References

- [RFC 5322 §2.2.3](https://www.rfc-editor.org/rfc/rfc5322.html#section-2.2.3), [§3.2.2](https://www.rfc-editor.org/rfc/rfc5322.html#section-3.2.2) and [§4.2](https://www.rfc-editor.org/rfc/rfc5322.html#section-4.2)
- [RFC 6376 §3.4](https://www.rfc-editor.org/rfc/rfc6376.html#section-3.4), [§3.5](https://www.rfc-editor.org/rfc/rfc6376.html#section-3.5) and [§3.8](https://www.rfc-editor.org/rfc/rfc6376.html#section-3.8)
- [RFC 8601 §4.1](https://www.rfc-editor.org/rfc/rfc8601.html#section-4.1)
- [draft-ietf-dkim-dkim2-spec-12 §12.8](https://datatracker.ietf.org/doc/html/draft-ietf-dkim-dkim2-spec-12#section-12.8)
- [DKIM](../reference/design/dkim.md#signing), [DKIM2](../reference/design/dkim2.md#signing) and [Authentication-Results](../reference/design/authentication-results.md#values)

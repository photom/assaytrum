# ADR 0115: Signing stops when the first line of the header section starts with a space or a tab

- Status: Superseded by ADR 0129
- Date: 2026-12-23
- Affects: `SignatureError`, DKIM signing and DKIM2 signing, and what the verifying caller checks before it adds an Authentication-Results field

## Context

The signing caller puts the new header fields above the first line of the header section. A valid header section starts with a field name, but a broken or hostile one can start with a line such as ` AAAA`. RFC 5322 §2.2.3 folds a field by putting a CRLF in front of a space or a tab, so that line becomes part of the new field above it, after the field was signed.

What happens then depends on the line:

- A line that breaks the grammar of the new field makes the signature a syntax error.
- With a line such as ` ; x=1`, the field stays valid, and gets a tag that the signature doesn't cover. Every verifier fails the signature.
- A line of only white space leaves a DKIM signature with `relaxed` header canonicalization intact, and a DKIM2 signature too, because both forms remove that white space. A `simple` DKIM signature fails.

In each case, signing itself reports success. RFC 6376 §3.8 says that "Signers and Verifiers SHOULD take reasonable steps to ensure that the messages they are processing are valid according to [RFC5322]".

DKIM2 signing already reads the new fields together with the header section below them, so it notices a line that breaks their grammar. It doesn't notice one that keeps it.

An Authentication-Results field has the same problem. With a line such as ` ; dmarc=pass`, the sender adds a result to the field that the verifying caller puts on top.

## Options considered

- (a) DKIM signing and DKIM2 signing both stop with an error of its own for any such line.
- (b) As (a), but a line of only white space doesn't stop DKIM signing with `relaxed` header canonicalization, or DKIM2 signing.
- (c) Sign, and tell the signing caller about the case.

## Decision

Option (a). The maintainer chose it.

- When the first line of the header section starts with a space or a tab, each kind of signing stops at the end of the header section with `SignatureError::FirstLineFolded`, code `signature.first_line_folded`.
- A header limit comes first, because the header section isn't complete then. Every other check of the header section comes later.
- `AuthenticationResults::generate` takes the results of a check and never sees the message. Its reference tells the verifying caller to look at the line below the new field.

Option (b) depends on the canonicalization, and RFC 5322 §3.2.2 forbids a folded line of only white space anyway: only its obsolete syntax (§4.2) has one. With option (c), the signing caller learns about the failed signatures from the receivers.

## Consequences

Positive:

- No signature goes out that the message itself breaks.
- The rule is one look at the first octet, the same for both kinds of signing and every canonicalization.

Negative:

- A message whose header section starts with a line of only white space gets no signature, although some signatures would survive.
- A verifying caller that skips the look at the first line lets a sender write into its Authentication-Results field.

## References

- [RFC 5322 §2.2.3](https://www.rfc-editor.org/rfc/rfc5322.html#section-2.2.3), [§3.2.2](https://www.rfc-editor.org/rfc/rfc5322.html#section-3.2.2) and [§4.2](https://www.rfc-editor.org/rfc/rfc5322.html#section-4.2)
- [RFC 6376 §3.4](https://www.rfc-editor.org/rfc/rfc6376.html#section-3.4), [§3.5](https://www.rfc-editor.org/rfc/rfc6376.html#section-3.5) and [§3.8](https://www.rfc-editor.org/rfc/rfc6376.html#section-3.8)
- [draft-ietf-dkim-dkim2-spec-09 §12.8](https://datatracker.ietf.org/doc/html/draft-ietf-dkim-dkim2-spec-09#section-12.8)
- [DKIM](../reference/design/dkim.md#signing) and [DKIM2](../reference/design/dkim2.md#signing)

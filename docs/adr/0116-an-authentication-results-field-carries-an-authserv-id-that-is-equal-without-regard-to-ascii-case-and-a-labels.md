# ADR 0116: An Authentication-Results field carries an authserv-id that is equal without regard to ASCII case and A-labels

- Status: Accepted
- Date: 2026-12-23
- Affects: `AuthenticationResults::carries_authserv_id` and `AuthservId`

## Context

An MTA must delete each Authentication-Results field that claims, by its authserv-id, to come from inside the MTA's trust boundary and didn't (RFC 8601 §5). `carries_authserv_id` tells the verifying caller which fields carry its authserv-id. A forged field that it misses stays in the message, and a mail program or a later filter may trust it.

RFC 8601 says little about the comparison:

- In an internationalized message, "this test is done after converting A-labels into U-labels" (§5).
- The authserv-id is any string, and common practice is a DNS domain name (§2.5). The RFC names no rule for letter case. Domain names compare without regard to the case of ASCII letters (RFC 4343 §3).

A sender chooses the whole field. It can write `MX.void.test` for `mx.void.test`, and it can break the grammar after the authserv-id, so that a parser of the whole field gives only an error.

## Options considered

For letter case:

- (a) Compare ASCII letters without regard to case.
- (b) Compare the octets.

For a field that breaks the grammar:

- (c) Read up to the authserv-id, and ignore what follows it.
- (d) Read the whole field, and give an error when it doesn't parse.

## Decision

Options (a) and (c). The maintainer chose (a).

- Two authserv-ids are equal when they have the same labels in the same order. Quotes and the backslash of a quoted-pair don't count. A label is a part between two dots.
- Each A-label counts as the U-label that it encodes, in every message. ASCII letters then compare without regard to case.
- A label of the field that begins with `xn--` and isn't an A-label compares as written. The verifying caller's own authserv-id holds none (VAL-702).
- The value is read up to the authserv-id. What follows it, octets that aren't UTF-8 included, changes nothing.
- A field with no readable authserv-id gives `authres.syntax`. The verifying caller decides what to do with it (GEN-006).

With option (b), `MX.void.test` passes, and a later filter that ignores case trusts it. With option (d), a sender can turn each answer into an error, and a verifying caller that ignores errors keeps the forged field.

## Consequences

Positive:

- A forged field is found in either form of its labels, in any letter case, and with any text after the authserv-id.
- The answer doesn't depend on whether the message is internationalized, so the verifying caller doesn't have to say.

Negative:

- Two authserv-ids that differ only in the case of ASCII letters count as one.
- Letters outside ASCII compare as written: `"Ü.void.test"` doesn't match `"ü.void.test"`. RFC 5892 disallows `Ü` in a U-label (§2.2, §3), so the first names no domain.

## References

- [RFC 8601 §2.2](https://www.rfc-editor.org/rfc/rfc8601.html#section-2.2), [§2.5](https://www.rfc-editor.org/rfc/rfc8601.html#section-2.5) and [§5](https://www.rfc-editor.org/rfc/rfc8601.html#section-5)
- [RFC 4343 §3](https://www.rfc-editor.org/rfc/rfc4343.html#section-3)
- [RFC 5891 §5.3](https://www.rfc-editor.org/rfc/rfc5891.html#section-5.3)
- [RFC 5892 §2.2](https://www.rfc-editor.org/rfc/rfc5892.html#section-2.2) and [§3](https://www.rfc-editor.org/rfc/rfc5892.html#section-3)

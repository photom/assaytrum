# ADR 0114: A generated Authentication-Results field has one result for the DKIM signatures past the limit and no value over 320 octets

- Status: Accepted
- Date: 2026-12-23
- Affects: AR-006, `AuthenticationResults::generate`, and [Authentication-Results](../reference/design/authentication-results.md)

## Context

`AuthenticationResults::generate` writes a result for each DKIM signature, with `header.d`, `header.i`, `header.a` and `header.s` as the sender wrote them. A sender chooses both the number of signatures and the length of these values.

A check verifies the first `dkim_signature_count` signatures, 16 by default, and gives each signature after them the reason `Limit`. A message within `header_field_count` can hold almost 1,000 signatures, and a result such as `dkim=permerror reason="limit reached"` for each adds about 40,000 octets. A value can take a whole line of 998 octets, so four values for each of 16 signatures add about 60,000 more.

Such a field passes 65,536 octets, the default `header_field_size`, so assaytrum's own parser refuses it. A mail server with a limit of its own can cut or drop it, and the MUA then sees no result at all.

## Options considered

- (a) One result for all the signatures past the limit, and no property with a value over 320 octets.
- (b) Every result and every value, with a note in the documentation about the size.

## Decision

Option (a).

- The signatures after the first `dkim_signature_count` share one result, after the results of the others: `dkim=permerror (signatures not checked: 984) reason="limit reached"`. The comment holds their number.
- `generate` leaves out a property whose value has more than 320 octets before quoting. RFC 5321 §4.5.3.1 allows 64 octets for a local part and 255 for a domain, and the `@` between them makes 320.
- The rule for the values covers every method.

A signature past the limit has no property to tell it apart, because the check reads none of its tags (DKV-004). A shared result loses only the repetition.

With the default limits, the field stays below `header_field_size`, whatever the sender wrote.

## Consequences

Positive:
- A sender can't make the field too large to use.
- A caller that raises `dkim_signature_count` gets a result for each signature that the check verified.

Negative:
- The number of `dkim` results isn't the number of signatures in the message. The number in the comment is for a person, because a program can't rely on comments (RFC 8601 §2.2). A program reads `CheckResults`.
- A domain in U-labels can have more than 320 octets in UTF-8 and still be valid. Its property is left out.

## References

- [RFC 5321 §4.5.3.1](https://www.rfc-editor.org/rfc/rfc5321.html#section-4.5.3.1)
- [RFC 8601 §2.2, §2.7.1](https://www.rfc-editor.org/rfc/rfc8601.html#section-2.7.1)
- [ADR 0056](0056-authentication-results-map-each-typed-reason-to-one-result-value.md), the result value of each reason
- [Limits](../reference/design/limits.md#limits-of-a-check-or-a-signing)

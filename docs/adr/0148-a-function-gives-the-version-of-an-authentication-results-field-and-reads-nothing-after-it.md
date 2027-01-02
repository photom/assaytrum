# ADR 0148: A function gives the version of an Authentication-Results field and reads nothing after it

- Status: Accepted
- Date: 2027-01-02
- Affects: AR-008, `AuthenticationResults::parse_version`

## Context

An MTA must remove each Authentication-Results field with a version that it doesn't support when the message comes from outside (RFC 8601 §5). The rule holds for every authserv-id, so `AuthenticationResults::carries_authserv_id` doesn't find these fields.

`AuthenticationResults::parse` gives the version of a field only when the whole value matches `authres-payload` of RFC 8601 §2.2, which describes version 1. What follows an unknown version may have another format (§2.6), and then the parser gives a syntax error without the version. A sender can hide the version in this way: `other.test 2; ===` is a field of version 2, and a mail program that skips the version can still read results in such a field.

## Options considered

- (a) A function that reads the value up to the version.
- (b) The error of `parse` holds the parts that the parser had read before it.
- (c) `carries_authserv_id` gives the version together with its answer.
- (d) The verifying caller reads the beginning of the field itself.

## Decision

Option (a), which the maintainer chose. `AuthenticationResults::parse_version` takes the value, its form and the limits, as `parse` does.

- It reads the authserv-id, the CFWS after it and the digits of the version. What follows the digits changes nothing, and that includes octets that aren't UTF-8.
- It gives the digits as written, such as `2` or `01`. The caller decides which versions it supports.
- It gives `None` when the value ends after the authserv-id and CFWS, or when a `;` or other printable text comes next. A field without a version has version 1 (§2.2).
- A beginning that can't be read gives `authres.syntax`. The caller can tell it from a field without a version, and decides what to do with the field (GEN-006).

The beginning can't be read in three cases:

- The authserv-id doesn't parse.
- A comment before the version has no end or nests too deep.
- An octet comes next that fits nowhere: a control character, such as a CR without LF, an octet that isn't ASCII, or a digit without CFWS before it. Another reader may still find a version there, as in `"other.test"2; spf=pass`.

With option (b), every caller of `parse` gets an error type with parts that only one question needs, and the error has to say how far the parser came. Option (c) changes the result of a released function, and a caller that asks only one of the two questions gets both answers. Option (d) needs a second reader of comments, folds and quoted-strings, which can disagree with the one of assaytrum.

## Consequences

Positive:

- A verifying caller can follow both rules of §5 without a parser of its own.
- `parse` and `parse_version` read the version with the same code, so they can't disagree about it.

Negative:

- A caller that asks both questions of §5 has the beginning of the field read twice.
- Printable text in place of the version counts as no version, although it breaks the grammar. So `spf=pass smtp.mailfrom=a.test` has the authserv-id `spf` and no version.
- Digits count as a version even when other text follows them directly. `other.test 2x; none` has version 2, and `other.test 1x; none` has version 1, although neither matches the grammar of RFC 8601.

## References

- [RFC 8601 §2.2](https://www.rfc-editor.org/rfc/rfc8601.html#section-2.2), [§2.6](https://www.rfc-editor.org/rfc/rfc8601.html#section-2.6) and [§5](https://www.rfc-editor.org/rfc/rfc8601.html#section-5)
- [RFC 5322 §2.2](https://www.rfc-editor.org/rfc/rfc5322.html#section-2.2), the octets of a header field
- [ADR 0116](0116-an-authentication-results-field-carries-an-authserv-id-that-is-equal-without-regard-to-ascii-case-and-a-labels.md), which reads a field up to its authserv-id in the same way

# ADR 0139: SPF checks the domain of a MAIL FROM whose local part doesn't parse

- Status: Accepted
- Date: 2026-12-25
- Affects: the SPF MAIL FROM identity, the macros `%{s}` and `%{l}`, the `spf.mail_from` and `spf.domain_invalid` steps, the DMARC identifier that comes from SPF, and `smtp.mailfrom` in Authentication-Results fields

## Context

The verifying caller passes MAIL FROM as the client sent it, and assaytrum reads it as a path of RFC 5321 §4.1.2 (ADS-020). Some values aren't paths, and still name a domain: `<a..b@void.test>` has an empty atom in its local part, `<@void.test>` has no local part, and `<josé@void.test>` in ISO 8859-1 isn't UTF-8.

`check_host()` takes `<sender>` and `<domain>` (RFC 7208 §4.1). Two sentences of §4.3 say what makes them unusable:

- "If the <domain> is malformed [...] or is not a multi-label domain name [...] check_host() immediately returns the result "none"." The sentence speaks of the domain alone.
- "If the <sender> has no local-part, substitute the string "postmaster" for the local-part." So a sender without a local part still gets a check.

RFC 7208 says nothing about a local part that is there and breaks the grammar. It uses the local part in macros only (§7.2).

The client chooses MAIL FROM. If a broken local part gave `none`, a client that isn't authorized could turn the `fail` of a domain into `none` with two dots, at any receiver that accepts such a command.

## Options considered

- (a) A MAIL FROM that isn't a path gives `none`.
- (b) SPF checks the domain when it can be read, whatever the local part holds.
- (c) As (b), only for an empty local part, which §4.3 names.

Which octets are the local part and the domain, in options (b) and (c):

- (d) The parser goes on after its first error with a grammar that allows more characters.
- (e) The domain is what follows the last `@`, and the local part is what stands before it.

## Decision

Options (b) and (e).

When MAIL FROM isn't a path:

- The domain is what follows the last `@`, up to the `>` that ends the value. The parser reads it as the domain or address literal of a path, with the same rules.
- The local part is what stands before that `@`, after the `<` and after a source route that parses. An empty one becomes `postmaster` (RFC 7208 §4.3). Any other stays as written in `%{s}` and `%{l}`, as the local part of a path does ([ADR 0015](0015-spf-macros-expand-the-local-part-as-written.md)).
- The result is `none` when the domain can't be read: the value is longer than `Limits.address_size`, it doesn't begin with `<`, it has no `@`, or the last `@` isn't followed by a domain or literal and the `>` that ends the value.
- `spf.mail_from` names the rule that MAIL FROM broke and the offset, whatever the result. When the domain can't be read, `spf.domain_invalid` names what stopped the parser there.

The domain gives the result that its owner published. DMARC takes the domain of a `pass` as its SPF identifier, since SPF validated the use of that domain (RFC 9989 §4.4.2), and an Authentication-Results field names it in `smtp.mailfrom`. The local part enters neither.

A local part can now hold characters that no path has. A target name with an empty label or a byte outside ASCII matches nothing ([ADR 0022](0022-an-spf-target-name-that-macro-expansion-makes-invalid-matches-nothing.md)), and an explanation with a control character is left out ([ADR 0138](0138-an-spf-explanation-holds-only-characters-that-the-text-of-an-smtp-reply-can-hold.md)).

The last `@` is the right one because no domain and no IP address literal holds an `@`, while a quoted local part can. Option (d) needs a second grammar, and its author would have to say which breaks it forgives. Option (c) keeps `none` for `<a..b@void.test>`, which is as easy to send as `<@void.test>`.

DKIM2 doesn't change. Its chain of custody compares whole paths, and a MAIL FROM that isn't one matches no path ([ADR 0102](0102-a-mail-from-or-rcpt-to-that-doesnt-parse-matches-no-path-of-a-dkim2-signature-and-its-string-shows-at-most-address-size-octets-of-it-with-no-control-octet.md)).

## Consequences

Positive:

- A client can't avoid the SPF result of a domain by breaking the local part.
- A sender with an unusual local part gets the `pass` that its domain publishes.

Negative:

- A caller that rejects such commands before the check sees no difference, and one that relied on `none` for them now sees the domain's result.
- A DNS question can hold any ASCII character of the local part, control characters included, when the record has `%{s}` or `%{l}`. The HELO name in `%{h}` already allowed that.
- `<@relay..test:b@void.test>` has a source route that doesn't parse, so `%{l}` holds `@relay..test:b`.

## References

- [RFC 7208 §4.1](https://www.rfc-editor.org/rfc/rfc7208.html#section-4.1), [§4.3](https://www.rfc-editor.org/rfc/rfc7208.html#section-4.3) and [§7.2](https://www.rfc-editor.org/rfc/rfc7208.html#section-7.2)
- [RFC 5321 §4.1.2](https://www.rfc-editor.org/rfc/rfc5321.html#section-4.1.2) and [§4.1.3](https://www.rfc-editor.org/rfc/rfc5321.html#section-4.1.3)
- [RFC 9989 §4.4.2](https://www.rfc-editor.org/rfc/rfc9989.html#section-4.4.2)
- [SPF design: Identities](../reference/design/spf.md#identities), ADS-023 and ADS-031

# ADR 0106: A DKIM-Signature field that assaytrum writes has a fixed tag order, folds at 78 characters, and comes out in the order of the signings

- Status: Accepted
- Date: 2026-12-20
- Affects: the value of each DKIM-Signature field that a signing writes, the order of the fields in `SigningOutcome::Written`, and VAL-226 of `Signing::new`

## Context

RFC 6376 §3.5 makes `v=`, `a=`, `b=`, `bh=`, `d=`, `h=` and `s=` required. `c=` defaults to `simple/simple`, `i=` to `@` followed by the domain of `d=`, and `q=` to `dns/txt`. DKS-004 already settles three more tags: `t=` always, `x=` only with an expiration, and never `l=`. The tag list of RFC 6376 §3.2 takes the tags in any order, with FWS around each tag and each value.

RFC 5322 §2.1.1 says that a line SHOULD hold at most 78 characters and MUST hold at most 998. RFC 6532 §3.4 counts the 78 in characters and the 998 in octets. A signer may insert FWS anywhere in the values of `b=` and `bh=`, and on either side of each colon of `h=` (RFC 6376 §3.5).

A signature covers its own field with the value of `b=` empty (RFC 6376 §3.7). With `simple` header canonicalization, the field that is hashed and the field that is written must hold the same octets up to `b=`, folds included. The signature value doesn't exist yet when the field is hashed.

RFC 6376 §3.5 says the field SHOULD be prepended to the message. A signing with several `DkimSigning` entries writes one field for each.

## Options considered

The tags:

- (a) `v=1`, `a=`, `c=`, `d=`, `s=`, `t=`, `x=` when the entry has an expiration, `h=`, `bh=`, and `b=` last. `c=` is always written, and `i=`, `q=` and `z=` never are.
- (b) The tags of (a), with `i=` and `q=dns/txt` as well, as in the example of RFC 8463 Appendix A.3.

The folding:

- (c) The folding of the Authentication-Results writer: lines of at most 78 characters, a fold before a tag that doesn't fit, folds inside `h=` after a colon and anywhere in a base64 value, and each fold made of the line break of `FieldForm` and one tab.
- (d) One tag on each line, where only a value too long for its line wraps.

The order of the fields:

- (e) Top to bottom: `Written` lists the fields in the order they stand at the top of the header section, with the field of `dkim[0]` first.
- (f) In the order of prepending them one at a time, so that the field of the last entry ends up on top.

## Decision

Options (a), (c) and (e). The maintainer chose them.

The tags:

- `c=` names both algorithms, header first, even for `simple/simple`.
- `i=`, `q=` and `z=` stay out. Their defaults say what assaytrum means, and no signing option sets them.
- `t=` and `x=` are decimal seconds, and `x=` is `t=` plus `DkimSigning.expiration`.

The folding:

- The first line counts the name, the colon and one space, `DKIM-Signature: `, whether or not the value holds the leading space (STR-009). Each character counts once, a U-label character and the tab of a fold too (RFC 6532 §3.4).
- A tag goes on the current line after one space when it fits there whole, with its `;`. Otherwise a fold comes before it.
- A tag that doesn't fit on a line of its own breaks. Only `h=` can be that long, and it breaks after a colon. `bh=` holds a SHA-256 digest, 44 characters of base64, so with its tag and `;` it always fits on a line of its own. A name in `h=`, `d=` or `s=` never breaks, so a name longer than a line stays whole.
- VAL-226 refuses a name to sign that is longer than 994 octets. A name too long for a line goes on a line of the fold's tab, `h=`, the name, and `:` or `;`, so no line of `h=` passes 998 octets. A field name in a valid message has at most 997 octets, since the first line of its field holds the name and the colon, so the limit refuses only the names of 995 to 997 octets that a message could still carry. The maintainer chose 994 over 997.
- `b=` comes last. It starts on the current line when ` b=` fits there, and after a fold otherwise. Its value fills each line and goes on after a fold. Its place depends only on the tags before it, so the field hashed with `b=` empty holds the same octets before `b=` as the field written.

The order: `Written` lists the field of `dkim[0]` first. A signing caller who inserts the list as one block above the first header field gets the fields in the order of `dkim`.

## Consequences

Positive:

- The field holds no tag whose default it would repeat.
- No line passes 78 characters unless a single name is longer than a line, and no line passes 998 octets.
- The field hashed and the field written agree before `b=` under both header canonicalizations, whatever the size of the signature.

Negative:

- The field has no `i=`, so a verifier reports the default identity, `@` and the domain.
- `b=` can end one line with its value starting on the next.
- A signing caller who prepends each field in turn has to go through the list from its end.

## References

- [RFC 6376 §3.2](https://www.rfc-editor.org/rfc/rfc6376.html#section-3.2)
- [RFC 6376 §3.5](https://www.rfc-editor.org/rfc/rfc6376.html#section-3.5)
- [RFC 6376 §3.7](https://www.rfc-editor.org/rfc/rfc6376.html#section-3.7)
- [RFC 5322 §2.1.1](https://www.rfc-editor.org/rfc/rfc5322.html#section-2.1.1)
- [RFC 6532 §3.4](https://www.rfc-editor.org/rfc/rfc6532.html#section-3.4)
- [RFC 8463 Appendix A.3](https://www.rfc-editor.org/rfc/rfc8463.html#appendix-A.3)
- [Authentication-Results](../reference/design/authentication-results.md#folding), the folding of that writer
- [DKIM](../reference/design/dkim.md#signing)

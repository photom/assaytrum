# ADR 0073: A DMARC record may start with white space, and a piece that is no tag is skipped

- Status: Accepted
- Date: 2026-12-06
- Affects: the DMARC record parser and the trace

## Context

[ADR 0024](0024-dmarc-tag-names-keep-their-case-white-space-around-a-value-is-not-part-of-it-and-a-repeated-tag-is-invalid.md) settled four cases where the ABNF of RFC 9989 §4.8 and the DKIM tag-value syntax that §4.7 points to disagree. Two more cases fall between them.

White space before the first tag. The ABNF starts the record with `dmarc-version` and no white space: `dmarc-record = dmarc-version *(dmarc-sep dmarc-tag) [dmarc-sep]`. RFC 7489 §6.4 does the same. RFC 6376 §3.2, with Verified erratum 5070, allows white space before every tag name: `tag-spec = [FWS] tag-name [FWS] "=" [FWS] [tag-value [FWS]]`. RFC 9989 §4.7 says a record whose `v` "is not the first in the list" MUST be ignored. Under the ABNF alone, ` v=DMARC1; p=reject` has no first tag `v`. Issue #123 tracks this.

A piece between semicolons that is no tag. `junk` in `v=DMARC1; p=reject; junk` has no `=`, and `1x=y` has a name that isn't `1*ALPHA`. Neither fits `dmarc-tag`. §4.8 says "Syntax errors in the remainder of the record MUST be discarded in favor of default values (if any) or ignored outright." Such a piece names no tag, so no default applies to it.

## Options considered

- White space before `v`: (a) skip space and tab before the first tag name, as before any other; (b) the record doesn't start with `v`, so it isn't DMARC.
- A piece that is no tag: (a) skip it, keep the rest of the record, and trace it; (b) skip it with no trace step; (c) the whole record is invalid, as RFC 6376 §3.2 would say of a broken tag list.

## Decision

Option (a) in each case.

- Space and tab before the first tag name are skipped, as before any other tag name. ` v=DMARC1; p=reject` is a DMARC record. A line fold (CRLF and white space) is not skipped: the DMARC ABNF knows only WSP, and the record is the strings of a TXT record joined, which hold no fold.
- A piece between semicolons that has no `=`, or whose name isn't `1*ALPHA`, is skipped, and the rest of the record stands. The trace records it as a `dmarc.tag` with the outcome `malformed`, its text as `value` with its byte range, and no `name`.
- An empty piece, such as the one between `;;`, is skipped with no trace step.

## Consequences

Positive:

- A record that a publisher wrote with a leading space, or with a stray word between semicolons, still gives its policy, as the DKIM tag-value syntax and §4.8 suggest.
- The trace still shows every piece of the record that holds text.

Negative:

- A verifier that follows the ABNF ignores a record with a leading space, while assaytrum applies it.
- A verifier that discards a whole record with a broken piece finds no policy where assaytrum finds one.

## References

- [RFC 9989 §4.7](https://www.rfc-editor.org/rfc/rfc9989.html#section-4.7) and [§4.8](https://www.rfc-editor.org/rfc/rfc9989.html#section-4.8)
- [RFC 7489 §6.3](https://www.rfc-editor.org/rfc/rfc7489.html#section-6.3) and [§6.4](https://www.rfc-editor.org/rfc/rfc7489.html#section-6.4)
- [RFC 6376 §3.2](https://www.rfc-editor.org/rfc/rfc6376.html#section-3.2) and [erratum 5070](https://www.rfc-editor.org/errata/eid5070)
- [Issue #123](https://github.com/photom/assaytrum/issues/123), white space before the first tag
- [requirements.md: DMARC, DNS records](https://github.com/photom/assaytrum/blob/79ffebc94d50d0ef5700e25e166422262d6f8d88/docs/reference/requirements.md#dns-records)

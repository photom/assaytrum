# ADR 0080: A DKIM2 draft string names a field only by the number the field holds

- Status: Accepted
- Date: 2026-12-12
- Affects: the DKIM2 result and the trace

## Context

A DKIM2 result other than PASS carries the string that draft-09 §14 gives for its case, with the placeholders filled in (DK2-013). The strings of §14.2 name a field by its number, such as "PERMERROR: Message-Instance m=<x> syntax error" and "PERMERROR: DKIM2-Signature i=<x> tag=<y> missing".

A field has no number to fill `<x>` with when its tag list breaks the grammar of §8, when it lacks its `m=` or `i=` tag, or when that tag's value isn't `1*DIGIT` (§9.1, §10.1). The draft doesn't say what the string holds then. "tag=<y> missing" with `m` or `i` as `<y>` can never be filled.

## Options considered

- (a) Fill `<x>` with the `m=` or `i=` digits whenever the tag list parses and that tag holds digits, and otherwise give no draft string.
- (b) Fill `<x>` with the tag's value as written, folds included, and with nothing when the field lacks the tag.
- (c) Number the fields by their place in the header section.

## Decision

Option (a).

- `<x>` takes the digits of `m=` or `i=` as written, even when another tag of the field fails.
- When the tag list doesn't parse, the tag is missing, or its value isn't `1*DIGIT`, the result carries no draft string. Its reason and the trace still say which check failed.

## Consequences

Positive:
- Each draft string that assaytrum gives names a number that the field holds.

Negative:
- Some PERMERROR results carry no draft string, so a caller that shows only the draft string has nothing to show for them.

## References

- [draft-ietf-dkim-dkim2-spec-09, §8, §9.1, §10.1 and §14.2](https://datatracker.ietf.org/doc/html/draft-ietf-dkim-dkim2-spec-09#section-14.2)
- [assaytrum#214](https://github.com/photom/assaytrum/issues/214)
- [requirements.md: DKIM2](https://github.com/photom/assaytrum/blob/79ffebc94d50d0ef5700e25e166422262d6f8d88/docs/reference/requirements.md#dkim2)

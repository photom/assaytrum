# ADR 0079: A tag name with an uppercase letter makes a DKIM2 header field a syntax error

- Status: Accepted
- Date: 2026-12-12
- Affects: the Message-Instance and DKIM2-Signature parsers, the DKIM2 result, and the trace

## Context

draft-09 §9 and §10 say of the Message-Instance and DKIM2-Signature fields: "No tags have default values and all tag-names MUST be in lower case." Both fields hold a tag list under §8, which says: "However, to allow specifications to be updated, a tag-spec that is not recognized is ignored." §8 also makes tag names case-sensitive "Absent any statement to the contrary", and the ABNF writes each tag name as a case-sensitive string, such as `%s"m"` in §9.1. So `M=1` doesn't name `m=`, and the draft doesn't say whether the field is invalid or whether a verifier ignores `M` as a tag it doesn't know.

§5 has a rule of the same kind for the keys of recipe JSON: "The JSON keys (property names) MUST be in lower case".

## Options considered

- (a) A tag name with an uppercase letter makes the field a syntax error.
- (b) Such a tag is one the verifier doesn't know, and §8 has it ignored.

## Decision

Option (a).

- Once the tag list of a Message-Instance or DKIM2-Signature field parses (HDR-006), a tag name that holds an ASCII uppercase letter makes the field invalid: PERMERROR, with the string of draft-09 §14.2 for a syntax error. The first such name in the field is the one the trace records.
- The keys of recipe JSON must be lowercase too (§5). The recipe checks give the string for a key with an uppercase letter.

## Consequences

Positive:
- A field that breaks the MUST of §9 or §10 doesn't pass. `M=1; h=...` gives a syntax error, not a `tag=m missing` that hides the cause.
- Field tags and recipe keys follow one rule.

Negative:
- A verifier that reads §8 the other way ignores the tag, and can give another result for the same field.

## References

- [draft-ietf-dkim-dkim2-spec-09, §5, §8, §9 and §10](https://datatracker.ietf.org/doc/html/draft-ietf-dkim-dkim2-spec-09#section-8)
- [assaytrum#213](https://github.com/photom/assaytrum/issues/213)
- [requirements.md: Header parsing](https://github.com/photom/assaytrum/blob/79ffebc94d50d0ef5700e25e166422262d6f8d88/docs/reference/requirements.md#header-parsing)

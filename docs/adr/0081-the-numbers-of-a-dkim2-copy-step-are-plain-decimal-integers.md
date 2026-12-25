# ADR 0081: The numbers of a DKIM2 copy step are plain decimal integers

- Status: Accepted
- Date: 2026-12-13
- Affects: the DKIM2 recipe reader, the DKIM2 result, and the trace

## Context

draft-09 §5 gives recipes a JSON schema whose `$schema` is `https://json-schema.org/draft/2020-12/schema`. It types the two numbers of a `c` step as `"integer"` with `"minimum": 1`. JSON Schema 2020-12 defines that type in draft-bhutton-json-schema-validation-01 §6.1.1: "integer" "matches any number with a zero fractional part". So under the cited schema, `{"c":[2.0,3]}`, `{"c":[2e0,3]}` and `{"c":[20e-1,3]}` are the step `{"c":[2,3]}`.

§5.1 and §5.2 describe a `c` step as `{"c": [start, end]}`, with header field and body line numbers, and say nothing about how the numbers are written. assaytrum#220 records the question.

## Options considered

- (a) Plain decimal integers: digits only, with no fraction and no exponent.
- (b) The rule of JSON Schema 2020-12: any number with a zero fractional part.

## Decision

Option (a).

- Each number of a `c` step is a JSON number written as decimal digits alone, and at least 1. A number with a fraction or an exponent, such as `2.0` or `2e0`, makes the step invalid: PERMERROR, with the string of draft-09 §14.2 that quotes the step.
- A number too large for 64 bits is still a number of the step. It names a line or field past any that a message holds, which the rebuild finds.

## Consequences

Positive:
- The reader needs no arithmetic on fractions and exponents, and a recipe has one way to write each step.

Negative:
- A recipe that a writer serializes with `2.0` verifies under a reader that follows JSON Schema 2020-12 and fails in assaytrum.

## References

- [draft-ietf-dkim-dkim2-spec-09, §5, §5.1 and §5.2](https://datatracker.ietf.org/doc/html/draft-ietf-dkim-dkim2-spec-09#section-5)
- [draft-bhutton-json-schema-validation-01, §6.1.1](https://datatracker.ietf.org/doc/html/draft-bhutton-json-schema-validation-01#section-6.1.1)
- [assaytrum#220](https://github.com/photom/assaytrum/issues/220)
- [requirements.md: Header parsing](https://github.com/photom/assaytrum/blob/79ffebc94d50d0ef5700e25e166422262d6f8d88/docs/reference/requirements.md#header-parsing)

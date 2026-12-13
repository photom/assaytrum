# ADR 0087: A DKIM2 copy step emits each line with CRLF, also a last line that has none

- Status: Accepted
- Date: 2026-12-13
- Affects: the DKIM2 recipe rebuild, the recipes that signing writes, and the trace

## Context

Draft-09 §5.2 defines the steps of a body recipe. A `c` step: "The message body lines from start to end, inclusive, are to be emitted." A `d` step: "Each string in the array has a CRLF appended and the resultant string is emitted." A `u` step is "semantically identical to a "d" step" once its base64 is decoded.

The draft doesn't say whether a line that a `c` step emits ends with CRLF. A line in the middle of the body ends with CRLF, so the question comes up only for the last line of a body that has no CRLF at the end, such as `A\r\nB`. [ADR 0008](0008-dkim2-recipe-line-numbers-count-the-raw-body.md) counts recipe line numbers over the raw body, so `B` is line 2 there, and a `c` step can copy it. §6.1 adds a CRLF "If there is no body or no trailing CRLF on the message body", so both readings give the same body hash when the copied line ends the rebuilt body. They differ when a later step emits more lines after it: the recipe `[{"c":[2,2]},{"d":["X"]}]` rebuilds `B\r\nX\r\n` under one reading and `BX\r\n` under the other. assaytrum#211 and assaytrum#1 record the question.

## Options considered

- (a) A `c` step emits each line it copies with CRLF, also a last line that has none.
- (b) A `c` step emits each line as the body writes it, so a last line with no CRLF stays without one.

## Decision

Option (a), until a draft revision settles the question.

- When verifying, a `c` step emits each line it copies followed by CRLF, whether or not the body writes a CRLF after it, as `d` and `u` steps do.
- When a `c` step copies a last line that has no CRLF, the trace records the assumption under that step: "a copy step emits each line with CRLF, so line N gets one".
- When writing a recipe, assaytrum writes a last line that has no CRLF with a `d` step whenever lines follow it in the earlier version. A `c` step copies that line only when nothing follows it, where both readings give the same body once §6.1 adds the CRLF.

Every line that a `d` or `u` step emits ends with CRLF, and every line in the middle of a body does too, so option (a) makes every emitted line end the same way. Option (b) would let a later step join its first line to the copied one, which no step's description suggests.

## Consequences

Positive:
- Every line of a rebuilt body ends with CRLF, whichever step emitted it.
- A recipe that copies the last line and then adds lines rebuilds the lines that it names.
- The recipes that assaytrum writes rebuild the same body under either reading.
- When a body hash doesn't match, the trace shows whether this reading was in play.

Negative:
- A recipe writer that reads §5.2 as option (b) rebuilds another body when a step follows the copied last line, and the body hash of the earlier Message-Instance doesn't match.
- A recipe that assaytrum writes can hold a `d` step for a line that it could have copied.

## References

- [draft-ietf-dkim-dkim2-spec-09 §5.2](https://datatracker.ietf.org/doc/html/draft-ietf-dkim-dkim2-spec-09#section-5.2) and [§6.1](https://datatracker.ietf.org/doc/html/draft-ietf-dkim-dkim2-spec-09#section-6.1)
- [ADR 0008](0008-dkim2-recipe-line-numbers-count-the-raw-body.md), recipe line numbers
- [assaytrum#211](https://github.com/photom/assaytrum/issues/211) and [assaytrum#1](https://github.com/photom/assaytrum/issues/1)
- [DKIM2 design: Recipe rebuilds](../reference/design/dkim2.md#recipe-rebuilds)

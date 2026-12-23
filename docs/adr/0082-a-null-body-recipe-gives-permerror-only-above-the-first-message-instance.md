# ADR 0082: A null body recipe gives PERMERROR only above the first Message-Instance

- Status: Superseded by ADR 0120
- Date: 2026-12-13
- Affects: the DKIM2 checks across fields, the DKIM2 result, and the trace

## Context

A null body recipe, `{"b":null}`, says that the earlier body can't be rebuilt (draft-09 §5.2). Draft-09 says two things about what follows:

- §14.2: "When a message has a null Recipe a Verifier will be unable to complete all of the checks on the message, and a PERMERROR will result." It lists "PERMERROR: Message-Instance m=<x> has a null recipe".
- §13: "The body hashes in Message-Instance header fields numbered below one with a null Recipe cannot be checked, so such a message is not a Fully Verified DKIM2 Message."

§12.1 lets the first Message-Instance hold recipes "to record any changes made to a message as it enters the DKIM2 ecosystem". No Message-Instance is numbered below 1, so by §13 a null body recipe in `m=1` stops no check, while §14.2 still gives a PERMERROR. assaytrum#222 records the question.

## Options considered

- (a) A null body recipe gives PERMERROR only in a Message-Instance numbered 2 or above, where an instance below it needs the earlier body.
- (b) Any null body recipe gives PERMERROR, as §14.2 reads.

## Decision

Option (a).

- A null body recipe in `m=2` or above gives PERMERROR, with `Message-Instance m=<x> has a null recipe`.
- A null body recipe in `m=1` stops no check, and the message can pass.
- The check runs after the other checks of §14.2, the numbering among them, and names the lowest `m=` that holds a null body recipe.

## Consequences

Positive:
- A message that recorded its entry into DKIM2 with a null body recipe can be a Fully Verified DKIM2 Message, as §13 describes.

Negative:
- A verifier that reads §14.2 as written gives PERMERROR for the same message.

## References

- [draft-ietf-dkim-dkim2-spec-09, §5.2, §12.1, §13 and §14.2](https://datatracker.ietf.org/doc/html/draft-ietf-dkim-dkim2-spec-09#section-13)
- [assaytrum#222](https://github.com/photom/assaytrum/issues/222)
- [DKIM2 design: The DKIM2 fields of a message](../reference/design/dkim2.md#the-dkim2-fields-of-a-message)

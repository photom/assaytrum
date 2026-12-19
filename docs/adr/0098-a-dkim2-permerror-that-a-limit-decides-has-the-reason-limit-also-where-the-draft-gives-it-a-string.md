# ADR 0098: A DKIM2 PERMERROR that a limit decides has the reason Limit, also where the draft gives it a string

- Status: Accepted
- Date: 2026-12-19
- Affects: the reason of a DKIM2 result and the `limit` of `dkim2.result`

## Context

`Dkim2Reason::Limit` names a limit of `Limits` that the message reached, for PERMERROR (SAF-002). A refused policy question already gives it when its check decides. Each other reason names a step of draft-09 §14 and the trace step that decided.

Most limits that decide a DKIM2 PERMERROR have no string in the draft, and ADR 0093 gives them a text of assaytrum's own: the counts of fields, `rt_entry_count` and `address_size` in `mf=` and `rt=`, `dns_question_count`, `rsa_key_bits` and the limits on the header section. Three have a draft string: `recipe_size`, `recipe_depth` and `recipe_step_count` give `JSON is unacceptably complex`, since draft-09 §14.2 leaves what is too complex to the verifier.

Other limits give another state. A From field that doesn't parse within `comment_depth`, `mailbox_count` or `address_size` gives FAIL in the From check (ADR 0092). An answer over `answer_size` is a temporary failure that names the limit (GEN-005), so it gives TEMPERROR.

## Options considered

- (a) Every PERMERROR that a limit decides has the reason `Limit`, and the draft string, where there is one, stays in `draft_text`. A FAIL or TEMPERROR that a limit causes keeps the reason of its step.
- (b) As (a), but a PERMERROR whose case has a draft string keeps the reason of its step, so the recipe limits give `Fields`.

## Decision

Option (a).

- `Dkim2Reason::Limit` holds the limit for every PERMERROR that a limit decides, also when `draft_text` holds a string, as for `recipe_size`.
- The `limit` of `dkim2.result` is the same limit, so the step has `limit` exactly when the reason is `Limit`.
- A FAIL or TEMPERROR that a limit causes keeps the reason of its step, such as `Keys` for an answer over `answer_size`. Its own trace step names the limit.

A caller can then tell, from the reason alone and in the same way for every limit, that the receiver's settings stopped the check and the message broke no rule of the draft. The draft's words stay in `draft_text`, and the trace still holds the step that reached the limit. `Limit` is for PERMERROR, so a limit that gives FAIL or TEMPERROR leaves the reason to the step whose state it is.

## Consequences

Positive:
- Every PERMERROR from a limit reads the same way, whatever the draft says of its case.
- `dkim2.result` and the reason agree on the limit.

Negative:
- `Limit` carries no trace position, so a caller finds the field that reached a recipe limit in the trace and not in the reason.
- A FAIL or TEMPERROR caused by a limit shows the limit only in its step and in the text.

## References

- [draft-ietf-dkim-dkim2-spec-09 §14.2](https://datatracker.ietf.org/doc/html/draft-ietf-dkim-dkim2-spec-09#section-14.2)
- [ADR 0092](0092-dkim2-from-fields-change-when-their-hash-form-changes-need-exactly-one-address-with-a-domain-and-combine-their-checks-as-sig-all.md), the From check
- [ADR 0093](0093-a-dkim2-result-other-than-pass-carries-a-text-in-the-drafts-words-where-it-has-them-and-in-assaytrums-own-otherwise.md), the text of a result
- [Limits](../reference/design/limits.md)

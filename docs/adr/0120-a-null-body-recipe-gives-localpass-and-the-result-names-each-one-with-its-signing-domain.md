# ADR 0120: A null body recipe gives LOCALPASS, and the result names each one with its signing domain

- Status: Accepted
- Date: 2026-12-23
- Supersedes: ADR 0082
- Affects: DK2-007, DK2-013, AR-004, THR-029, the DKIM2 checks across fields, the DKIM2 result, the trace, and `AuthenticationResults::generate`

## Context

A null body recipe, `{"b":null}`, says that nobody can rebuild the body as it was before a change (draft-12 §5.2). The draft says this about a message that has one:

- The body hash of each Message-Instance numbered below it can't be checked. When verification has otherwise been successful, the message is a Correctly Transported DKIM2 Message. It is a Fully Verified DKIM2 Message only if it has no null recipe (§13).
- A Correctly Transported message that isn't Fully Verified gets the output state LOCALPASS (§14.1), and the value `localpass` in Authentication-Results (authres-03 §3.1).
- Local policy decides whether to accept it (§13.1, §14.2). A verifier that doesn't accept it SHOULD report PERMERROR with `Message-Instance m=<x> has a null recipe`.

§12.1 lets `m=1` hold recipes, for changes from before the message entered DKIM2. No Message-Instance is numbered below `m=1`, so a null body recipe there leaves no body hash unchecked. §13 still speaks of a null recipe in "any" Message-Instance.

A system that changes the body has to change the From field too, except when it writes a null body recipe (§11.2). Suppose `void.test` signs a message and sends it to someone. That person can send another body under the same From field, with a null body recipe and a signature of their own domain, and every check of §14 passes. Only one domain vouches for the new body: the "signing domain for the change" of §11.2, which is the `d=` of the lowest `i=` whose `m=` is at least the `m=` of the Message-Instance with the recipe.

## Options considered

For the state of a message with a null body recipe that passes every other check:

- (a) LOCALPASS, also when only `m=1` has the recipe. The verifying caller decides whether to accept the message.
- (b) LOCALPASS, and PASS when only `m=1` has the recipe, because every body hash was checked.
- (c) PERMERROR, unless an option set before the check says that the verifying caller accepts null body recipes.

For what the result names:

- (d) Every Message-Instance with a null body recipe, each with the signing domain for the change.
- (e) Only the one with the highest `m=`, the last change.

## Decision

Options (a) and (d). The maintainer chose both.

The state:

- A message with a null body recipe in any Message-Instance, `m=1` included, that passes every other check of §14 has the state `Dkim2State::Localpass` and the reason `Dkim2Reason::NullRecipe`.
- A message that fails a check keeps the state of that check. A message that awaits the verifying caller's signature is FAIL ([ADR 0086](0086-a-dkim2-message-that-awaits-the-callers-signature-is-fail-with-a-reason-of-its-own-and-the-check-options-name-the-domains-the-caller-signs-as.md)), with or without a null body recipe.
- LOCALPASS isn't a pass. The documentation tells the verifying caller to refuse the message unless it trusts every signing domain that the result names. No function, English text or example of assaytrum treats LOCALPASS and PASS alike.
- assaytrum has no option that accepts or refuses null body recipes. If it later writes `permerror` for a message that the verifying caller refuses, the caller states the refusal after the check.

What the result names:

- `Dkim2Result::null_recipes` holds an entry for each Message-Instance with a null body recipe, in ascending order of `m=`: the `m=`, the `i=` of the signature for the change, and the `d=` of that signature.
- The list is filled for LOCALPASS, and for a message that awaits the verifying caller's signature, since that caller decides whether to sign the message (§12). Every signature has verified in both cases. For any other result the list is empty.
- A LOCALPASS result has a text of assaytrum's own and no draft string: `LOCALPASS: Message-Instance m=2 has a null recipe from d=one.test`. With several null body recipes, a comma and the same words follow for each.
- The trace holds a `dkim2.null_recipe` for each entry, below `dkim2.result`.

With (b), a receiver would read PASS for a message that isn't Fully Verified by §13. With (c), the verifying caller would have to choose before it knows which domain changed the body. With (e), a gateway that the caller trusts would hide a change that another system made before it.

## Consequences

Positive:

- The verifying caller learns who changed the body, and can accept the message of a gateway it trusts without accepting null body recipes from anyone else.
- A message that recorded its entry into DKIM2 with a null body recipe says so in its result.
- The state and the Authentication-Results value are the ones that spec-12 and authres-03 give.

Negative:

- A verifying caller that handles LOCALPASS as it handles PASS accepts any body under the From field of any domain that signs with DKIM2.
- When the verifying caller refuses the message, the generated Authentication-Results field still says `localpass`, where §14.2 asks for `permerror`.
- No check of assaytrum fails over a null body recipe, so no result carries the string `PERMERROR: Message-Instance m=<x> has a null recipe`. A caller that refuses the message writes it.

## References

- [draft-ietf-dkim-dkim2-spec-12 §5.2](https://datatracker.ietf.org/doc/html/draft-ietf-dkim-dkim2-spec-12#section-5.2), [§11.2](https://datatracker.ietf.org/doc/html/draft-ietf-dkim-dkim2-spec-12#section-11.2), [§12.1](https://datatracker.ietf.org/doc/html/draft-ietf-dkim-dkim2-spec-12#section-12.1), [§13](https://datatracker.ietf.org/doc/html/draft-ietf-dkim-dkim2-spec-12#section-13), [§13.1](https://datatracker.ietf.org/doc/html/draft-ietf-dkim-dkim2-spec-12#section-13.1), [§14.1](https://datatracker.ietf.org/doc/html/draft-ietf-dkim-dkim2-spec-12#section-14.1) and [§14.2](https://datatracker.ietf.org/doc/html/draft-ietf-dkim-dkim2-spec-12#section-14.2)
- [draft-gondwana-dkim2-authres-03 §3.1](https://datatracker.ietf.org/doc/html/draft-gondwana-dkim2-authres-03#section-3.1)
- [assaytrum#441](https://github.com/photom/assaytrum/issues/441)
- [Threat model](../reference/design/threat-model.md#threats), THR-029
- [ADR 0117](0117-a-dkim2-result-other-than-pass-carries-a-text-and-its-authentication-results-comment-shows-it-in-ascii-up-to-400-characters.md), the text of a result
- [DKIM2 design: Output states](../reference/design/dkim2.md#output-states)

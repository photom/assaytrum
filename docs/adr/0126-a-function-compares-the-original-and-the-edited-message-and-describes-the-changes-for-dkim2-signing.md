# ADR 0126: A function compares the original and the edited message and describes the changes for DKIM2 signing

- Status: Accepted
- Date: 2026-12-24
- Affects: `Revision`, `EarlierBody`, `RevisionError`, DK2-014 and the how-to guide for a changed message

## Context

DKIM2 signing takes the changes to a message as a `Revision` (DK2-014). The signing caller says which lines of the new body are unchanged, gives the content of each earlier line that is gone, and gives the earlier values of each changed field. A program that edits a message can write this description as it edits. When another program signs the message, the first one has to store the description and pass it on, in a form that both read. A system can also store the message as it arrived, and then it has both versions when it signs.

`Signing` can't compare the two versions itself, because it takes the body as a stream and keeps a bounded part of it (STR-001).

Draft-12 limits what the description can hold:

- A header recipe can't be null: "it is not possible to indicate that the previous state of the header fields cannot be recreated" (§5.1).
- The fields of §4.1, Message-Instance and DKIM2-Signature have no recipes (§5.1, §6.2).
- A string of a recipe holds no CR and no LF (§5, §5.2). So no recipe can give back a removed line with a bare CR or LF in it.
- Empty lines at the end of the body, and a missing CRLF on its last line, don't change the body hash (§6.1).
- A system that changes the body also has to change the From field, unless one of the exceptions of §11.2 holds.

## Options considered

What the function takes:

- (a) Two whole messages as octets, each with its header section, the empty line and the body.
- (b) The header section and the body of each message as separate values.
- (c) Two streams, with the original first. The function has to keep the lines of the original until the edited message has arrived, so this saves little memory over (a).

How it compares the bodies:

- (d) It finds the unchanged lines at the start and at the end. Everything between them counts as replaced.
- (e) It does the same as (d). Then the lines that occur once in both remaining parts serve as fixed points, as far as they keep their order, and the unchanged lines next to each fixed point are found as in (d). The work grows as n log n with the size of the messages, whatever they hold.
- (f) It finds the smallest set of changes. The work grows with the size of the messages times the number of changes, so it needs a limit of its own.

What it does when the signing caller wants the earlier lines and one of them holds a bare CR or LF:

- (g) It gives an error that names the line. The signing caller can call it again and ask for a null body recipe.
- (h) It asks for a null body recipe on its own.

## Decision

Options (a), (e) and (g), as `Revision::between(original, edited, earlier_body, form)`:

| Parameter | Type | Meaning |
|---|---|---|
| `original` | `&[u8]` | The message as it arrived, in raw form with CRLF |
| `edited` | `&[u8]` | The message as it goes out, in raw form with CRLF |
| `earlier_body` | `EarlierBody`: `Lines` or `Null` | Whether a changed body gets a recipe with the earlier lines or a null one |
| `form` | `FieldForm` | The form of the earlier values in the `Revision`, the same as `SigningOptions.field_form` |

It returns `Result<Revision, RevisionError>`:

- `Revision.header_fields` has an entry for each name whose fields differ in the form of §6.2, with all its earlier values. A field whose folds alone changed is unchanged.
- `Revision.body` is `None` when both bodies have the same canonical form (§6.1), also when the signing caller asks for `Null`.
- `RevisionError` names the removed line, or the field with an earlier value, that holds a bare CR or LF. A null body recipe doesn't help with a field.

The reasons:

- Option (a) fits what the signing caller has. The stored original is one file. A milter can append the header fields, the empty line and the body chunks to one buffer as they arrive, so it needs no second copy.
- Option (e) gives small recipes for a footer, and also for links that a gateway rewrites in many places. With (d), two changed links far apart put all the text between them into the recipe, which can then go over `recipe_size`.
- Option (g) leaves the choice to the signing caller. A null body recipe turns the PASS of a check into LOCALPASS ([ADR 0120](0120-a-null-body-recipe-gives-localpass-and-the-result-names-each-one-with-its-signing-domain.md)), and a receiver may refuse such a message. For the same reason, signing never replaces a recipe over a limit with a null one (DK2-016).

Signing checks the result as it checks any `Revision`. It rebuilds the original from the recipes and compares its hashes with the ones in the highest Message-Instance. When the signing caller passes another message than the one that arrived, signing stops with `signature.revision_mismatch`, and no wrong recipe goes out. A message with no Message-Instance has no such hashes, so there signing can't tell.

The function doesn't check the rule of §11.2 for the From field, because it doesn't know the signing domain. Signing checks it (DK2-015).

## Consequences

Positive:

- The signing caller needs no diff code. It stores the message as it arrives and passes both versions.
- One program can edit a message and another can sign it, with no format between them for the changes.

Negative:

- Both messages are in memory during the call, with an index of their lines beside them.
- A recipe with the earlier lines puts each removed line back into the message that goes out. A system that removed a harmful attachment or private text has to ask for `Null`, and the API reference says so.
- A line that moved can count as replaced, and so can one that occurs more than once between two changes. The recipe is then larger than the smallest possible one.

## References

- [requirements.md: DKIM2](https://github.com/photom/assaytrum/blob/79ffebc94d50d0ef5700e25e166422262d6f8d88/docs/reference/requirements.md#dkim2)
- [draft-12 §4.1](https://datatracker.ietf.org/doc/html/draft-ietf-dkim-dkim2-spec-12#section-4.1), [§5](https://datatracker.ietf.org/doc/html/draft-ietf-dkim-dkim2-spec-12#section-5), [§6.1](https://datatracker.ietf.org/doc/html/draft-ietf-dkim-dkim2-spec-12#section-6.1), [§6.2](https://datatracker.ietf.org/doc/html/draft-ietf-dkim-dkim2-spec-12#section-6.2) and [§11.2](https://datatracker.ietf.org/doc/html/draft-ietf-dkim-dkim2-spec-12#section-11.2)
- [ADR 0065](0065-the-public-api-follows-one-set-of-conventions-and-each-api-checks-the-limits-it-takes.md), the conventions of the public API
- [ADR 0125](0125-dkim2-signing-stops-when-the-earlier-fields-the-chain-of-custody-the-from-field-or-a-body-change-breaks-a-rule-hashes-with-sha-256-and-writes-its-tags-in-a-fixed-order.md), the errors of DKIM2 signing

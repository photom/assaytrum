# ADR 0099: The DKIM2 header.d and header.i of a field failure come from the tags that keep their rules

- Status: Accepted
- Date: 2026-12-19
- Affects: `header_d` and `header_i` of a DKIM2 result, and the `header.d` and `header.i` properties of the `dkim2` result in Authentication-Results

## Context

authres-02 §3.2.1 gives `header.d` the `d=` of the DKIM2-Signature field whose `i=` is 1, and omits it when no such field is present, or when the field is "sufficiently malformed that no "d=" value can be extracted from it". A verifier may report it with any result. authres-02 §3.2.2 gives `header.i` the `i=` of the signature that the failure is attributed to. It omits `header.i` for `pass` and `none`, and wherever the failure can't be attributed to any one signature. A failure reported against a Message-Instance field takes the `i=` of the DKIM2-Signature field whose `m=` references it, and a verifier that can't make that association omits the property.

When the DKIM2 fields pass the checks of draft-09 §14.2, every signature has its `i=`, `m=` and `d=`, and both properties follow. When they fail, the reader stops at the first failure, so some fields are never read whole. The draft string of a field failure names the field by the number it holds (ADR 0080). For DKIM1, `header.d` is written whenever the field has a `d=` whose value keeps its rule, even when the signature fails.

## Options considered

For `header.d`:
- (a) A DKIM2-Signature field whose tag list parses, whose `i=` has the value 1 and whose `d=` keeps its rule gives `d=`, even when another of its tags breaks.
- (b) Only an `i=1` field that passes all its own checks gives `d=`.
- (c) `header.d` is written only when the whole field set passes §14.2.

For `header.i` after a failure of §14.2:
- (d) Every failure that names one signature gives that signature's `i=`. For a Message-Instance failure, that is the one signature whose `m=` names the instance.
- (e) Only a DKIM2-Signature field that fails its own checks, or a duplicated `i=`, gives `header.i`.
- (f) No failure of §14.2 gives `header.i`.

## Decision

Options (a) and (d).

- Each DKIM2-Signature field within `dkim2_signature_count` is read as far as its tag list. Its `i=`, `m=` and `d=` count only where the value keeps its rule. Past the count no field is read (SAF-002), so neither property is written.
- `header.d` is the `d=` as written of the one field whose `i=` has the value 1, so `i=01` counts. It is omitted when two fields have that value, or when the field's `d=` is missing or breaks its rule. It is written with every result, as for DKIM1.
- `header.i` names the field as the draft string does (ADR 0080): by its digits as written, or by the value for a duplicated `i=`. The failures of §14.2 give it as follows:

| Failure | `header.i` |
|---|---|
| A DKIM2-Signature field fails its own checks | Its `i=` digits, if they keep their rule |
| Two DKIM2-Signature fields have the same `i=` | That value |
| A Message-Instance field fails its own checks with an `m=` that keeps its rule, is missing, is duplicated, or has a null body recipe | The `i=` digits of the one DKIM2-Signature field whose `m=` has that value, if they keep their rule |
| More fields of a kind than its count limit, a missing `i=`, or a Message-Instance field that no signature covers | Omitted |

A Message-Instance failure whose `m=` value is held by two DKIM2-Signature fields, or by none, omits `header.i`. So does one whose `m=` is too large to hold, since two such values can't be told apart.

A reader of the result then has, for diagnosis, the domain and the signature that the draft's own string points at. A value that keeps its rule is reported even when the field fails elsewhere, as for DKIM1, and nothing is guessed: a value that breaks its rule, or a choice between two fields, gives no property.

## Consequences

Positive:
- `header.d` reads the same way for DKIM1 and DKIM2.
- `header.i` and the draft string name the same field with the same number.

Negative:
- After a failure, the DKIM2-Signature fields are read again, as far as their tag lists.
- `header.d` of a result other than `pass` isn't an authenticated identity, and authres-02 §3.2.1 forbids using it for reputation or disposition. The caller has to keep to that.

## References

- [draft-gondwana-dkim2-authres-02 §3.2](https://datatracker.ietf.org/doc/html/draft-gondwana-dkim2-authres-02#section-3.2)
- [draft-ietf-dkim-dkim2-spec-09 §14.2](https://datatracker.ietf.org/doc/html/draft-ietf-dkim-dkim2-spec-09#section-14.2)
- [ADR 0080](0080-a-dkim2-draft-string-names-a-field-only-by-the-number-the-field-holds.md), the number that names a field
- [Authentication-Results](../reference/design/authentication-results.md#dkim2)

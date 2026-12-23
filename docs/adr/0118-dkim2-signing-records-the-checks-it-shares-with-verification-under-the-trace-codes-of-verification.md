# ADR 0118: DKIM2 signing records the checks it shares with verification under the trace codes of verification

- Status: Accepted
- Date: 2026-12-23
- Affects: the steps below `[7] dkim2.sign`

## Context

DKIM2 signing makes some of the checks that the next verifier will make: the DKIM2 fields already in the message, the chain of custody with the new signature, the From check, and the hashes of the highest Message-Instance (DK2-014, DK2-015). Each of them can stop signing. The trace has to record each check with its inputs and its outcome (TRC-002).

Verification already has a trace code for each of these checks. Nobody can rename a code or reuse it for something else ([Trace codes](../reference/trace-codes.md#rules)), so the codes that signing starts with stay.

## Options considered

- (a) The checks that signing shares with verification keep verification's codes. Steps that only signing has get codes under `dkim2.sign`.
- (b) Each step of DKIM2 signing gets a code of its own under `dkim2.sign`.

## Decision

Option (a). The maintainer chose it.

| Child of `dkim2.sign` | Step | Records |
|---|---|---|
| 1 | `dkim2.fields` | The DKIM2 fields of the message, when it has any |
| 2 | `dkim2.custody` | The chain of custody over the earlier signatures and the new one |
| 3 | `dkim2.from` | The From check for the new signature |
| 4 | `dkim2.instance` | The highest Message-Instance of the message against the version that it describes |
| 5 | `dkim2.sign.instance` | The new Message-Instance, when signing adds one |
| 6 | `dkim2.sign.signature` | The new DKIM2-Signature, with a child for each signer |

- The position tells whose step it is. Steps of verification stand below `[4]`, and steps of signing below `[7]`.
- A value that the signing caller gave, such as the `d=` of the new signature, names `caller` as the party that controls it. A value from the message names `sender`, as in verification.
- `dkim2.sign` holds the code of the `SignatureError` that stopped signing, and the check that found the fault is on the decided path.

With option (b), two codes would mean the same check, and a program that reads both traces would have to know both.

## Consequences

Positive:

- When the next verifier refuses a message, the operators of both systems can compare their traces step by step.
- One function writes the steps of a check for both traces, so they can't come to differ.

Negative:

- The code alone doesn't tell whether a step comes from signing. A program that searches a log for `dkim2.custody` has to read the position too.

## References

- [draft-09 §12](https://datatracker.ietf.org/doc/html/draft-ietf-dkim-dkim2-spec-09#section-12) and [§14](https://datatracker.ietf.org/doc/html/draft-ietf-dkim-dkim2-spec-09#section-14)
- [ADR 0034](0034-trace-step-codes-are-strings-listed-in-a-reference-page.md)
- [ADR 0110](0110-dkim2-signing-stops-when-the-earlier-fields-the-chain-of-custody-or-the-from-field-break-a-rule-hashes-with-sha-256-and-writes-its-tags-in-a-fixed-order.md)
- [ADR 0112](0112-each-context-owns-its-trace-codes-and-a-table-of-their-english-texts-and-the-english-renderer-sits-in-the-application-layer.md)

# ADR 0085: The DKIM2 chain of custody follows the order of §14.4, and an nd= in the highest signature awaits a caller that signs as it

- Status: Accepted
- Date: 2026-12-13
- Affects: the DKIM2 chain-of-custody check, the DKIM2 result, the trace, and an input of the verifying caller

## Context

Draft-09 §14.4 lists three checks of the chain of custody: the envelope against the `mf=` and `rt=` of the highest-numbered DKIM2-Signature (§12.2), the relaxed domain match of `d=` and `mf=` for every signature (§7.1 item 2), and the walk of §7.1 item 1 from the first signature to the last. It gives seven strings for their failures. A message can break more than one rule.

`nd=` names the signing domain of the next signature (§10.7, §12.3). By out-of-band arrangement, a message whose highest signature has `nd=` can travel over SMTP. The receiver can't check MAIL FROM and RCPT TO against it, so the message isn't Fully Verified, and the receiving system is expected to add a signature whose `d=` matches `nd=` (§12.3, §14.4). The draft lists `unexpected nd= tag` without saying when it applies, and leaves two more readings of its `nd=` strings open. assaytrum#231 records the three readings.

## Options considered

For a highest signature with `nd=`:

- (a) FAIL with `unexpected nd= tag`, wherever the message is verified.
- (b) FAIL with `unexpected nd= tag`, unless `nd=` is a domain that the verifying caller signs as next. Then the message isn't a failure: it isn't yet Fully Verified and awaits the caller's signature.

## Decision

Option (b), with these readings of the rest of §14.4.

- The checks run in the order of §14.4: the envelope against the highest signature, then `d=` against `mf=` for each signature, then the walk from `i=2` up. The first failure is named, and within one check the lowest `i=`.
- A highest signature with `nd=` gives `DKIM2-Signature i=<x> unexpected nd= tag`, with `<x>` its `i=`, unless the verifying caller signs as that domain. The input that carries the caller's domains, and how the result shows a message that awaits the caller's signature, come with a later ADR.
- The signature above one with `nd=` must have a `d=` with the same lookup form as `nd=`, without regard to ASCII case (ADS-003, ADS-008). When it doesn't, `DKIM2-Signature i=<x> nd= does not match` names the signature that holds `nd=`, as the other strings name the field that holds the first tag they name.
- A signature with `nd=` whose `d=` matches no `rt=` address of the signature below gives `DKIM2-Signature i=<x> d= does not match the rt= of i=<y>`, as one with `mf=<>` does, since §7.1 item 1 checks the two the same way.
- `nd=` together with `mf=` or `rt=` breaks §10.7 and gives the string of §14.2, `tag=<y> was unexpected`, before the chain of custody runs.

An MTA that `nd=` names verifies the message before it adds its own signature, and to it a highest signature with `nd=` is the state that §12.3 describes. Option (a) would fail every such message at the one system that the arrangement expects to fix it.

## Consequences

Positive:
- An MTA that `nd=` names can verify the message and add the signature that completes the chain.
- Each failure gives one of the strings of §14.4, in an order that a reader of §14.4 can follow.

Negative:
- The verifying caller has to say which domains it signs as, or every highest signature with `nd=` fails.
- A verifier that reads `unexpected nd= tag` as option (a), or names the signature above the `nd=` for `nd= does not match`, gives another result or string for the same message.

## References

- [draft-ietf-dkim-dkim2-spec-09 §7.1](https://datatracker.ietf.org/doc/html/draft-ietf-dkim-dkim2-spec-09#section-7.1), [§10.7](https://datatracker.ietf.org/doc/html/draft-ietf-dkim-dkim2-spec-09#section-10.7), [§12.3](https://datatracker.ietf.org/doc/html/draft-ietf-dkim-dkim2-spec-09#section-12.3), [§14.2](https://datatracker.ietf.org/doc/html/draft-ietf-dkim-dkim2-spec-09#section-14.2) and [§14.4](https://datatracker.ietf.org/doc/html/draft-ietf-dkim-dkim2-spec-09#section-14.4)
- [assaytrum#231](https://github.com/photom/assaytrum/issues/231)
- [DKIM2 design: The chain of custody](../reference/design/dkim2.md#the-chain-of-custody)

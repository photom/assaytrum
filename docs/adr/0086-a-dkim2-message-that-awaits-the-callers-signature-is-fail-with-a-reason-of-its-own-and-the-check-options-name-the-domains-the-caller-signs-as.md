# ADR 0086: A DKIM2 message that awaits the caller's signature is FAIL with a reason of its own, and the check options name the domains the caller signs as

- Status: Accepted
- Date: 2026-12-13
- Affects: the check options, the DKIM2 result, the chain-of-custody check, and the trace

## Context

[ADR 0085](0085-the-dkim2-chain-of-custody-follows-the-order-of-section-14-4-and-an-nd-in-the-highest-signature-awaits-a-caller-that-signs-as-it.md) says that a highest DKIM2-Signature with `nd=` isn't a failure at the verifying caller that signs as the `nd=` domain: the message isn't yet Fully Verified and awaits that caller's signature (draft-09 §12.3, §14.4). It left two questions to a later ADR: how the caller says which domains it signs as, and how the result shows such a message.

Draft-09 §14.1 defines five output states and calls a message that isn't a Fully Verified DKIM2 Message FAIL. draft-gondwana-dkim2-authres-02 §3.1 maps exactly those five states to Authentication-Results values: "No other result values are defined." assaytrum#233 records the gap between §14.1 and §12.3 and §14.4.

## Options considered

For the input:

- (a) A field of the check options, which `Check::new` validates.
- (b) A method that the caller calls for each message, before the header.

For the result:

- (c) A sixth state, outside the five of §14.1.
- (d) The state FAIL, with a reason of its own.

## Decision

Options (a) and (d).

- `CheckOptions` gets the field `dkim2_next_domains`, behind the `unstable-dkim2` feature: the domains that the verifying caller signs as next. `Check::new` checks that each has a lookup form, as it checks `receiving_host`, and gives an error code of its own for one that hasn't.
- A highest signature whose `nd=` has the lookup form of one of those domains, without regard to ASCII case, makes the result `Dkim2State::Fail` with the reason `Dkim2Reason::AwaitingSignature`, when every other check of draft-09 §14 passes. The result carries no draft text, since §14 has no string for this state.
- When another check fails, its reason and its string decide the result, as they would for any message.
- A highest signature with `nd=` that names none of those domains gives `unexpected nd= tag` (ADR 0085).

The caller knows the domains it signs as when it creates the check, as it knows its receiving host, so the options carry them. §14.1 calls this message FAIL, and authres-02 has a value only for the five states, so a sixth state would step outside both. A reason of its own lets the caller that `nd=` names tell this FAIL apart from the others.

## Consequences

Positive:
- The result keeps to the five states of §14.1 and to the values of authres-02.
- The caller that `nd=` names can tell, from the reason alone, that the message awaits its signature.

Negative:
- A caller that reads only the state sees FAIL for a message it is expected to sign and forward.
- A caller that signs as different domains for different messages has to create a check with the right options for each.

## References

- [draft-ietf-dkim-dkim2-spec-09 §12.3](https://datatracker.ietf.org/doc/html/draft-ietf-dkim-dkim2-spec-09#section-12.3), [§14.1](https://datatracker.ietf.org/doc/html/draft-ietf-dkim-dkim2-spec-09#section-14.1) and [§14.4](https://datatracker.ietf.org/doc/html/draft-ietf-dkim-dkim2-spec-09#section-14.4)
- [draft-gondwana-dkim2-authres-02 §3.1](https://datatracker.ietf.org/doc/html/draft-gondwana-dkim2-authres-02#section-3.1)
- [ADR 0085](0085-the-dkim2-chain-of-custody-follows-the-order-of-section-14-4-and-an-nd-in-the-highest-signature-awaits-a-caller-that-signs-as-it.md), the chain of custody
- [assaytrum#233](https://github.com/photom/assaytrum/issues/233)
- [DKIM2 design: The chain of custody](../reference/design/dkim2.md#the-chain-of-custody)

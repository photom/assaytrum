# ADR 0090: A DKIM2 signature string names the set that decides, and an RSA key under 1,024 bits is too short

- Status: Accepted
- Date: 2026-12-14
- Affects: the DKIM2 signature check and its result strings

## Context

Draft-09 §14.6 checks each sig-set of a DKIM2-Signature's `s=` with the key of its selector. Each set gets an intermediate result, and the sets combine by `sig-all` and `sig-any`. Step 4 gives PERMERROR to "An algorithm which a Verifier has not implemented, or which it regards as insecure, or a public key it regards as too short". The section lists five strings:

- `FAIL: DKIM2-Signature i=<x> selector <s1> incorrect signature`
- `FAIL: DKIM2-Signature i=<x> no group of signatures passed`
- `PERMERROR: DKIM2-Signature i=<x> selector <s1> algorithm unknown`
- `PERMERROR: DKIM2-Signature i=<x> selector <s1> algorithm insecure`
- `PERMERROR: DKIM2-Signature i=<x> public key <s1> too short`

It says that "there are many possible ways in which a complex combination of signatures can fail to give a PASS result and so this document does not try to provide text for all of them". A TEMPERROR or PERMERROR from a key fetch carries a string of §14.5. So the draft leaves open which set's string a combination carries, and which RSA keys are too short. §3.2 says that "Signers MUST use RSA keys of at least 1024 bits and SHOULD use keys of at least 2048 bits", and that "Verifiers MUST be able to validate signatures with keys ranging from 1024 bits to 4096 bits".

## Options considered

For a FAIL:

- (a) As [ADR 0088](0088-a-dkim2-hash-string-names-the-hash-name-and-only-a-single-group-names-its-first-failing-hash-set.md) does for hashes: with one group, the first sig-set in `s=` that fails gives `selector <s1> incorrect signature`, and with several groups the string is `no group of signatures passed`.
- (b) The first sig-set that fails always gives its string, and `no group of signatures passed` is never used.
- (c) Only an `s=` with a single sig-set names it, and any other gives `no group of signatures passed`.

For a TEMPERROR or PERMERROR:

- (d) The first sig-set in `s=` whose intermediate result equals the combined one gives its own string, with one group or several.
- (e) With one group the first such set gives its string, and with several groups the result carries no draft string.

For "too short":

- (f) An RSA modulus of fewer than 1,024 bits.
- (g) An RSA modulus of fewer than 2,048 bits.

## Decision

Options (a), (d) and (f).

- A FAIL with one group carries `selector <s1> incorrect signature` for the first sig-set in `s=` that fails. A FAIL with several groups carries `no group of signatures passed`.
- A TEMPERROR or PERMERROR carries the string of the first sig-set in `s=` whose intermediate result equals the combined one, within the first group whose result is the combined one: `public key <s1> could not be fetched` for TEMPERROR, and for PERMERROR `selector <s1> algorithm unknown`, `public key <s1> too short`, the key's string of §14.5, or no string for a limit. In `a,b|c`, where `a` fails and the keys of `b` and `c` can't be fetched, the first group fails and the second gives TEMPERROR, so the string names `c`, whose key a retry needs.
- An RSA key whose modulus has fewer than 1,024 bits is too short. A key whose modulus has more bits than `rsa_key_bits` stays PERMERROR with the limit and no string, as the limits say.
- assaytrum implements the three algorithms of §3 and regards none as insecure, so `algorithm insecure` doesn't arise.

The FAIL strings follow the reasons of ADR 0088. A TEMPERROR or a PERMERROR comes from one set, a key fetch, an unknown algorithm, a short key or a limit, and no group string exists for them, so the set that gives that result names its cause, however many groups there are. A 1,024-bit key is one that §3.2 requires verifiers to accept, so it can't be too short. Fewer bits than any signer may use is the floor that leaves every key §3.2 allows verifiable.

## Consequences

Positive:
- The FAIL strings of signatures and hashes follow one pattern.
- A TEMPERROR names the selector whose key a retry needs.
- Every key that §3.2 lets a signer use verifies.

Negative:
- With several groups, a TEMPERROR or PERMERROR names one set, though another group may have failed for another reason. The trace records every set.
- A 1,024-bit key verifies, though §3.2 asks signers for 2,048 bits.

## References

- [draft-ietf-dkim-dkim2-spec-09 §14.6](https://datatracker.ietf.org/doc/html/draft-ietf-dkim-dkim2-spec-09#section-14.6), [§14.5](https://datatracker.ietf.org/doc/html/draft-ietf-dkim-dkim2-spec-09#section-14.5) and [§3.2](https://datatracker.ietf.org/doc/html/draft-ietf-dkim-dkim2-spec-09#section-3.2)
- [ADR 0088](0088-a-dkim2-hash-string-names-the-hash-name-and-only-a-single-group-names-its-first-failing-hash-set.md), the hash strings
- [DKIM2 design: The signatures](../reference/design/dkim2.md#the-signatures)

# ADR 0123: The memory signer makes the secret number of a P-384 signature from the key and the hash

- Status: Accepted
- Date: 2026-12-23
- Affects: `MemorySigner` and `crypto::nistp384`

## Context

DKIM2 signs `nistp384-sha384` with ECDSA as FIPS 186-5 §6 defines it (draft-12 §3.4). Each ECDSA signature needs a per-message secret number k. Someone who learns the k of one signature can compute the private key from it, and so can someone who finds two signatures with the same k for different hashes. RFC 6979 §1 says that even slight biases in the random generation of k may be turned into attacks.

FIPS 186-5 has two ways to make k, and a verifier checks the signatures of both alike (§6):

- Randomized ECDSA takes k from a random bit generator (§6.3.1).
- Deterministic ECDSA computes k from the private key and the hash that it signs (§6.3.2). Its procedure in Appendix A.3.3 is the one of RFC 6979 §3.2.

RFC 6979 §3.6 also describes variants. One of them mixes additional data into the computation of k, such as a random value. FIPS 186-5 doesn't have it.

Draft-12 §3.4 doesn't say which way a signer uses. For ML-DSA-44, §3.5 recommends the variant that takes a random value.

The memory signer draws no random numbers itself. It takes them from the signing caller, through its `RandomSource` or a parameter of `sign_now` ([ADR 0071](0071-signing-goes-through-a-signer-the-caller-supplies-the-caller-can-have-each-signature-verified-and-the-memory-signer-takes-random-values-from-the-caller.md)). It can't tell a source that repeats its output from a random one.

## Options considered

- (a) The signer computes k from the key and the hash, as FIPS 186-5 §6.3.2 says.
- (b) It computes k from the key, the hash and a random value of the signing caller, as a variant of RFC 6979 §3.6.
- (c) It takes k from the signing caller's `RandomSource`, as FIPS 186-5 §6.3.1 says.

## Decision

Option (a).

- A `nistp384-sha384` request takes no random value. `sign_now` refuses one that has a value, as it does for Ed25519 (VAL-411).
- A signer made without a `RandomSource` signs these requests.

With option (c), a source that repeats its output gives the private key to anyone who reads two messages. Option (b) doesn't have that problem, but it isn't a procedure of FIPS 186-5, and the test vectors of RFC 6979 can't check it (RFC 6979 §3.6).

## Consequences

Positive:

- A faulty `RandomSource` can't give a P-384 key away.
- Tests compare the signatures with the ones that RFC 6979 Appendix A.2.6 publishes.
- A signing caller that has only Ed25519 and P-384 keys needs no `RandomSource`.

Negative:

- The same key and hash give the same signature each time. FIPS 186-5 §6 and RFC 6979 §4 say that this can help an attacker who measures the signer or makes it compute wrong results. `p384` aims for constant time ([ADR 0121](0121-assaytrum-depends-on-cryptography-crates-with-p384-for-dkim2-zeroize-and-thiserror-and-writes-everything-else-itself.md)). A signing caller that turns verification on (SGN-006) doesn't send a signature that was computed wrong. One that can't accept the rest of the risk keeps its key in an HSM or a key service (SGN-001).

## References

- [requirements.md: Signers](https://github.com/photom/assaytrum/blob/79ffebc94d50d0ef5700e25e166422262d6f8d88/docs/reference/requirements.md#signers)
- [draft-12 §3.4](https://datatracker.ietf.org/doc/html/draft-ietf-dkim-dkim2-spec-12#section-3.4) and [§3.5](https://datatracker.ietf.org/doc/html/draft-ietf-dkim-dkim2-spec-12#section-3.5)
- [FIPS 186-5](https://csrc.nist.gov/pubs/fips/186-5/final) §6, §6.3 and Appendix A.3
- RFC 6979 [§1](https://www.rfc-editor.org/rfc/rfc6979.html#section-1), [§3.2](https://www.rfc-editor.org/rfc/rfc6979.html#section-3.2), [§3.6](https://www.rfc-editor.org/rfc/rfc6979.html#section-3.6), [§4](https://www.rfc-editor.org/rfc/rfc6979.html#section-4) and [Appendix A.2.6](https://www.rfc-editor.org/rfc/rfc6979.html#appendix-A.2.6)
- [ADR 0071](0071-signing-goes-through-a-signer-the-caller-supplies-the-caller-can-have-each-signature-verified-and-the-memory-signer-takes-random-values-from-the-caller.md), the signer and the memory signer

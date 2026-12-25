# ADR 0072: The signing caller chooses how wide the memory signer holds the primes of an RSA key

- Status: Accepted
- Date: 2026-12-04
- Affects: `MemorySigner::add_rsa_key`, `RsaPrimeWidth`, `KeyError`, and `crypto::rsa::secret`

## Context

An RSA modulus is the product of two distinct primes (RFC 8017 §3.2), and an RSAPrivateKey holds both (RFC 8017 Appendix A.1.2). RFC 8017 doesn't require the primes to have the same number of bits. Key generators usually give each prime half the bits of the modulus, but a valid key can have primes of 256 and 768 bits, or of 1,023 and 1,025 bits.

The memory signer holds RSA keys through the `rsa` crate ([ADR 0049](0049-assaytrum-depends-on-cryptography-crates-zeroize-and-thiserror-and-writes-everything-else-itself.md)). `rsa` stores each prime and its CRT exponent in a width that it takes from the modulus, which is public, so that the time of each signature doesn't depend on the sizes of the secret primes. It offers two widths, and the policy decides which keys it can hold:

| Width | Primes it holds | Public exponents it holds | Signing |
|---|---|---|---|
| Half the bits of the modulus, rounded up | Each at most half the bits of the modulus, rounded up | Any that agrees with the other parts | CRT with half-width numbers |
| The bits of the modulus | Any two that multiply to the modulus | At most 2^33 − 1 | CRT with modulus-width numbers, which is slower |

No width holds both a wide prime and an exponent above 2^33 − 1. `rsa` reports a prime that is too wide for its width as `InvalidPrime`, which doesn't tell the caller that the key is valid. The `rsa` documentation says that the width policy has to be public configuration, chosen without looking at the sizes of the secret primes and without retrying a failed import at the other width.

## Options considered

- (a) The memory signer holds every key at half width, and refuses a key whose primes are wider.
- (b) It holds every key at modulus width.
- (c) It tries half width and, if that refuses the primes, tries modulus width.
- (d) The signing caller chooses the width for each key it adds, with half width as the default.

## Decision

Option (d).

- `MemorySigner::add_rsa_key` takes an `RsaPrimeWidth` after the DER: `Half` or `Modulus`. `Half` is the default.
- `Half` holds a key whose primes have at most half the bits of the modulus, rounded up, with any public exponent that agrees with the other parts.
- `Modulus` holds a key with primes of any size and a public exponent of at most 2^33 − 1, and signs more slowly.
- `add_rsa_key` reads the DER, then checks the size of the modulus (VAL-402) and the shape of the parts: an odd modulus, an odd public exponent from 3 below it, and no other part longer than the modulus (VAL-401). These checks compare lengths and bit counts only, so no arithmetic with the key comes before the size check.
- If the chosen width holds the key, `add_rsa_key` builds it there and checks that its parts agree (VAL-401).
- If the chosen width doesn't hold the key and the other width does, `add_rsa_key` builds the key once at the other width to check its parts, and then drops it. A key whose parts agree gets the code of the chosen width, and one whose parts don't agree gets `key.invalid`:
  - With `Half`, a valid key with a wider prime gets `key.rsa_primes` (VAL-406). Its description says that RFC 8017 allows the key and that `Modulus` holds it.
  - With `Modulus`, a valid key whose public exponent is above 2^33 − 1 gets `key.rsa_exponent` (VAL-407). Its description says that `Modulus` can't hold that exponent and that `Half` holds the key.
- A key with both a wider prime and a public exponent above 2^33 − 1 gets `key.rsa_unsupported` at either width (VAL-408). No width can build it, so assaytrum can't check its parts, and the description makes no claim about them.
- assaytrum never chooses the width from the sizes of the primes, and never holds a key at a width the caller didn't choose. It reads the sizes only to report which rule a key breaks, and builds a key at the other width only to check it.
- The width affects only signing with the caller's own key. Keys in DNS go through verification, which reads only the public key.

Option (a) refuses valid keys with an error that doesn't say why. Option (b) makes every signature slower and refuses exponents above 2^33 − 1 for every key. Option (c) chooses the width from the sizes of the secret primes, which the `rsa` documentation advises against, and still refuses a wide prime with a large exponent. Reporting the code of a width without the check at the other width would tell the caller that a broken key is valid.

## Consequences

Positive:
- A signing caller with an unbalanced key can hold it, and the error for such a key under the default says how.
- Each width's limit has its own code, which comes only for a key whose parts agree, so a caller can tell a valid key that needs the other width from a broken key, which gets `key.invalid`.
- A key that no width holds gets one code at both widths, so the caller doesn't go back and forth between them.
- The width is a fixed part of how the caller adds its key, as `rsa` advises.

Negative:
- `add_rsa_key` takes one more parameter.
- A key with a wide prime and an exponent above 2^33 − 1 can't be held at either width, and assaytrum can't tell whether its parts agree.
- Refusing a key for its width costs one more build, at the other width, once when the key is added.
- Signing at modulus width is slower.

## References

- [requirements.md: Signers](https://github.com/photom/assaytrum/blob/79ffebc94d50d0ef5700e25e166422262d6f8d88/docs/reference/requirements.md#signers), SGN-005
- [ADR 0049](0049-assaytrum-depends-on-cryptography-crates-zeroize-and-thiserror-and-writes-everything-else-itself.md), the cryptography crates
- [ADR 0071](0071-signing-goes-through-a-signer-the-caller-supplies-the-caller-can-have-each-signature-verified-and-the-memory-signer-takes-random-values-from-the-caller.md), the memory signer
- [RFC 8017 §3.2](https://www.rfc-editor.org/rfc/rfc8017.html#section-3.2) and [Appendix A.1.2](https://www.rfc-editor.org/rfc/rfc8017.html#appendix-A.1.2)

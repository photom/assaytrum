# ADR 0108: assaytrum zeroes its own copies of a private key, and documents what the cryptography crates leave

- Status: Superseded by ADR 0109
- Date: 2026-12-22
- Affects: SEC-001, `MemorySigner`, and the private key types in `crypto`

## Context

`MemorySigner` holds private keys in memory. A key shouldn't stay readable after the signer that held it is dropped, because a core dump or a bug that discloses memory would then give the key away.

A zeroed value is overwritten with zeros before its memory is freed. assaytrum can do that for the copies of a key that it makes and keeps itself. The cryptography crates of [ADR 0049](0049-assaytrum-depends-on-cryptography-crates-zeroize-and-thiserror-and-writes-everything-else-itself.md) hold keys and work with them in memory of their own. They zero most of it, and each of them leaves something:

| Crate | What it leaves | When |
|---|---|---|
| `rsa` 0.10.0 | The primes and the CRT coefficient, in freed heap memory | Making a key leaves both primes, and so does each signature. Dropping a key leaves the coefficient, and the first prime, which `rsa` keeps a second time with it. When `rsa` refuses a key, it can leave the private exponent too |
| `ml-dsa` 0.1.3 | ρ′ and K of FIPS 204 Algorithm 6, on the stack | Making a key from its seed. A debug build leaves the seed too, and K at each signature |
| `ed25519-dalek` 3.0.0 | The secret scalar and the nonce prefix (RFC 8032 §5.1.5), on the stack, in a debug build | Making a key leaves the scalar, and each signature leaves the nonce prefix. A release build left neither |

A test program on x86-64 Linux with Rust 1.99 showed this. It used each crate alone to make a key, sign and drop the key, and had `rsa` refuse a key whose modulus isn't the product of its primes. It searched the freed heap blocks and the unused stack for the values. It doesn't find a copy that is partly overwritten or held in another form, so the crates may leave more. The CRT coefficient is such a value: `rsa` holds it in Montgomery form, and its source shows that it isn't zeroed.

Any row of the table is enough to sign as the domain. One prime gives the whole RSA key, ρ′ gives the secret vectors of the ML-DSA-44 key, and the scalar signs in place of the Ed25519 key.

## Options considered

- (a) assaytrum zeroes its own copies of a key, and the documents say what the crates can leave.
- (b) SEC-001 covers the memory of the crates too, and `MemorySigner` holds a type of key only once its crate zeroes everything.

## Decision

Option (a). The maintainer chose it.

- assaytrum zeroes each copy of a key that it makes and keeps itself, before the memory is freed.
- A copy that assaytrum hands to a crate is the crate's to zero. Where a crate has a feature that zeroes its keys, assaytrum turns it on.
- assaytrum doesn't make copies of a key that it could avoid. Where a crate offers a value that it already holds, assaytrum reads that value and doesn't have it computed again.
- Moving a key whose crate keeps the secret inline can leave a copy on the stack. assaytrum can't zero that copy without `unsafe`, which the workspace forbids. So it holds an Ed25519 key as its 32 octets on the heap, and makes the crate's type for each use. For an ML-DSA-44 key, `MemorySigner` makes the crate's type once, when the key is added, and moves it to the heap there. It doesn't make it again for each signature, because each time would leave ρ′ and K.
- What the crates leave is a limit of `MemorySigner`, which its documentation states. A signing caller that can't accept the limit supplies its own `Signer` and keeps its keys in an HSM or a key service (SGN-001).

## Consequences

Positive:

- SEC-001 promises what assaytrum can keep.
- Adding an RSA key leaves no more copies than `rsa` alone leaves.

Negative:

- Someone who can read the memory of the process may find an RSA prime, or the values that an ML-DSA-44 key signs with, even after the `MemorySigner` is dropped.
- Making the Ed25519 key for each use takes about as long as the signature itself.

## References

- [requirements.md: Private keys](https://github.com/photom/assaytrum/blob/79ffebc94d50d0ef5700e25e166422262d6f8d88/docs/reference/requirements.md#private-keys)
- [Threat model: Risks left to the caller](../reference/design/threat-model.md#risks-left-to-the-caller)
- [RFC 8032 §5.1.5](https://www.rfc-editor.org/rfc/rfc8032.html#section-5.1.5)
- [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final), Algorithm 6
- [ADR 0049](0049-assaytrum-depends-on-cryptography-crates-zeroize-and-thiserror-and-writes-everything-else-itself.md), the cryptography crates
- [ADR 0071](0071-signing-goes-through-a-signer-the-caller-supplies-the-caller-can-have-each-signature-verified-and-the-memory-signer-takes-random-values-from-the-caller.md), the signer and the memory signer

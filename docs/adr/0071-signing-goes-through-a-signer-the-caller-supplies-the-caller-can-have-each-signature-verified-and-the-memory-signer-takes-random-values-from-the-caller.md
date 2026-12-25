# ADR 0071: Signing goes through a signer the caller supplies, the caller can have each signature verified, and the memory signer takes random values from the caller

- Status: Accepted
- Date: 2026-12-03
- Supersedes: [ADR 0042](0042-signing-goes-through-a-signer-the-caller-supplies-and-the-caller-can-have-each-signature-verified.md)
- Affects: DKIM and DKIM2 signing in `crates/assaytrum`, `MemorySigner` and `RandomSource`, the private key types, assaytrum-milter, and the demo

## Context

assaytrum signs with DKIM (RFC 6376, RFC 8463) and DKIM2 (`draft-ietf-dkim-dkim2-spec-09`). Each signature needs a private key. Operators often keep signing keys in a hardware security module or a remote key service, where the key never leaves the device, and those services answer asynchronously. assaytrum is a library and does no I/O ([ADR 0017](0017-the-core-does-no-io-and-the-caller-drives-it.md)), so it can't call such a service itself.

The algorithms sign different data:
- `rsa-sha256` signs a SHA-256 hash with RSASSA-PKCS1-v1_5 (RFC 6376 §3.3.2, draft-09 §3.2, RFC 8017 §8.2).
- `ed25519-sha256` signs a SHA-256 hash, which Ed25519 takes as its message (RFC 8463 §3, draft-09 §3.3).
- `mldsa44` is pure ML-DSA: the field values go into the signature algorithm without being hashed first, with the context string `DKIM2` (draft-09 §3.4). A signer for ML-DSA-44 therefore needs the whole signing input, not a hash. Draft-09 §3.4 also recommends the hedged variant, which needs a random value for each signature.

A signer states its public key before signing, but the core can't tell whether the private key it then uses matches that public key. A key service set up with the wrong key ID, or a key changed in the signer but not in DNS, gives signatures that every receiver fails. A faulty signing device can also return a wrong signature. Some callers want assaytrum to catch such signatures before they leave, at the cost of one verification per signature. A milter runs for a long time and shouldn't need a restart to start or stop checking.

Tests and the demo still need to sign with a key held in memory (DEM-006), and those keys must not leak through timing (SEC-003). The `rsa` crate computes RSA signatures with constant-time arithmetic. When the caller also gives it a random number generator, it blinds each signature with random values, for example by multiplying the input by a random value raised to the public exponent, so the secret computation runs on values an observer can't predict. Without a generator it signs without blinding. assaytrum builds `rsa` without `getrandom` ([ADR 0049](0049-assaytrum-depends-on-cryptography-crates-zeroize-and-thiserror-and-writes-everything-else-itself.md)), so blinding needs random values from the signing caller. `rsa` takes a generator through the `TryCryptoRng` trait of `rand_core`, which it re-exports. It draws a blinding value below the modulus and draws again until the value has an inverse, so the number of octets it reads isn't fixed. An RSASSA-PKCS1-v1_5 signature doesn't depend on the blinding values, because its encoding is deterministic (RFC 8017 §8 and §9.2).

## Options considered

For the signer:
- (a) The caller passes a private key, and the core signs with it.
- (b) The core hands the data to sign to a signer that the caller supplies and takes the signature back, as it hands DNS questions to the resolver. The library ships a signer for keys held in memory.
- (c) Both: a key-in-memory path inside the core, and a separate path for outside signers.

For checking the signatures that come back:
- (d) The core verifies every signature.
- (e) The caller turns verification on or off for each call, and it is off by default.
- (f) The library offers a check that signs a fixed input once when the caller sets up a signer, and verifies the result.
- (g) The core checks only the size.

For RSA in the memory signer:
- (h) It signs without blinding and relies on constant-time arithmetic.
- (i) It blinds with values from its `RandomSource` when it has one, and signs without blinding when it doesn't.
- (j) It blinds with values from its `RandomSource`, and refuses an RSA request when it has none.
- (k) `MemorySigner::sign_now` takes a `RandomSource` in place of the 32-octet value for ML-DSA-44, and every algorithm draws from it.

## Decision

Options (b), (e) and (j).

- Once a signature's input is complete, the check hands a signing request to the caller: the algorithm, and the data that algorithm signs. For `rsa-sha256` and `ed25519-sha256` that data is the SHA-256 hash. For `mldsa44` it is the whole signing input with the context string `DKIM2`. The caller passes the request to its signer and gives the signature back to the check.
- Before signing, a signer states its algorithm and public key. The core refuses an RSA key under 1024 bits (RFC 8301 §3.2), and for DKIM2 an RSA key whose public exponent isn't 65537 (draft-09 §3.2).
- The core checks that each signature it gets back has the size that its algorithm and key give. A signer error, or a signature of the wrong size, stops signing with an error that names the signer. It never turns into a protocol result.
- The caller can turn on verification for a call. With it on, the core verifies each signature it gets back with the public key that the signer stated, before it writes the header field. A signature that doesn't verify stops signing with an error that names the signer, as a signature of the wrong size does, and no header field comes out. Verification is off by default.
- The option belongs to each call, and assaytrum keeps no state from one call to the next. A caller that runs for a long time, such as a milter, can turn verification on or off for the next message without a restart.
- The driver of ADR 0017 accepts a signer, as it accepts a resolver.

The library ships a signer for keys held in memory, `MemorySigner`. Its key types follow SEC-001 to SEC-003. Tests check its signatures, and it doesn't verify them at run time. It draws no random numbers itself, and takes them from the signing caller:
- ML-DSA-44 uses the hedged variant with a 32-octet random value for each signature: the `random` parameter of `sign_now`, or a value from the signer's `RandomSource` through the `Signer` trait.
- RSA blinds each signature with octets from the signer's `RandomSource`, through both `sign_now` and the trait. An adapter inside the signer implements `rand_core`'s `TryCryptoRng` for the source and calls `fill` as often as `rsa` asks for octets. A failure of `fill` stops that signature with `signer.random_unavailable`, and the description holds the source's own text.
- A signer made without a `RandomSource` refuses RSA requests, and ML-DSA-44 requests through the trait, with `signer.random_unavailable`.
- Ed25519 takes no random value (RFC 8032 §5.1.6).
- A `RandomSource` gives random octets. A source that gives the same octets each time can keep RSA signing from finishing, because `rsa` draws until a blinding value works. A test that needs repeatable values uses a source whose output varies, such as a counter or a generator started from a fixed seed, never a constant value.

The memory signer is a signer like any other: the core hands it requests and takes signatures back. Its random values go from the signing caller to the signer and never pass through the core, which takes no random values (IO-001).

Option (a) puts every key into the core's memory and leaves keys in a hardware security module out. Option (c) gives the core two signing paths to keep in step. Option (d) costs a verification on every signature for callers that trust their signer. Option (f) needs the library or the caller to remember which signers passed the check, and it doesn't catch a fault that comes after the check. Option (h) leaves RSA keys with one defence where `rsa` offers two. Option (i) signs the same request with or without blinding depending on how the signer was made, and nothing in the result tells the caller which. Option (k) changes the signature of `sign_now`, and a test that fixes ML-DSA-44's random value has to write a source instead of passing 32 octets. A limit on the octets that a signature may read would add a number that no specification gives, so the signer sets none.

## Consequences

Positive:
- A key in a hardware security module or a key service works without any change to the core, and the key never enters assaytrum's memory.
- One signing path serves every kind of key, so tests of the built-in signer exercise the same core code that an outside signer uses.
- The core holds no private key, so the trace and errors have no key to leak (SEC-002).
- A caller that wants to know its signatures are good turns verification on, and turns it off again, without stopping.
- Every RSA signature from the memory signer is blinded, on top of `rsa`'s constant-time arithmetic.
- A test that signs RSA with a source started from a fixed seed gets the same signature on every run, because the encoding is deterministic. With any other source the signature is the same too.
- The adapter needs no crate beyond `rsa`, and `getrandom` stays out of the build.

Negative:
- An ML-DSA-44 signer receives the whole signing input. The header field limits (SAF-002) bound its size, but it can be several kilobytes.
- Signing has one more round trip, from the core to the signer and back.
- With verification off, a signature made with the wrong key leaves assaytrum, and receivers fail it.
- With verification on, each signature costs one verification more.
- A signing caller that signs RSA with the memory signer, tests included, has to supply a `RandomSource`.
- A source that repeats its output keeps RSA signing from finishing, and the signer can't detect it.
- Blinding adds work to each signature, such as an exponentiation with the public exponent and a modular inverse.

## References

- [requirements.md: Signers, Private keys](https://github.com/photom/assaytrum/blob/79ffebc94d50d0ef5700e25e166422262d6f8d88/docs/reference/requirements.md#signers)
- [ADR 0017](0017-the-core-does-no-io-and-the-caller-drives-it.md), the core does no I/O
- [ADR 0049](0049-assaytrum-depends-on-cryptography-crates-zeroize-and-thiserror-and-writes-everything-else-itself.md), the cryptography crates
- [RFC 6376 §3.3.2](https://www.rfc-editor.org/rfc/rfc6376.html#section-3.3.2), [RFC 8463 §3](https://www.rfc-editor.org/rfc/rfc8463.html#section-3), [RFC 8017 §8](https://www.rfc-editor.org/rfc/rfc8017.html#section-8) and [§9.2](https://www.rfc-editor.org/rfc/rfc8017.html#section-9.2), [RFC 8032 §5.1.6](https://www.rfc-editor.org/rfc/rfc8032.html#section-5.1.6)
- [draft-ietf-dkim-dkim2-spec-09 §3](https://datatracker.ietf.org/doc/html/draft-ietf-dkim-dkim2-spec-09#section-3)

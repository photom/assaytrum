# Signers and private keys

How a signing gets its signatures from a signer that the signing caller supplies, what the signer signs with each algorithm, the signer that the library ships, and how private keys are kept out of everything else. [Lifecycle](lifecycle.md#signing) gives the states of a signature, and [DKIM](dkim.md#signing) and [DKIM2](dkim2.md#signing) the header fields.

## Contents

- [The signer](#the-signer)
- [Algorithms](#algorithms)
- [The memory signer](#the-memory-signer)
- [Private keys](#private-keys)

## The signer

```mermaid
sequenceDiagram
    participant Caller as Signing caller
    participant Signing
    participant Signer
    Caller->>Signer: which algorithm and public key
    Signer-->>Caller: signer statement
    Caller->>Signing: options with the statement
    Note over Signing: refuses a key that the protocol doesn't allow
    Signing-->>Caller: signing request with the data to sign
    Caller->>Signer: data to sign
    Signer-->>Caller: signature or failure
    Caller->>Signing: signature or failure
    Note over Signing: checks the size, and the signature when verify is on
    Signing-->>Caller: header fields to add, or an error
```

| Rule | Requirements |
|---|---|
| The signing caller supplies the signer, which keeps its key in memory, in a hardware security module or in a remote key service. It can answer at once or later. The core never holds a key that an outside signer keeps | SGN-001, [ADR 0071](../../adr/0071-signing-goes-through-a-signer-the-caller-supplies-the-caller-can-have-each-signature-verified-and-the-memory-signer-takes-random-values-from-the-caller.md) |
| Before it signs, a signer states its algorithm and its public key. The core refuses an RSA key under 1,024 bits (RFC 8301 §3.2, draft-12 §3.2), and for DKIM2 an RSA key whose public exponent isn't 65537 (draft-12 §3.2) | SGN-003 |
| The core checks that each signature has the size that its algorithm and key give. A failure of the signer or a signature of the wrong size stops that kind of signing with an error that names the signer, never with a protocol result | SGN-004 |
| The signing caller can turn on, for each signing, a check of the signatures that come back. The core then verifies each one with the public key of the statement before it writes the header field, and a signature that doesn't verify stops the signing as a wrong size does. This check is off by default | SGN-006, ADR 0071 |
| assaytrum keeps no state from one signing to the next, so a signing caller that runs for a long time can turn that check on or off for the next message without a restart | SGN-006 |

## Algorithms

The signer gets the data that its algorithm signs, and not the message (SGN-002). The last two algorithms exist only with the `unstable-dkim2` feature.

| Algorithm | Data to sign | Signature | Signature size | Specification |
|---|---|---|---|---|
| `rsa-sha256` | The SHA-256 hash of the signing input | RSASSA-PKCS1-v1_5 | The octets of the modulus | RFC 6376 §3.3.2, draft-12 §3.2, RFC 8017 §8.2 |
| `ed25519-sha256` | The SHA-256 hash, which Ed25519 takes as its message | Ed25519 | 64 octets | RFC 8463 §3, draft-12 §3.3, RFC 8032 §5.1.6 |
| `nistp384-sha384` | The SHA-384 hash | ECDSA on P-384, as r and then s, 48 octets each | 96 octets | draft-12 §3.4 |
| `mldsa44` | The whole signing input, unhashed | ML-DSA-44 with the context string `DKIM2` | 2,420 octets | draft-12 §3.5 |

The input of `mldsa44` is no longer than the header section and the new fields, which the [header limits](header-section.md#limits) bound (SAF-002).

## The memory signer

The library ships `MemorySigner`, a signer for keys held in memory, which tests and the demo use (SGN-005).

| Algorithm | How it signs | Requirements |
|---|---|---|
| `rsa-sha256` | It blinds each signature with random values from the signing caller's `RandomSource`, and refuses to sign when it has none | SGN-005, SEC-003 |
| `ed25519-sha256` | As RFC 8032 §5.1.6 says, which takes no random value | SGN-005 |
| `nistp384-sha384` | With the deterministic ECDSA of FIPS 186-5 §6.3.2, which takes no random value | SGN-005, [ADR 0123](../../adr/0123-the-memory-signer-makes-the-secret-number-of-a-p-384-signature-from-the-key-and-the-hash.md) |
| `mldsa44` | With the hedged variant that draft-12 §3.5 recommends, and a random value from the signing caller for each signature | SGN-005, ADR 0071 |

## Private keys

| Rule | Requirements |
|---|---|
| The types that hold a private key neither print nor format it | SEC-001 |
| assaytrum zeroes its own copies of a key before it frees their memory. It also zeroes the stack after each call in which a cryptography crate works with an Ed25519, P-384 or ML-DSA-44 key, as far as the compiler allows, so such a call needs [enough free stack](concurrency.md#stack-of-the-calling-thread) | SEC-001, [ADR 0122](../../adr/0122-assaytrum-zeroes-the-stack-after-a-cryptography-crate-has-worked-with-an-ed25519-p-384-or-ml-dsa-44-key.md) |
| `rsa` zeroes most of what it holds, but can leave parts of an RSA key in memory that it has freed. [Risks left to the caller](threat-model.md#risks-left-to-the-caller) says what a signing caller can do about it | SEC-001, ADR 0122 |
| No private key appears in a trace, an error, a log, a snapshot or a saved case of the demo | SEC-002 |
| Signing doesn't leak the private key through its timing. When a crate that assaytrum uses has a known timing advisory, an ADR records the decision and its limits | SEC-003 |

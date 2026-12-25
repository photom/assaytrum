# ADR 0122: assaytrum zeroes the stack after a cryptography crate has worked with an Ed25519, P-384 or ML-DSA-44 key

- Status: Accepted
- Date: 2026-12-23
- Supersedes: ADR 0109
- Affects: SEC-001, `MemorySigner`, and the private key types in `crypto`

## Context

`MemorySigner` holds private keys in memory. A key shouldn't stay readable after the signer that held it is dropped, because a core dump or a bug that discloses memory would then give the key away.

A zeroed value is overwritten with zeros before its memory is freed. assaytrum can do that for the copies of a key that it makes and keeps itself. The cryptography crates of [ADR 0121](0121-assaytrum-depends-on-cryptography-crates-with-p384-for-dkim2-zeroize-and-thiserror-and-writes-everything-else-itself.md) work with a key in memory of their own. They zero most of it, and each of them leaves something:

| Crate | Where | What it leaves |
|---|---|---|
| `rsa` 0.10.0 | Freed heap memory | Making a key and each signature leave both primes. Dropping a key leaves the CRT coefficient, and the first prime, which `rsa` keeps a second time with it. When `rsa` refuses a key, it can leave the private exponent too |
| `ed25519-dalek` 3.0.0 | The stack | Each signature leaves its secret nonce, the r of RFC 8032 §5.1.6. A debug build also leaves the secret scalar when it computes the public key, and the prefix of RFC 8032 §5.1.5 at each signature |
| `p384` 0.14.0 | The stack | Computing the public key leaves the private key d. Each signature leaves k⁻¹, the inverse of the per-message secret number k of FIPS 186-5 §6.3. A release build also leaves k, and a debug build d and e + r·d of FIPS 186-5 §6.4.1 |
| `ml-dsa` 0.1.3 | The stack | Making a key leaves ρ′, K and the secret vectors s1 and s2 of FIPS 204 Algorithm 6. Computing the public key leaves A·s1. Each signature leaves ρ″ and the mask y of FIPS 204 Algorithm 7. A debug build also leaves the seed when it makes a key, and K at each signature |

A test program on x86-64 Linux with Rust 1.99 showed this, in debug and release builds. It searched the freed heap blocks and the unused stack for the values. For P-384 it also searched for each value in Montgomery form, the form in which `p384` computes and in which it leaves most of them. It doesn't find a value that is partly overwritten or held in a form that it doesn't look for, so the crates may leave more. The CRT coefficient is such a value: `rsa` holds it in Montgomery form, and its source shows that it isn't zeroed.

Each row of the table is enough to sign as the domain. One prime gives the whole RSA key. An Ed25519 nonce and the signature made with it give the secret scalar. For P-384, k or k⁻¹ gives d together with the signature and the hash that it signs, and so does e + r·d. For ML-DSA-44, s1 is enough. A·s1 and the public matrix give s1, and so do the mask y and the signature made with it.

FIPS 204 §3.6.3 says that an implementation of ML-DSA "shall ensure that any potentially sensitive intermediate data is destroyed as soon as it is no longer needed". Only the seed and the public matrix may be kept. FIPS 186-5 §6, which draft-12 §3.4 cites for `nistp384-sha384`, has the step "Securely destroy k and k⁻¹" (§6.4.1). RFC 8032 and RFC 8017 have no such rule.

The workspace forbids `unsafe`. `zeroize`, on which assaytrum depends, has a safe function for the stack: `zeroize_stack` overwrites as many octets below its caller as the caller asks for.

## Options considered

- (a) assaytrum zeroes its own copies of a key, and the documents say what the crates leave.
- (b) assaytrum also zeroes the stack after each call to a crate that leaves values of a key there. The documents say what `rsa` leaves in freed heap memory, which assaytrum can't reach.
- (c) `MemorySigner` holds a type of key only once its crate zeroes everything itself.

## Decision

Option (b). The maintainer chose it.

- assaytrum zeroes each copy of a key that it makes and keeps itself, before the memory is freed. It doesn't make copies that it could avoid. Where a crate offers a value that it already holds, assaytrum reads that value and doesn't have it computed again.
- A copy that assaytrum hands to a crate is the crate's to zero. Where a crate has a feature that zeroes its keys, assaytrum turns it on.
- assaytrum holds the 32 octets of an Ed25519 key, the 48 octets of a P-384 key, and the expanded ML-DSA-44 key on the heap. A key that is moved from one place on the stack to another can leave a copy there.
- Each call to `ed25519-dalek`, `p384` or `ml-dsa` that works with a private key runs in a function that the compiler is told not to inline. After it returns, assaytrum zeroes the stack below, where the call ran:

| Call | Stack that it uses, debug and release | Zeroed after it |
|---|---|---|
| `ed25519-dalek` computes a public key or signs | Less than 16 KiB | 32 KiB |
| `p384` computes a public key or signs | 17 KiB and 9 KiB | 32 KiB |
| `ml-dsa` makes a key | 441 KiB and 171 KiB | 512 KiB |
| `ml-dsa` computes a public key | 267 KiB and 120 KiB | 320 KiB |
| `ml-dsa` signs | 201 KiB and 78 KiB | 320 KiB |

- A test runs each of these calls on a thread whose whole stack is as large as the zeroed part. If a new version of a crate or of Rust needs more, the test fails.
- The documentation of each public call that zeroes the stack states how much stack the call needs. A thread with less overflows its stack, which ends the process, so the call can't return an error for it.
- Zeroing the stack is best effort. The compiler may inline a function that it is told not to, and nothing zeroes the registers. Where Rust has no stable `asm!`, as on WebAssembly, `zeroize_stack` uses `core::hint::black_box`, for which the standard library makes no security promise ([assaytrum#365](https://github.com/photom/assaytrum/issues/365)).
- What `rsa` leaves is a limit of `MemorySigner`, which its documentation states. A signing caller that can't accept a limit supplies its own `Signer` and keeps its keys in an HSM or a key service (SGN-001).

## Consequences

Positive:

- The test program finds none of the values of an Ed25519, P-384 or ML-DSA-44 key after a key is added, gives its public key, signs or is dropped, in debug and release builds.
- Adding an RSA key leaves no more copies than `rsa` alone leaves.

Negative:

- Adding an ML-DSA-44 key needs 576 KiB of stack, and signing with one needs 384 KiB. A signing caller whose threads have less has to give them more.
- Zeroing takes about 2 µs for each 256 KiB.
- Making the Ed25519 or P-384 key for each use takes about as long as the signature itself.
- Someone who can read the memory of the process may find an RSA prime, even after the `MemorySigner` is dropped.

## References

- [requirements.md: Private keys](https://github.com/photom/assaytrum/blob/79ffebc94d50d0ef5700e25e166422262d6f8d88/docs/reference/requirements.md#private-keys)
- [Threat model: Risks left to the caller](../reference/design/threat-model.md#risks-left-to-the-caller)
- [Concurrency: Stack of the calling thread](../reference/design/concurrency.md#stack-of-the-calling-thread)
- [RFC 8032 §5.1.5](https://www.rfc-editor.org/rfc/rfc8032.html#section-5.1.5) and [§5.1.6](https://www.rfc-editor.org/rfc/rfc8032.html#section-5.1.6)
- [draft-12 §3.4](https://datatracker.ietf.org/doc/html/draft-ietf-dkim-dkim2-spec-12#section-3.4) and [FIPS 186-5](https://csrc.nist.gov/pubs/fips/186-5/final) §6.3 and §6.4.1
- [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) §3.6.3, Algorithm 6 and Algorithm 7
- [`zeroize_stack`](https://docs.rs/zeroize/1.9.2/zeroize/fn.zeroize_stack.html) and [`black_box`](https://doc.rust-lang.org/std/hint/fn.black_box.html)
- [ADR 0121](0121-assaytrum-depends-on-cryptography-crates-with-p384-for-dkim2-zeroize-and-thiserror-and-writes-everything-else-itself.md), the cryptography crates
- [ADR 0071](0071-signing-goes-through-a-signer-the-caller-supplies-the-caller-can-have-each-signature-verified-and-the-memory-signer-takes-random-values-from-the-caller.md), the signer and the memory signer
- [ADR 0123](0123-the-memory-signer-makes-the-secret-number-of-a-p-384-signature-from-the-key-and-the-hash.md), how the memory signer makes k

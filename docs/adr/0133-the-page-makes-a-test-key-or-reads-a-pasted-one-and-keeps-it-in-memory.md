# ADR 0133: The page makes a test key or reads a pasted one, and keeps it in memory

- Status: Accepted
- Date: 2026-12-24
- Affects: `demo/`, `crates/assaytrum-wasm`, DEM-006, and DEM-019

## Context

The user of the demo signs a message with a key that the page makes or that the user pastes, through the library's signer for keys in memory (DEM-006, SGN-005). That signer takes a key in the form of its algorithm:

| Algorithm | Form | DKIM | DKIM2 |
|---|---|---|---|
| `rsa-sha256` | RSAPrivateKey in DER (RFC 8017 Appendix A.1.2) | yes | yes |
| `ed25519-sha256` | 32 octets (RFC 8032 §5.1.5) | yes | yes |
| `nistp384-sha384` | A number of 48 octets (FIPS 186-5 §6.2.1) | no | yes |
| `mldsa44` | A seed of 32 octets (FIPS 204 Algorithm 6) | no | yes |

The library draws no random numbers (IO-001), and `wasm32-unknown-unknown` has no source of its own. A browser gives a page random octets. Its Web Cryptography API makes RSA and P-384 keys. Ed25519 and ML-DSA-44 came to that API later, so an older browser lacks them.

Users find test keys in several forms:

- PKCS #8 in the textual encoding, with the label `PRIVATE KEY` (RFC 5958, RFC 7468 §10). It names the algorithm of the key.
- An RSAPrivateKey with the label `RSA PRIVATE KEY`, and an ECPrivateKey with the label `EC PRIVATE KEY` (RFC 5915 §4).
- The 32 octets of an Ed25519 key in Base64, as RFC 8463 Appendix A.1 prints its key.

The build of `assaytrum-wasm` has the crates `pkcs8`, `sec1` and `base64ct` already, through the library's `rsa` and `p384`.

## Options considered

Who makes a key:

- (a) The browser makes an RSA key with its Web Cryptography API. For the other algorithms, the binding takes octets from the random source of the browser.
- (b) The `rsa` crate makes the RSA key in WebAssembly.

Who reads a pasted key:

- (c) The binding, with the crates `pkcs8`, `sec1` and `base64ct`.
- (d) The binding, with its own reader for DER.
- (e) The Web Cryptography API.

How the page learns the algorithm of a pasted key:

- (f) From the key.
- (g) From a choice of the user.

## Decision

Options (a), (c) and (f).

- The page offers Ed25519 and RSA with 2,048 bits for DKIM, and P-384 and ML-DSA-44 too for DKIM2.
- The page exports the RSA key of the browser as PKCS #8, and the binding reads it like a pasted key.
- The binding reads the forms listed above. Text without a `BEGIN` line is an Ed25519 key in Base64. An ML-DSA-44 key needs its seed (RFC 9881 §6), because the signer takes no expanded key.
- A key of another form, algorithm or curve gives an error that names what the page can read.
- The key stays in the memory of the page. The page writes it to no storage, puts it in no address and sends it nowhere. A saved case has no member for it (SEC-002).
- The page asks the browser to keep the text of the key out of its form history and its spelling check.
- The page tells the user to paste no key that signs real mail.

Option (b) stops the page while it looks for primes, unless the module runs in a worker. Option (d) is one more parser for private keys, which has to be tested against each odd encoding. Option (e) can't read ML-DSA-44 keys in an older browser, and reads no key outside PKCS #8. With option (g), the user could choose an algorithm that contradicts the key.

## Consequences

Positive:

- The binding compiles in no crate that wasn't there before.
- The keys that the RFCs print work as they are, so a user can repeat the examples of RFC 8463.

Negative:

- A script can't erase a string, so copies of the key stay in the memory of the browser until it frees them. The library erases its own copies ([ADR 0122](0122-assaytrum-zeroes-the-stack-after-a-cryptography-crate-has-worked-with-an-ed25519-p-384-or-ml-dsa-44-key.md)).
- Browsers offer the part of the Web Cryptography API that makes keys only on pages from HTTPS and from the user's own computer.
- An encrypted key gives an error, since the page asks for no password.
- An ML-DSA-44 key can hold its expanded key beside the seed. RFC 9881 §8.2 recommends a check that the two match. The page leaves it out, because the signer makes its key from the seed alone.

## References

- [RFC 5915](https://www.rfc-editor.org/rfc/rfc5915.html), [RFC 5958 §2](https://www.rfc-editor.org/rfc/rfc5958.html#section-2), [RFC 7468 §10](https://www.rfc-editor.org/rfc/rfc7468.html#section-10), [RFC 8017 Appendix A.1.2](https://www.rfc-editor.org/rfc/rfc8017.html#appendix-A.1.2), [RFC 8410 §7](https://www.rfc-editor.org/rfc/rfc8410.html#section-7), [RFC 8463 Appendix A.1](https://www.rfc-editor.org/rfc/rfc8463.html#appendix-A.1), [RFC 9881 §6](https://www.rfc-editor.org/rfc/rfc9881.html#section-6) and [RFC 9881 §8.2](https://www.rfc-editor.org/rfc/rfc9881.html#section-8.2)
- [Web Cryptography API](https://www.w3.org/TR/webcrypto-2/)
- [ADR 0071](0071-signing-goes-through-a-signer-the-caller-supplies-the-caller-can-have-each-signature-verified-and-the-memory-signer-takes-random-values-from-the-caller.md), [ADR 0121](0121-assaytrum-depends-on-cryptography-crates-with-p384-for-dkim2-zeroize-and-thiserror-and-writes-everything-else-itself.md) and [ADR 0122](0122-assaytrum-zeroes-the-stack-after-a-cryptography-crate-has-worked-with-an-ed25519-p-384-or-ml-dsa-44-key.md)
- [Requirements: Browser demo](https://github.com/photom/assaytrum/blob/79ffebc94d50d0ef5700e25e166422262d6f8d88/docs/reference/requirements.md#browser-demo) and [Private keys](https://github.com/photom/assaytrum/blob/79ffebc94d50d0ef5700e25e166422262d6f8d88/docs/reference/requirements.md#private-keys)

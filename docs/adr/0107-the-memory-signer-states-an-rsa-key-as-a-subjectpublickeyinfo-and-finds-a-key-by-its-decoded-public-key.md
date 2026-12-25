# ADR 0107: The memory signer states an RSA key as a SubjectPublicKeyInfo, and finds a key by its decoded public key

- Status: Accepted
- Date: 2026-12-22
- Affects: the statements that the methods of `MemorySigner` that add a key give, and VAL-403 to VAL-405 and VAL-410 of `MemorySigner`

## Context

A signer statement holds the algorithm and the public key that a signer signs with (SGN-003). The signing caller puts it in each `DkimSigning` or DKIM2 signer, and publishes its public key in the `p=` of the key record. `SignerStatement::new` takes an RSA public key as an RSAPublicKey or as a SubjectPublicKeyInfo that holds one, and the core decodes either form, as the key record parser does ([ADR 0026](0026-rsa-keys-in-key-records-may-be-rsapublickey-or-subjectpublickeyinfo.md)).

`MemorySigner::add_rsa_key` gives the statement of the key it adds, so it writes the public key in one of the two forms. RFC 6376 §3.6.1 names the RSAPublicKey for `p=`. The procedure of RFC 6376 Appendix C, `openssl rsa -pubout`, gives a SubjectPublicKeyInfo, and erratum 6674 reports that most implementations accept that form. dns-03 §4.2 allows both.

The memory signer also compares public keys in two places. When a key is added, it refuses one it already holds (VAL-403 to VAL-405). When it signs, it finds the key of the request's statement (VAL-410), and a statement that the signing caller builds can hold an RSA key in either form.

## Options considered

For the form of an RSA public key in a statement:

- (a) RSAPublicKey, the form that RFC 6376 §3.6.1 names.
- (b) SubjectPublicKeyInfo, the form that the procedure of RFC 6376 Appendix C gives.

For comparing public keys:

- (c) By the octets of the statement.
- (d) By the decoded key.

## Decision

Options (b) and (d). The maintainer chose them.

- The statement of an RSA key holds a SubjectPublicKeyInfo in DER (RFC 5280 §4.1). Its AlgorithmIdentifier is `rsaEncryption` with NULL parameters (RFC 4055 §1.2), and its BIT STRING has no unused bits and holds the RSAPublicKey of the modulus and the public exponent (RFC 8017 Appendix A.1.1).
- The form doesn't change what signing does, because the core decodes either one. It matters to an operator who compares the signer's key with the `p=` of the published record: a record made by the procedure of RFC 6376 Appendix C holds the same octets.
- The statement of an Ed25519 key holds its 32 octets (RFC 8032 §5.1.5), and the statement of an ML-DSA-44 key its 1,312 octets (dns-03 §4.2).
- The memory signer keeps each key under its decoded public key: the modulus and the public exponent of an RSA key, and the octets of an Ed25519 or ML-DSA-44 key. VAL-403 to VAL-405 refuse a key whose public key the signer already holds. VAL-410 finds the key of a request's statement whichever RSA form the statement holds.

## Consequences

Positive:

- The statement of the private key of RFC 6376 Appendix C holds the octets of the `p=` of that appendix.
- A statement that the signing caller builds from its own key record finds the key in either RSA form.

Negative:

- The statement of an RSA key holds 22 octets more than an RSAPublicKey would.
- A verifier that reads only the RSAPublicKey of RFC 6376 §3.6.1 fails the signatures of a record that publishes the statement's octets as they stand.
- Finding an RSA key decodes the key data of the request's statement each time.

## References

- [RFC 6376 §3.6.1](https://www.rfc-editor.org/rfc/rfc6376.html#section-3.6.1) and [Appendix C](https://www.rfc-editor.org/rfc/rfc6376.html#appendix-C)
- [RFC 6376 erratum 6674](https://www.rfc-editor.org/errata/eid6674)
- [RFC 5280 §4.1](https://www.rfc-editor.org/rfc/rfc5280.html#section-4.1), [RFC 4055 §1.2](https://www.rfc-editor.org/rfc/rfc4055.html#section-1.2) and [RFC 8017 Appendix A.1.1](https://www.rfc-editor.org/rfc/rfc8017.html#appendix-A.1.1)
- [RFC 8032 §5.1.5](https://www.rfc-editor.org/rfc/rfc8032.html#section-5.1.5)
- [draft-ietf-dkim-dkim2-dns-03 §4.2](https://datatracker.ietf.org/doc/html/draft-ietf-dkim-dkim2-dns-03#section-4.2)
- [ADR 0026](0026-rsa-keys-in-key-records-may-be-rsapublickey-or-subjectpublickeyinfo.md), the forms of an RSA key in a key record
- [ADR 0071](0071-signing-goes-through-a-signer-the-caller-supplies-the-caller-can-have-each-signature-verified-and-the-memory-signer-takes-random-values-from-the-caller.md), the signer and the memory signer
- [requirements.md: Signers](https://github.com/photom/assaytrum/blob/79ffebc94d50d0ef5700e25e166422262d6f8d88/docs/reference/requirements.md#signers)

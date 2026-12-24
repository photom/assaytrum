# ADR 0125: DKIM2 signing stops when the earlier fields, the chain of custody, the From field or a body change breaks a rule, hashes with SHA-256, and writes its tags in a fixed order

- Status: Accepted
- Date: 2026-12-24
- Affects: `SignatureError`, what the signing caller has to do before DKIM2 signing, and the Message-Instance and DKIM2-Signature fields that a signing writes
- Supersedes: [ADR 0110](0110-dkim2-signing-stops-when-the-earlier-fields-the-chain-of-custody-or-the-from-field-break-a-rule-hashes-with-sha-256-and-writes-its-tags-in-a-fixed-order.md)

## Context

A message can already have DKIM2 fields when a system signs it. Draft-12 §12 says that "a Signer MUST NOT sign the message unless it is a Fully Verified DKIM2 Message", or an out-of-band arrangement covers the situation. Full verification needs the keys of the earlier signatures, and signing asks no DNS question. The numbering of the earlier fields and the chain of custody need only the header section:

- `i=` is one more than the highest DKIM2-Signature (§10.1), and `m=` names the highest Message-Instance (§10.2). Earlier fields that break a rule of §14.2 can leave no such number, and the message fails anyway: a verifier gives PERMERROR for them, whatever signature comes on top.
- §12.2 says that "the Signer MUST ensure that the message has a valid Chain of Custody". Each signature from `i=2` up has to match the one below it (§7.1 item 1).

§12.4 adds a rule for the From field: "if the original message is being signed, or the From header field has been modified, the Signing Domain MUST be chosen so that the From header field in the message will be Authentic". A From field with more than one address or with a domain literal never is (§11). When `d=` is a subdomain of the From domain, the Domain Policy Record of the From domain decides (§3.9, §11.1), which only DNS can give.

§11.2 and §12.1 add a rule for the body. A system that changes the body and records the change in a Message-Instance has to change the From field too. It doesn't have to when the body recipe is null, when its signature is `i=1`, or when the From field is already Authentic for its signing domain. A verifier refuses a message that breaks the rule ([ADR 0124](0124-the-dkim2-from-check-reads-each-version-whose-from-fields-or-body-changed-needs-exactly-one-address-with-a-domain-and-combines-as-sig-all.md)). A signing knows the revision when the header section ends, but the hash of the new body only when the message ends.

The draft leaves two choices to the signer:

- §3 defines the hashes `sha256` and `sha512` and lets a signer implement either or both. Every verifier implements both. `rsa-sha256` and `ed25519-sha256` sign a SHA-256 hash of the DKIM2 fields (§3.2, §3.3), `nistp384-sha384` signs a SHA-384 hash (§3.4), and `mldsa44` signs the fields themselves (§3.5), whatever hash the Message-Instance holds.
- §8 takes tags in any order. An `mldsa44` signature has 3,228 characters (§3.5).

## Options considered

For earlier DKIM2 fields that break a rule of §14.2, and for a chain of custody that is broken or that the new signature would break:

- (a) DKIM2 signing stops in both cases.
- (b) DKIM2 signing stops only for the fields, and signs over a broken chain.

For a From field that can't be Authentic under `d=`:

- (c) DKIM2 signing stops.
- (d) Sign, and leave the rule to the signing caller.

For a From domain that has `d=` as its subdomain:

- (e) Sign, and leave the Domain Policy Record to the signing caller.
- (f) Ask for the record, which gives signing a DNS question.

For a revision that changes the body and keeps a From field that isn't Authentic under `d=`:

- (g) DKIM2 signing stops with an error of its own.
- (h) DKIM2 signing stops with the error for a From field that can't be Authentic.
- (i) Sign, and leave the rule to the signing caller.

For what counts as a change of the body in that rule:

- (j) Each description of the earlier body in a revision, also one that describes the same body.
- (k) A body whose hash differs from the earlier one.

For the hashes of a new Message-Instance:

- (l) `sha256` alone.
- (m) `sha256` and `sha512`.
- (n) The signing caller chooses.

For the order of the tags:

- (o) The tags that number the field first, then the others by what they describe, and the longest value last.
- (p) The order of the subsections of §9 and §10.

## Decision

Options (a), (c), (e), (g), (j), (l) and (o). The maintainer chose them.

DKIM2 signing stops with a `SignatureError` in these cases, at the end of the header section. DKIM signing in the same signing still finishes.

- A DKIM2 field of the message, or their numbering, breaks a rule of §14.2, as verification applies them. An earlier null body recipe breaks no such rule, because §13.1 and §14.2 leave it to the receiver whether such a message is acceptable.
- A link of the chain of custody is broken, between two earlier signatures or between the highest one and the new one. The checks are those of §7.1 items 1 and 2.
- The new signature is `i=1`, or the revision changes the From field, and the From field can't be Authentic under `d=`: the message doesn't have exactly one From field with exactly one address, that address has a domain literal or a domain with no lookup form, or its domain and `d=` match in neither direction (§7.1 item 3). The rules and what counts as a change are those of the verifier's From check ([ADR 0124](0124-the-dkim2-from-check-reads-each-version-whose-from-fields-or-body-changed-needs-exactly-one-address-with-a-domain-and-combines-as-sig-all.md)). The error is `FromNotAuthentic`.
- The new signature isn't `i=1`, the revision describes the earlier body and keeps the From field, and the From field can't be Authentic under `d=` by the same rules. The error is `FromUnchanged`, and it holds the string that a verifier would give, `PERMERROR: Message-Instance m=<x> From header field is unchanged`.

The rest stays with the signing caller, and the API reference says so:

- Before it signs a message that has DKIM2 fields, it runs a `Check` and signs only a message that passes, or one that an out-of-band arrangement covers (§12). The `Check` covers what signing leaves out: the earlier signatures and their keys, the hashes, the From field of each earlier version (§14.8), and the timestamps, whose age counts from when the message was accepted over SMTP (§14.3).
- When `d=` is a subdomain of the From domain, it makes sure that the Domain Policy Record of the From domain has no `strict` flag.

The API reference of `FromUnchanged` gives the signing caller three ways out, in this order: a From field of its own, a signing domain that matches the From field, and a null body recipe. It gives the null body recipe last. A check then gives LOCALPASS, which isn't a pass, and a receiver that doesn't know the signing domain may refuse the message. This suits only a next recipient that trusts the system.

A signing caller whose outgoing MAIL FROM doesn't match the RCPT TO of the message as it arrived can first add a signature with `nd=` (§12.3). That signature needs a private key for the domain of that RCPT TO, or for a parent of it.

The fields:

- A new Message-Instance has one hash set, `sha256`. The comparison with an earlier Message-Instance uses the algorithms that it holds.
- Message-Instance: `m=`, `h=`, then `r=` when there are recipes.
- DKIM2-Signature: `i=`, `m=`, `t=`, `d=`, then `mf=` and `rt=`, or `nd=`, then `n=` and `f=` when they are set, and `s=` last.
- Both fields fold as [ADR 0106](0106-a-dkim-signature-field-that-assaytrum-writes-has-a-fixed-tag-order-folds-at-78-characters-and-comes-out-in-the-order-of-the-signings.md) folds a DKIM-Signature field: lines of at most 78 characters, a fold before a tag that doesn't fit, and folds inside a value only where the draft allows FWS: between two characters of one base64 value (§2.14), and in `s=` also after the `:` of a selector and after a `,` or a `|` (§10.9).

Options (b), (d) and (i) can write a signature that verifiers refuse, and the signing caller learns it only from the receivers. Option (f) would make every signing wait for DNS over a case that most signing callers don't have. Option (h) would call a From field wrong that was right until the body changed, and its fixes differ: a signing caller can also ask for a null body recipe. Option (k) gives the error only at the end of the message, after the body has passed. Its one gain is a revision that describes the same body, which a signing caller can leave out. A verifier that follows the words of §13 would refuse that message ([assaytrum#473](https://github.com/photom/assaytrum/issues/473)). Option (m) hashes the message twice and reaches no further verifier, and `sha512` adds nothing to a chain whose signatures cover SHA-256. Option (n) can come later without breaking a signing caller, because `Dkim2Signing` is `#[non_exhaustive]`. Option (p) puts `d=` after `mf=` and `rt=`, which can run over many lines.

## Consequences

Positive:

- For each of the four cases, the signing caller gets an error of its own at signing, before a message goes out that verifiers would refuse.
- Signing still asks no DNS question.
- The numbers of a field stand on its first line, and the signature hides no tag.

Negative:

- An out-of-band arrangement that accepts invalid DKIM2 fields or a broken chain can't use this library to sign. The arrangement of §12.3, a message whose highest signature has `nd=`, still works, because `d=` equal to that `nd=` keeps the chain.
- A signing caller that skips the `Check`, or the Domain Policy Record, can still sign a message that fails, such as one with an `i=1` older than 14 days.
- A signing caller that describes a body it didn't change gets `FromUnchanged`, although no verifier that follows §14.8 would refuse the message.
- A receiver that prefers `sha512` finds only `sha256`.

## References

- [draft-ietf-dkim-dkim2-spec-12 §3](https://datatracker.ietf.org/doc/html/draft-ietf-dkim-dkim2-spec-12#section-3), [§3.9](https://datatracker.ietf.org/doc/html/draft-ietf-dkim-dkim2-spec-12#section-3.9), [§7.1](https://datatracker.ietf.org/doc/html/draft-ietf-dkim-dkim2-spec-12#section-7.1), [§8](https://datatracker.ietf.org/doc/html/draft-ietf-dkim-dkim2-spec-12#section-8), [§9](https://datatracker.ietf.org/doc/html/draft-ietf-dkim-dkim2-spec-12#section-9), [§10](https://datatracker.ietf.org/doc/html/draft-ietf-dkim-dkim2-spec-12#section-10), [§11](https://datatracker.ietf.org/doc/html/draft-ietf-dkim-dkim2-spec-12#section-11), [§11.1](https://datatracker.ietf.org/doc/html/draft-ietf-dkim-dkim2-spec-12#section-11.1), [§11.2](https://datatracker.ietf.org/doc/html/draft-ietf-dkim-dkim2-spec-12#section-11.2), [§12](https://datatracker.ietf.org/doc/html/draft-ietf-dkim-dkim2-spec-12#section-12), [§12.1](https://datatracker.ietf.org/doc/html/draft-ietf-dkim-dkim2-spec-12#section-12.1), [§12.2](https://datatracker.ietf.org/doc/html/draft-ietf-dkim-dkim2-spec-12#section-12.2), [§12.3](https://datatracker.ietf.org/doc/html/draft-ietf-dkim-dkim2-spec-12#section-12.3), [§12.4](https://datatracker.ietf.org/doc/html/draft-ietf-dkim-dkim2-spec-12#section-12.4), [§13](https://datatracker.ietf.org/doc/html/draft-ietf-dkim-dkim2-spec-12#section-13), [§13.1](https://datatracker.ietf.org/doc/html/draft-ietf-dkim-dkim2-spec-12#section-13.1), [§14.2](https://datatracker.ietf.org/doc/html/draft-ietf-dkim-dkim2-spec-12#section-14.2), [§14.3](https://datatracker.ietf.org/doc/html/draft-ietf-dkim-dkim2-spec-12#section-14.3) and [§14.8](https://datatracker.ietf.org/doc/html/draft-ietf-dkim-dkim2-spec-12#section-14.8)
- [ADR 0124](0124-the-dkim2-from-check-reads-each-version-whose-from-fields-or-body-changed-needs-exactly-one-address-with-a-domain-and-combines-as-sig-all.md), the From check of a verifier
- [assaytrum#473](https://github.com/photom/assaytrum/issues/473)
- [ADR 0106](0106-a-dkim-signature-field-that-assaytrum-writes-has-a-fixed-tag-order-folds-at-78-characters-and-comes-out-in-the-order-of-the-signings.md), the DKIM-Signature field
- [DKIM2](../reference/design/dkim2.md#signing)

# ADR 0110: DKIM2 signing stops when the earlier fields, the chain of custody or the From field break a rule, hashes with SHA-256, and writes its tags in a fixed order

- Status: Superseded by ADR 0125
- Date: 2026-12-23
- Affects: `SignatureError`, what the signing caller has to do before DKIM2 signing, and the Message-Instance and DKIM2-Signature fields that a signing writes

## Context

A message can already have DKIM2 fields when a system signs it. Draft-09 §12 says that "a Signer MUST NOT sign the message unless it is a Fully Verified DKIM2 Message", or an out-of-band arrangement covers the situation. Full verification needs the keys of the earlier signatures, and signing asks no DNS question. The numbering of the earlier fields and the chain of custody need only the header section:

- `i=` is one more than the highest DKIM2-Signature (§10.1), and `m=` names the highest Message-Instance (§10.2). Earlier fields that break a rule of §14.2 can leave no such number, and the message fails anyway: §13.1 says that an intermediary can't "patch up" a message that isn't a Fully Verified DKIM2 Message.
- §12.2 says that "the Signer MUST ensure that the message has a valid Chain of Custody". Each signature from `i=2` up has to match the one below it (§7.1 item 1).

§12.4 adds a rule for the From field: "if the original message is being signed, or the From header field has been modified, the Signing Domain MUST be chosen so that the From header field in the message will be Authentic". A From field with more than one address or with a domain literal never is (§11). When `d=` is a subdomain of the From domain, the Domain Policy Record of the From domain decides (§3.8, §11.1), which only DNS can give.

The draft leaves two choices to the signer:

- §3 defines the hashes `sha256` and `sha512` and lets a signer implement either or both. Every verifier implements both. `rsa-sha256` and `ed25519-sha256` sign a SHA-256 hash of the DKIM2 fields (§3.2, §3.3), whatever hash the Message-Instance holds.
- §8 takes tags in any order. An `mldsa44` signature has 3,228 characters (§3.4).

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

For the hashes of a new Message-Instance:

- (g) `sha256` alone.
- (h) `sha256` and `sha512`.
- (i) The signing caller chooses.

For the order of the tags:

- (j) The tags that number the field first, then the others by what they describe, and the longest value last.
- (k) The order of the subsections of §9 and §10.

## Decision

Options (a), (c), (e), (g) and (j). The maintainer chose them.

DKIM2 signing stops with a `SignatureError` in these cases, at the end of the header section. DKIM signing in the same signing still finishes.

- A DKIM2 field of the message, or their numbering, breaks a rule of §14.2, as verification applies them. A null body recipe is the exception, because §5.2 and §13 leave it to the receiver whether such a message is acceptable.
- A link of the chain of custody is broken, between two earlier signatures or between the highest one and the new one. The checks are those of §7.1 items 1 and 2.
- The new signature is `i=1`, or the revision changes the From field, and the From field can't be Authentic under `d=`: the message doesn't have exactly one From field with exactly one address, that address has a domain literal or a domain with no lookup form, or its domain and `d=` match in neither direction (§7.1 item 3). The rules and what counts as a change are those of the verifier's From check ([ADR 0092](0092-dkim2-from-fields-change-when-their-hash-form-changes-need-exactly-one-address-with-a-domain-and-combine-their-checks-as-sig-all.md)).

The rest stays with the signing caller, and the API reference says so:

- Before it signs a message that has DKIM2 fields, it runs a `Check` and signs only a message that passes, or one that an out-of-band arrangement covers (§12). The `Check` covers what signing leaves out: the earlier signatures and their keys, the hashes, the From field of each earlier version (§14.8), and the timestamps, whose age counts from when the message was accepted over SMTP (§14.3).
- When `d=` is a subdomain of the From domain, it makes sure that the Domain Policy Record of the From domain has no `strict` flag.

A signing caller whose outgoing MAIL FROM doesn't match the RCPT TO of the message as it arrived can first add a signature with `nd=` (§12.3). That signature needs a private key for the domain of that RCPT TO, or for a parent of it.

The fields:

- A new Message-Instance has one hash set, `sha256`. The comparison with an earlier Message-Instance uses the algorithms that it holds.
- Message-Instance: `m=`, `h=`, then `r=` when there are recipes.
- DKIM2-Signature: `i=`, `m=`, `t=`, `d=`, then `mf=` and `rt=`, or `nd=`, then `n=` and `f=` when they are set, and `s=` last.
- Both fields fold as [ADR 0106](0106-a-dkim-signature-field-that-assaytrum-writes-has-a-fixed-tag-order-folds-at-78-characters-and-comes-out-in-the-order-of-the-signings.md) folds a DKIM-Signature field: lines of at most 78 characters, a fold before a tag that doesn't fit, and folds inside a value only where the draft allows FWS: between two characters of one base64 value (§2.14), and in `s=` also after the `:` of a selector and after a `,` or a `|` (§10.9).

Options (b) and (d) can write a signature that every verifier fails, and the signing caller learns it only from the receivers. Option (f) would make every signing wait for DNS over a case that most signing callers don't have. Option (h) hashes the message twice and reaches no further verifier, and `sha512` adds nothing to a chain whose signatures cover SHA-256. Option (i) can come later without breaking a signing caller, because `Dkim2Signing` is `#[non_exhaustive]`. Option (k) puts `d=` after `mf=` and `rt=`, which can run over many lines.

## Consequences

Positive:

- For each of the three cases, the signing caller gets an error of its own at signing, before a message goes out that would fail at every verifier.
- Signing still asks no DNS question.
- The numbers of a field stand on its first line, and the signature hides no tag.

Negative:

- An out-of-band arrangement that accepts invalid DKIM2 fields or a broken chain can't use this library to sign. The arrangement of §12.3, a message whose highest signature has `nd=`, still works, because `d=` equal to that `nd=` keeps the chain.
- A signing caller that skips the `Check`, or the Domain Policy Record, can still sign a message that fails, such as one with an `i=1` older than 14 days.
- A receiver that prefers `sha512` finds only `sha256`.

## References

- [draft-ietf-dkim-dkim2-spec-09 §3](https://datatracker.ietf.org/doc/html/draft-ietf-dkim-dkim2-spec-09#section-3), [§3.8](https://datatracker.ietf.org/doc/html/draft-ietf-dkim-dkim2-spec-09#section-3.8), [§5.2](https://datatracker.ietf.org/doc/html/draft-ietf-dkim-dkim2-spec-09#section-5.2), [§7.1](https://datatracker.ietf.org/doc/html/draft-ietf-dkim-dkim2-spec-09#section-7.1), [§8](https://datatracker.ietf.org/doc/html/draft-ietf-dkim-dkim2-spec-09#section-8), [§9](https://datatracker.ietf.org/doc/html/draft-ietf-dkim-dkim2-spec-09#section-9), [§10](https://datatracker.ietf.org/doc/html/draft-ietf-dkim-dkim2-spec-09#section-10), [§11](https://datatracker.ietf.org/doc/html/draft-ietf-dkim-dkim2-spec-09#section-11), [§12](https://datatracker.ietf.org/doc/html/draft-ietf-dkim-dkim2-spec-09#section-12), [§13](https://datatracker.ietf.org/doc/html/draft-ietf-dkim-dkim2-spec-09#section-13), [§14.2](https://datatracker.ietf.org/doc/html/draft-ietf-dkim-dkim2-spec-09#section-14.2), [§14.3](https://datatracker.ietf.org/doc/html/draft-ietf-dkim-dkim2-spec-09#section-14.3) and [§14.8](https://datatracker.ietf.org/doc/html/draft-ietf-dkim-dkim2-spec-09#section-14.8)
- [ADR 0092](0092-dkim2-from-fields-change-when-their-hash-form-changes-need-exactly-one-address-with-a-domain-and-combine-their-checks-as-sig-all.md), the From check of a verifier
- [ADR 0106](0106-a-dkim-signature-field-that-assaytrum-writes-has-a-fixed-tag-order-folds-at-78-characters-and-comes-out-in-the-order-of-the-signings.md), the DKIM-Signature field
- [DKIM2](../reference/design/dkim2.md#signing)

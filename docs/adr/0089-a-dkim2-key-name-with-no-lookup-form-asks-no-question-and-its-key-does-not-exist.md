# ADR 0089: A DKIM2 key name with no lookup form asks no question, and its key does not exist

- Status: Accepted
- Date: 2026-12-14
- Affects: the DKIM2 key questions and their result strings

## Context

A DKIM2 verifier fetches the key of each selector at `<selector>._domainkey.<domain>`, where the domain is the signature's `d=` (dns-03 §3). DNS-008 makes assaytrum build every question name in lookup form, within the limits of ADS-004: labels of 1 to 63 octets, and at most 255 octets in all (RFC 1035 §2.3.4). The selector and `d=` are each an RFC 5321 Domain, but nothing bounds the name that the two make together, and a selector label can be longer than 63 octets or begin with `xn--` without being an A-label. Such a name has no lookup form, and no DNS question can ask for it.

ADS-004 says that a check that meets a domain name outside these limits applies its own rule. Draft-09 §14.5 lists the strings for key fetching and gives none for this case. REC-053 gives `does not exist` to a name that doesn't exist.

## Options considered

- (a) Ask no question, and give that selector's key PERMERROR `public key <s1> does not exist`.
- (b) Fail the DKIM2-Signature field at §14.2 with `syntax error`, so the message gets PERMERROR.
- (c) Ask no question, and give that selector's key PERMERROR with no draft string.

## Decision

Option (a).

- A key name with no lookup form within ADS-004 asks no DNS question.
- That selector's key gets PERMERROR, with `PERMERROR: DKIM2-Signature i=<x> public key <s1> does not exist`.
- The trace step of the key says that the name has no lookup form.
- Like any other key failure, it's an intermediate result of that signature in the `sig-all` and `sig-any` rules of §14.6.

No name outside the limits of RFC 1035 §2.3.4 can exist in DNS, so the answer to the question would be that the name doesn't exist, which REC-053 already turns into `does not exist`. Option (b) would turn one selector's key into a fault of the whole message, even when another `sig-any` group could pass. Option (c) would leave out a string that the draft already has for the outcome.

## Consequences

Positive:
- The result is the one that the question would get if it could be asked.
- A selector with no lookup form fails only its own signature, and the other groups of `s=` still count.

Negative:
- The string doesn't say why the key doesn't exist. The trace does.

## References

- [draft-ietf-dkim-dkim2-spec-09 §14.5](https://datatracker.ietf.org/doc/html/draft-ietf-dkim-dkim2-spec-09#section-14.5) and [§14.6](https://datatracker.ietf.org/doc/html/draft-ietf-dkim-dkim2-spec-09#section-14.6)
- [draft-ietf-dkim-dkim2-dns-03 §3](https://datatracker.ietf.org/doc/html/draft-ietf-dkim-dkim2-dns-03#section-3)
- [RFC 1035 §2.3.4](https://www.rfc-editor.org/rfc/rfc1035#section-2.3.4)
- [DKIM2 design: DKIM2 key records](../reference/design/dkim2.md#dkim2-key-records)

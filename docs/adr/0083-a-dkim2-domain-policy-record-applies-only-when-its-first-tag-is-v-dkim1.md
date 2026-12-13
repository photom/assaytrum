# ADR 0083: A DKIM2 Domain Policy Record applies only when its first tag is v=DKIM1

- Status: Accepted
- Date: 2026-12-13
- Affects: the Domain Policy Record reader, the DKIM2 From check, and the trace

## Context

dns-03 §5 says of the TXT records at `_domainkey` under a domain: "TXT records at that name that do not begin with v=DKIM1 are ignored. If more than one remains, this is an error." §5.1 requires the value `DKIM1` as an exact match, puts the tag first, and gives the ABNF `dpr-v-tag = %s"v" [FWS] "=" [FWS] %s"DKIM1"`. For key records, §3 speaks of the tag and its value: "TXT records that begin with a "v=" tag with a value other than "DKIM1" are ignored."

"Begin with v=DKIM1" can mean the first tag or the first characters. A record such as `v=DKIM1x; f=strict` begins with the characters of `dpr-v-tag`, while its first tag has another value. [ADR 0027](0027-a-malformed-dkim2-domain-policy-record-gives-permerror.md) gives PERMERROR for a malformed record, so the two readings give different results for that record. assaytrum#226 records the question.

## Options considered

- (a) By tag: a record applies only when its first tag, past FWS, is `v=` with the value `DKIM1` exactly.
- (b) By prefix: a record applies when it starts with `dpr-v-tag`, whatever follows, and a `v=` value other than `DKIM1` then makes it malformed.

## Decision

Option (a).

- The reader finds the first tag past FWS, and FWS may stand on each side of `=`, as `dpr-v-tag` allows.
- It reads that tag without the tag-list grammar, so a record whose first tag is `v=DKIM1` applies even when the rest of it doesn't parse, and is then malformed (ADR 0027).
- `v=DKIM1x`, `v=DKIM10` and `V=DKIM1` don't begin a record that applies, so the reader drops those records.
- The key-record reader reads the leading `v=` of §3 the same way.

## Consequences

Positive:
- One reading of a leading `v=` serves both kinds of record at `_domainkey`.
- A record of a later version whose value starts with `DKIM1`, such as `DKIM10`, doesn't stop the From check.

Negative:
- A typo after `DKIM1` drops the record, so a `strict` flag in it is lost and subdomains are authorized.
- A verifier that reads by prefix gives PERMERROR for the same record.

## References

- [draft-ietf-dkim-dkim2-dns-03 §3](https://datatracker.ietf.org/doc/html/draft-ietf-dkim-dkim2-dns-03#section-3), [§5](https://datatracker.ietf.org/doc/html/draft-ietf-dkim-dkim2-dns-03#section-5) and [§5.1](https://datatracker.ietf.org/doc/html/draft-ietf-dkim-dkim2-dns-03#section-5.1)
- [ADR 0027](0027-a-malformed-dkim2-domain-policy-record-gives-permerror.md), a malformed Domain Policy Record
- [assaytrum#226](https://github.com/photom/assaytrum/issues/226)
- [DKIM2 design: Domain Policy Records](../reference/design/dkim2.md#domain-policy-records)

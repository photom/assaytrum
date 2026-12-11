# ADR 0070: A snapshot says when it answers as complete zone data

- Status: Accepted
- Date: 2026-12-01
- Affects: the snapshot format in [Trace format](../reference/trace-format.md#snapshots), and `Snapshot` and `SnapshotResolver` in `crates/assaytrum`

## Context

A snapshot holds the answers that a check got, one for each question type and name ([ADR 0035](0035-dns-snapshots-and-demo-cases-are-documents-in-the-trace-formats-conventions.md)). The snapshot resolver gives a question that the snapshot lacks a temporary failure that says so, because a snapshot taken from a trace can't tell what DNS would have answered.

Records that a demo user pastes into the page, in the presentation format of RFC 1035 §5.1, also become a snapshot. They answer as complete zone data: a name with no pasted records and none below it doesn't exist, and a name with records of other types, or with records below it, has no records of the asked type. RFC 8020 §2 gives the first rule from the resolver's side: once a name doesn't exist, no name below it exists either.

The snapshot format has no member that says which of the two rules applies. A snapshot from pasted records that goes through `Snapshot::to_bytes` and `Snapshot::parse` comes back as a snapshot that answers each question it lacks with a temporary failure.

## Options considered

- (a) An optional boolean member `zone`: true when the snapshot answers as complete zone data.
- (b) Write only the records, and drop the rule. A snapshot read back from those bytes answers a question it lacks with a temporary failure, and the documentation of `to_bytes` says so.
- (c) Write the records and the answers of no records that the zone implies: the other types at each name that holds records, and every type at each name above one. A name outside the zone still comes back as a temporary failure, where the zone said it doesn't exist.

## Decision

Option (a).

- A snapshot has the member `zone`, a boolean, after `type`. assaytrum writes it only when it is true, and reads `"zone":false` as a snapshot without the member.
- In a snapshot whose `zone` is true, every answer has the result `records`. Pasted records hold only records, and an answer that a name doesn't exist, has no records or failed would contradict the rules that the snapshot answers by. A snapshot that breaks this gives `document.member_invalid` naming `result`.
- The snapshot resolver answers a question that such a snapshot holds with its records. It answers a question that the snapshot lacks with no records of that type if the name holds records of another type or a name below it holds records, and otherwise with the answer that the name doesn't exist. Names match without regard to ASCII case (RFC 4343 §2), as for any snapshot.
- A snapshot whose `zone` is true answers public suffix questions as any other snapshot does. Pasted records hold no public suffixes.
- A snapshot taken from a trace never has `zone`.
- The member joins version 1.0 of the format. No version of the format has been published, so nothing reads 1.0 without it.

Option (a) keeps the round trip exact: a snapshot read back from its own bytes answers every question as before. Under (b), every snapshot from pasted records loses that, and (c) writes more answers yet still turns each name outside the zone into a temporary failure.

## Consequences

Positive:
- `Snapshot::parse` of `Snapshot::to_bytes` gives the same snapshot for every snapshot, whatever it came from.
- A test can state complete zone data as a snapshot document, without pasted text.

Negative:
- Every reader of the snapshot format has to know `zone`. A reader that ignored it would answer a name that doesn't exist with a temporary failure.

## References

- [RFC 1035 §5.1](https://www.rfc-editor.org/rfc/rfc1035.html#section-5.1)
- [RFC 4343 §2](https://www.rfc-editor.org/rfc/rfc4343.html#section-2)
- [RFC 8020 §2](https://www.rfc-editor.org/rfc/rfc8020.html#section-2)
- [ADR 0035](0035-dns-snapshots-and-demo-cases-are-documents-in-the-trace-formats-conventions.md)
- [Trace format: Snapshots](../reference/trace-format.md#snapshots)

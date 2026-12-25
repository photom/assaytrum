# Canonicalization

The steps that turn the body and the header fields into the bytes assaytrum hashes: the body pipeline, one streaming state machine for the body, the `l=` cut, the places the trace records, and the three header forms of DKIM and DKIM2. The public [canonicalizer](lifecycle.md#canonicalizer) runs the same body code.

## Contents

- [The body pipeline](#the-body-pipeline)
- [Body rules](#body-rules)
- [The body state machine](#the-body-state-machine)
- [The `l=` cut](#the-l-cut)
- [Places in the body](#places-in-the-body)
- [Header fields](#header-fields)
- [DKIM header hash input](#dkim-header-hash-input)
- [DKIM2 header hash](#dkim2-header-hash)
- [DKIM2 signing input](#dkim2-signing-input)
- [Trace](#trace)

## The body pipeline

```mermaid
flowchart LR
    chunks["Body chunks"] --> dkim["DKIM pipeline"]
    chunks --> dkim2["DKIM2 pipeline"]
    dkim --> c1["simple, no l="]
    dkim --> c2["relaxed, l=500"]
    dkim2 --> c3["DKIM2 body input"]
    dkim2 --> r["DKIM2 rebuilds from recipes"]
    c1 --> h1["SHA-256"]
    c2 --> h2["SHA-256"]
    c3 --> h3["SHA-256 and SHA-512"]
    r --> h4["Hashes of earlier versions"]
    h1 --> bh["Body hashes the signatures compare"]
    h2 --> bh
    h3 --> bh
    h4 --> bh
```

| Rule | Requirements |
|---|---|
| Each DKIM or DKIM2 aggregate, for verification or for signing, holds a pipeline of its own. Within one aggregate, the pipeline has one canonicalizer for each distinct mode and `l=` that its signatures need, and hands out each one's canonical bytes, so a check that runs DKIM and DKIM2 can canonicalize the same form twice, once in each. DKIM and DKIM2 keep one hash state for each hash algorithm on each output, because `canonical` doesn't use `crypto` ([ADR 0143](../../adr/0143-the-modules-of-the-assaytrum-crate-are-bounded-contexts-in-five-layers-and-ci-checks-what-each-one-uses.md)) | STR-001, INV-005 |
| Every chunk passes through every canonicalizer of each pipeline once, so no check or signing reads the body twice | STR-010 |
| When the trace records, each canonicalizer keeps the places of [Places in the body](#places-in-the-body), up to the limit `trace_place_count`, and the end of the body gives them for each form | TRC-005, TRC-010 |
| DKIM2 rebuilds each earlier version that a recipe describes in the same pass | DK2-006 |
| Verification and signing build their pipelines from the same code, which the `canonical` module provides, so signing hashes a body exactly as verification does | STR-001, [ADR 0062](../../adr/0062-verification-and-signing-have-separate-entry-types.md) |

## Body rules

| Step | `simple` | `relaxed` | DKIM2 body input | Requirements |
|---|---|---|---|---|
| WSP at the end of a line | Kept | Removed | Kept | RFC 6376 §3.4.3, §3.4.4, draft-12 §6.1 |
| A run of WSP inside a line | Kept | One SP | Kept | RFC 6376 §3.4.4 |
| Empty lines at the end | Removed | Removed, counting lines that held only WSP | Removed | RFC 6376 §3.4.3, §3.4.4 |
| A body with no CRLF at its end | Gets one | Gets one, if it isn't empty | Gets one | RFC 6376 §3.4.3, §3.4.4 |
| An empty body | `\r\n` | Empty | `\r\n` | CAN-001, CAN-020, CAN-041 |
| A bare CR or LF | An octet | An octet, which isn't WSP and ends no line | An octet | STR-011 |

The DKIM2 body input is DKIM's `simple` (draft-12 §6.1).

## The body state machine

```mermaid
stateDiagram-v2
    [*] --> LineStart
    LineStart --> InLine : data octet
    LineStart --> HeldWsp : WSP, relaxed
    LineStart --> InLine : WSP, simple
    LineStart --> HeldCr : CR
    InLine --> InLine : data octet
    InLine --> HeldWsp : WSP, relaxed
    InLine --> HeldCr : CR
    HeldWsp --> HeldWsp : WSP
    HeldWsp --> InLine : data octet, after one SP
    HeldWsp --> HeldCr : CR
    HeldCr --> LineStart : LF, a line ending held
    HeldCr --> InLine : any other octet, after the CR as an octet
    LineStart --> Ended : end of body
    InLine --> Ended : end of body
    HeldWsp --> Ended : end of body, the WSP dropped
    HeldCr --> Ended : end of body, the CR as an octet
    Ended --> [*]
```

| Held between chunks | Size | Meaning | Scenario |
|---|---|---|---|
| Line endings held | A count | CRLFs not yet written, because they may end the body | CAN-083, CAN-084, CAN-100 |
| WSP held | A flag | A run of WSP in `relaxed`, written as one SP if a data octet follows and dropped at a line ending | CAN-080, CAN-081, CAN-101 |
| CR held | A flag | A CR at the end of a chunk, which an LF in the next chunk makes a line ending | CAN-082, CAN-089 |
| Content written | A flag | Whether the body has content, which decides the CRLF at the end in `relaxed` | CAN-020, CAN-025 |
| Octets written | A count | The canonical length, for `l=` and the places | CAN-120 |
| Output waiting for room | Counts, flags and one octet | Line endings, an SP, one octet and the CRLF at the end, which the caller's output had no room for, and whether a CRLF is half written. The next call writes them before it reads more input | CAN-090 |

| Event | Writes | Requirements |
|---|---|---|
| A data octet | The held line endings, then the held SP in `relaxed`, then the octet | STR-005 |
| A line ending | Nothing: the count goes up, and `relaxed` drops the held WSP | RFC 6376 §3.4.4 |
| The end of the body | One CRLF, unless `relaxed` wrote no content. The held line endings and WSP are dropped | RFC 6376 §3.4.3, §3.4.4 |

Octets past the `l=` cut need no room, because they're only counted. Between calls the canonicalizer keeps no reference to an input chunk and holds at most one octet, so its memory doesn't grow with the body (STR-001, STR-007, CAN-306), and the output doesn't depend on where the chunks are cut (STR-005, CAN-086).

## The `l=` cut

```mermaid
flowchart LR
    out["Canonical octets"] --> count{"Octets so far within l="}
    count -->|"yes"| hash["Hash"]
    count -->|"no"| skip["Counted only"]
    skip --> unsigned["unsigned_body: canonical length minus l="]
```

| Rule | Requirements | Scenario |
|---|---|---|
| The hash takes the first `l=` canonical octets | RFC 6376 §3.5, DKV-006 | CAN-120 |
| An `l=` larger than the canonical body gets no special rule: the hash covers the whole body and differs from the signer's if the signer hashed more. The trace records as a fact that `l=` exceeds the body, which RFC 6376 §3.5 forbids a signer to write | ADR 0009, DKV-008 | CAN-121, CAN-122 |
| The result and the trace report the canonical octets after the cut | DKV-006 | CAN-120 |
| DKIM2 has no `l=` | draft-12 §6.1 | API-601 |

## Places in the body

The trace gives each place as an offset and a line in the body the caller passed, and an offset in the canonical body where the hash depends on it (TRC-010). Only the `l=` cut has a canonical offset. Changes past the cut are listed too, and comparing their offsets with the cut shows which ones the hash read.

| Place | Recorded | Requirements |
|---|---|---|
| The `l=` cut | Its offset | TRC-010 |
| The empty lines at the end | The offset of the first one | TRC-010 |
| The CRLF added at the end | Whether it was added | TRC-010 |
| A run of WSP made one SP | The count and the first places, up to `trace_place_count` | TRC-010, STEP-062 |
| WSP removed at the end of a line | The count and the first places, up to `trace_place_count` | TRC-010 |
| A bare CR or LF | A caution with the count and the first places, up to `trace_place_count` | STR-011, STEP-065 |

## Header fields

```mermaid
flowchart LR
    fields["Header fields, raw bytes kept"] --> pick["DKIM: the fields that h= selects, bottom up"]
    pick --> dkim["simple or relaxed form, then the signature's own field"]
    dkim --> dkimh["DKIM header hash"]
    fields --> rest["DKIM2: every field except those of draft-12 §4.1, Message-Instance and DKIM2-Signature"]
    rest --> sorted["relaxed form, sorted by name"]
    sorted --> mi["Header hash in the Message-Instance h= tag"]
    fields --> own["DKIM2: Message-Instance and DKIM2-Signature fields"]
    own --> strip["All WSP deleted, in m= order and then i= order"]
    strip --> signer["Signing input for the signer"]
```

All header forms start from the raw bytes of [Header section](header-section.md), with each line ending as CRLF. WSP is SP and HTAB, so every other octet passes unchanged, UTF-8 and bare CR and LF included ([ADR 0051](../../adr/0051-a-bare-cr-or-lf-in-the-header-section-is-an-octet-of-the-line-that-holds-it.md)).

| Step | DKIM `simple` | DKIM `relaxed` and the DKIM2 header hash | DKIM2 signing input | Requirements |
|---|---|---|---|---|
| Field name | As written | Lowercased in ASCII | Lowercased in ASCII | HCN-001, HCN-002, HCN-007 |
| Folds | Kept | CRLF before WSP removed | Removed | HCN-002, HCN-007 |
| A run of WSP | Kept | One SP | Deleted | HCN-002, HCN-007 |
| WSP at the end of the value | Kept | Deleted, as erratum 5839 reads RFC 6376 §3.4.2 | Deleted | HCN-002, HCN-005 |
| WSP around the colon | Kept | Deleted | Deleted | HCN-002, HCN-007 |
| Final CRLF | Kept | Kept | Kept | HCN-001, HCN-002, HCN-007 |
| A last line with no CRLF | Gets one | Gets one | Gets one | HCN-008 |

Draft-12 §6.2 words the step for white space at the end of a value as RFC 6376 §3.4.2 did before erratum 5839. assaytrum reads it as the erratum does (HCN-005).

## DKIM header hash input

```mermaid
flowchart TD
    h["Names in h=, in order"] --> each["For each name"]
    each --> pick{"An instance left, counting from the bottom of the header section"}
    pick -->|"yes"| take["Take the lowest unused instance, the signature's own field included"]
    pick -->|"no"| none["Nothing, and the trace says so"]
    take --> canon["Canonical form, ending in CRLF"]
    canon --> each
    none --> each
    each -->|"all names done"| sig["The DKIM-Signature field itself, canonical, with the b= value and the white space around it deleted, and no CRLF"]
    sig --> hash["Header hash"]
```

| Rule | Requirements | Scenario |
|---|---|---|
| Names match without regard to case, and each instance is used once, from the bottom up. The trace records the instance that each name selected, or that none was left. A name with no instance left adds nothing to the hash (RFC 6376 §3.5, §5.4) | HDR-002, DKV-011 | CAN-184, CAN-185 |
| The signature's own field counts as an instance when `h=` names `dkim-signature` more times than there are DKIM-Signature fields below it. The trace records that as a fact with a caution | HCN-004 | CAN-201 |
| A malformed line is never selected, because it has no name | HCN-006 | CAN-262 |
| The `b=` tag is found with the tag list parser, so `b=` inside another value stays | HCN-003 | CAN-182 |
| Nothing follows the signature field. The body enters only through `bh=` | HCN-003 | CAN-180 |

## DKIM2 header hash

```mermaid
flowchart LR
    fields["Header fields"] --> drop["Leave out Message-Instance, DKIM2-Signature, the names of draft-12 §4.1, and malformed lines"]
    drop --> relax["relaxed form"]
    relax --> sort["Sort by the octets of the lowercased name. Fields of one name go from the bottom up"]
    sort --> hash["Header hash in the Message-Instance h= tag"]
```

| Rule | Requirements | Scenario |
|---|---|---|
| The names of §4.1 match without regard to case, and `Received-*` and `X-*` stand for every name with that start | HCN-005 | CAN-221 |
| `content` sorts before `content-type` | HCN-005 | CAN-223 |
| A malformed line stays out, with a caution | HCN-006 | CAN-260 |
| An earlier header set that a recipe rebuilds is hashed by the same rules | HCN-005 | CAN-226 |

## DKIM2 signing input

```mermaid
flowchart LR
    mi["Message-Instance fields with m= up to y, ascending"] --> sigs["DKIM2-Signature fields with i= below x, ascending"]
    sigs --> own["The signature's own field, with each signature value in s= emptied"]
    own --> strip["Each field: name lowercased, folds removed, all WSP deleted, colon and CRLF kept"]
    strip --> signer["The data of the signing request"]
```

| Rule | Requirements | Scenario |
|---|---|---|
| The selectors, algorithm names and the `:`, `,` and `\|` between them stay in the own field | HCN-007 | CAN-242 |
| The signature values are found with the tag list parser | HCN-007 | CAN-242 |
| The signer gets this input or a hash of it, as [its algorithm](signers.md#algorithms) needs | SGN-002 | SIGN-003, SIGN-112 |
| A verifier takes the fields that the DKIM2 fields reader read, each from its line of the header section: the Message-Instance fields up to the signature's `m=` and the DKIM2-Signature fields below its `i=`, wherever they stand | HCN-007 | CAN-250 |

## Trace

| Step | Code | Records | Requirements |
|---|---|---|---|
| Each body hash | `dkim.body_hash`, with the `body.*` steps | The mode, the `l=` cut, the computed and stated hashes, and the places above | TRC-010 |
| Each header hash input | `dkim.header_hash`, with `dkim.signature_field` | The fields taken, in order and in canonical form, and for DKIM2 each field left out with the rule that left it out | HCN-009 |
| A name in `h=` | `dkim.h_name` | The instance it selected, or that none was left | DKV-011 |

[Trace codes](../trace-codes.md#body) gives the parameters of the `body.*` steps. DKIM2 adds its codes with its verifier.

Body content never enters the trace (TRC-010). In a check, the sender controls the contents of the fields. In a signing, the signing caller controls the names that it lists for `h=` and the earlier values that a revision gives. The trace marks each value with the parties that control it (TRC-013).

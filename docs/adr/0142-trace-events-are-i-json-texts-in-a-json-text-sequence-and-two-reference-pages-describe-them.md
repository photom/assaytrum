# ADR 0142: Trace events are I-JSON texts in a JSON text sequence, and two reference pages describe them

- Status: Accepted
- Date: 2026-12-25
- Affects: the trace format, assaytrum-milter, the demo, outside tools, and the tests
- Supersedes: [ADR 0033](0033-trace-events-are-i-json-texts-in-a-json-text-sequence.md)

## Context

Three kinds of reader take the trace: the demo, in TypeScript in a browser; assaytrum-milter, in Rust; and outside tools (TRC-007). Events go out one by one as their steps finish ([ADR 0031](0031-the-code-that-decides-writes-the-trace-as-events-with-tree-positions.md)), and a reader may read them as they arrive or after the check.

The format has to meet these requirements:

- The same inputs give the same events, and the same bytes once sorted (TRC-012). So the format can't leave the writer a choice of bytes.
- Values that come from the message or from DNS can hold any bytes. Header field values, malformed lines, TXT strings and DKIM2 recipe lines are examples.
- Each value that a sender or a DNS publisher controls carries a mark (TRC-013), and a reader must find the mark even under a step code it doesn't know.
- The format has a version of its own, which changes separately from the crate version (STB-001).

JSON is a text of one value (RFC 8259 §2), so a reader of a single JSON document needs all of it, or a streaming parser. RFC 7464 defines JSON text sequences for that case: "JSON text sequences can be parsed (and produced) incrementally without having to have a streaming parser" (§1). JSON text must be UTF-8 (RFC 8259 §8.1), and I-JSON forbids surrogates and noncharacters in strings (RFC 7493 §2.1). The order of an object's members carries no meaning (RFC 8259 §4, RFC 7493 §2.3).

An outside tool needs a description of the format. [Trace format](../reference/trace-format.md) gives the members, the types and the bytes, and [Trace codes](../reference/trace-codes.md) gives each code with its outcomes and parameters ([ADR 0034](0034-trace-step-codes-are-strings-listed-in-a-reference-page.md)). The unit tests read Trace codes and compare it with each step that they record, and with the tables that `Event::parse` uses ([ADR 0111](0111-each-area-lists-the-parameter-types-of-its-trace-codes-and-event-parse-sits-in-the-application-layer.md)). Each rule of assaytrum stands in one place ([ADR 0137](0137-each-requirement-stands-once-next-to-its-id-in-the-document-that-describes-its-part.md)).

## Options considered

For the format:

- (a) Each event is an I-JSON text, and the trace is a JSON text sequence of them.
- (b) The trace is one JSON document.
- (c) CBOR (RFC 8949).
- (d) Protocol Buffers.
- (e) YAML.

For the description:

- (f) The two reference pages alone.
- (g) The pages, and a schema in CDDL (RFC 8610, RFC 9682) written by hand.
- (h) The pages, and a CDDL schema of the members of an event, which leaves the codes and their parameters open.
- (i) The pages, and a CDDL schema that a program makes from them.

## Decision

Options (a) and (f).

- Each event is an I-JSON text (RFC 7493) holding one JSON object. assaytrum writes each event as one record of a JSON text sequence (RFC 7464 §2.2): the byte RS (0x1E), the JSON text, then LF. The media type is `application/json-seq` (RFC 7464 §4).
- assaytrum writes each event in one fixed form of bytes. It puts no white space between tokens, and it writes members in the order that Trace format lists them. It leaves out a member that has no value, and never writes `null`. It escapes strings as RFC 8785 §3.2.2.2 does, and writes integers in decimal, with no sign, leading zero, fraction or exponent. Sorted by position, the same inputs then give the same bytes.
- A value that comes from the message, the envelope, DNS or the caller, or is made from such bytes, is an object with two members. The first is `text`, if the bytes are UTF-8 with no noncharacters (RFC 3629, RFC 7493 §2.1), or `base64url` otherwise: base64url (RFC 4648 §5), as RFC 7493 §4.4 recommends for binary data, without the padding that RFC 4648 §3.2 lets a specification leave out. A header field in canonical form and a domain name in lookup form are such values too.
- The second member, `from`, is the mark of TRC-013. It lists the parties that control the bytes, one or more of these, in this order: `caller` for what the caller of assaytrum gave, such as the signing domain; `dns` for what a DNS publisher controls; and `sender` for the message and the envelope that the SMTP client gave.
- Counts, offsets and line numbers are JSON integers, which the trace limits keep below 2^53 (RFC 7493 §2.2). A number taken from the message that can be larger, such as a DKIM `l=` of up to 76 digits (HDR-013), is always a string of decimal digits.
- Every event carries the format version `v`, a major and a minor number. A minor version may add codes, outcomes, parameters, keywords that a parameter can have, members and slots under the root of the tree. Any other change needs a new major version. Within its major version, a reader ignores the members, codes, outcomes and parameters it doesn't know, as RFC 7493 §4.2 recommends, and it refuses events of a major version it doesn't know.
- assaytrum hands the records to the caller in chunks of bounded size (STR-002), and a chunk may end inside a record. A reader splits the stream at each RS.
- The tests check the traces against Trace codes itself. There is no schema file.

Option (b) can't send an event before the check finishes. Option (c) needs a library in the demo, and its bytes can't be read in a log without a tool. Option (d) needs generated code in both Rust and TypeScript, and a runtime in the demo, and its bytes can't be read without the schema. YAML parsers disagree about implicit types, and a machine-written trace needs none of what YAML adds.

With option (g), each code and each parameter would stand in the schema and on the page, against ADR 0137, and a change to one could miss the other. A checker for CDDL would also bring about 28 crates into the test build, for rules that the tests check without it. The schema of option (h) would hold the one table of members in Trace format, and say nothing about the codes, which most of the format's rules concern. Option (i) keeps one source, and it needs a generator and the same checker. A reader in Rust can call `Event::parse`, which has the types of the parameters.

## Consequences

Positive:

- The demo reads each record with `JSON.parse`, with no npm dependency (REP-003).
- A log keeps one event per line, so line tools such as `grep` work on it, and a trace cut short still gives every complete record (RFC 7464 §2.3).
- Every event can be read alone: it carries its version, its position and its marks.
- A new code needs one entry on the page and one in the table of its area, and a test compares the two.

Negative:

- JSON is larger than a binary format, and each event repeats its version and the caller's ID for the message.
- Bytes that aren't valid text appear as base64url, which a person can't read without decoding.
- assaytrum has to write JSON in its own fixed form, which a general JSON serializer doesn't promise.
- The author of a reader in another language writes the checks from the two pages, and can't generate them from a schema.

## References

- [RFC 8259 §2](https://www.rfc-editor.org/rfc/rfc8259.html#section-2), [§4](https://www.rfc-editor.org/rfc/rfc8259.html#section-4) and [§8.1](https://www.rfc-editor.org/rfc/rfc8259.html#section-8.1)
- [RFC 7493 §2.1](https://www.rfc-editor.org/rfc/rfc7493.html#section-2.1), [§2.2](https://www.rfc-editor.org/rfc/rfc7493.html#section-2.2), [§2.3](https://www.rfc-editor.org/rfc/rfc7493.html#section-2.3), [§4.2](https://www.rfc-editor.org/rfc/rfc7493.html#section-4.2) and [§4.4](https://www.rfc-editor.org/rfc/rfc7493.html#section-4.4)
- [RFC 7464 §1](https://www.rfc-editor.org/rfc/rfc7464.html#section-1), [§2.2](https://www.rfc-editor.org/rfc/rfc7464.html#section-2.2), [§2.3](https://www.rfc-editor.org/rfc/rfc7464.html#section-2.3) and [§4](https://www.rfc-editor.org/rfc/rfc7464.html#section-4)
- [RFC 8785 §3.2.2.2](https://www.rfc-editor.org/rfc/rfc8785.html#section-3.2.2.2)
- [RFC 4648 §3.2](https://www.rfc-editor.org/rfc/rfc4648.html#section-3.2) and [§5](https://www.rfc-editor.org/rfc/rfc4648.html#section-5)
- [RFC 8610](https://www.rfc-editor.org/rfc/rfc8610.html) and [RFC 9682](https://www.rfc-editor.org/rfc/rfc9682.html)
- [ADR 0118](0118-dkim2-signing-records-the-checks-it-shares-with-verification-under-the-trace-codes-of-verification.md), the values of a signing caller
- [Trace format](../reference/trace-format.md) and [Trace codes](../reference/trace-codes.md)

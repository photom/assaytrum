# ADR 0113: The English text of a trace event shows each value from outside in quotes, with escapes

- Status: Accepted
- Date: 2026-12-23
- Affects: `Event::render_english`, [Trace codes](../reference/trace-codes.md), and TRC-013 of [Requirements](https://github.com/photom/assaytrum/blob/79ffebc94d50d0ef5700e25e166422262d6f8d88/docs/reference/requirements.md)

## Context

`Event::render_english` gives the text of one trace event as a `String` (TRC-011). The texts name parameters, and many parameters hold bytes that a sender or a DNS publisher controls: header fields, domain names, DNS records and the SPF explanation. The trace marks these values as data (TRC-013). A `String` has no such marks, so its reader can't tell where the value begins and ends.

A sender can use this. A header field that holds a line feed adds a line to a log, and a selector that reads `sel: success. The signature by void.test` looks like the library's own words. A value can also hold bytes that aren't UTF-8, which a `String` can't hold, and control characters that change what a terminal shows.

## Options considered

- (a) Each data value is in double quotes, with `"`, `\`, characters that don't print and bytes outside UTF-8 escaped.
- (b) Each data value as it is, with U+FFFD for bytes outside UTF-8. The caller escapes the text.
- (c) `render_english` gives a list of parts, each the library's words or a value, and the caller joins them.

## Decision

Option (a).

- A data value is in double quotes. Inside it, `"` and `\` have a `\` before them, a character that isn't printable, bidirectional controls included, is written as Rust writes it, such as `\n` or `\u{202e}`, and a byte outside UTF-8 is written as `\x` and two hex digits.
- A combining mark at the start of a value is an escape too, because it would change the quote before it. After a letter it shows as it is, so a text in Hindi or Thai stays readable.
- The JSON text of a parameter that the library doesn't list has escapes of the same kind for characters that don't print.
- The caller still escapes the text for the place that shows it. The library doesn't escape `<` or `&`, for example, because only the caller knows whether it writes HTML.

With option (b), a caller that escapes the whole text for HTML still shows forged words as the library's own, because the marks are gone by then. Option (c) keeps the marks, but a caller that only wants a line for a log has to join the parts itself and know how to escape them. That caller can read the values from `Event::params` already.

## Consequences

Positive:
- One event gives one line, whatever a sender put into it.
- A reader sees which words come from outside.

Negative:
- A value with quotes or backslashes shows escapes, so a text can't be copied back into a message.

## References

- [ADR 0112](0112-each-context-owns-its-trace-codes-and-a-table-of-their-english-texts-and-the-english-renderer-sits-in-the-application-layer.md), the tables of the texts
- [Trace format: Values](../reference/trace-format.md#values)
- [Trace codes: English texts](../reference/trace-codes.md#english-texts)

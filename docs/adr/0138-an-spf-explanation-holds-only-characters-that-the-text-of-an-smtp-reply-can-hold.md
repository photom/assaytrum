# ADR 0138: An SPF explanation holds only characters that the text of an SMTP reply can hold

- Status: Accepted
- Date: 2026-12-25
- Affects: `SpfResult::explanation`, the `spf.explanation` step and its reasons, and callers that put an explanation into an SMTP reply

## Context

A domain can publish a text that explains an SPF `fail` (RFC 7208 §6.2). Its macros expand to values that the client sent: `%{h}` is the HELO name as sent, and `%{s}` and `%{l}` hold the local part of MAIL FROM as written ([ADR 0015](0015-spf-macros-expand-the-local-part-as-written.md)).

RFC 7208 §6.2 says that the explanation "is intended for an SMTP response" and "MUST be limited to US-ASCII". US-ASCII includes the control characters. The text of an SMTP reply is narrower: printable characters, spaces and tabs (`textstring`, RFC 5321 §4.2).

The HELO name reaches a check as the verifying caller passes it, and a check with a HELO name that doesn't parse still runs SPF for MAIL FROM. With `exp=` text that has `%{h}`, a HELO name with CR LF in it would put a second line into the explanation. A caller that copies the explanation into its reply would then send a line that the client wrote.

## Options considered

- (a) The explanation holds any ASCII character, and the documentation tells callers to clean it.
- (b) An explanation with a control character other than the tab is left out, as one with a non-ASCII character is.
- (c) assaytrum replaces each such character with a mark, such as `?`.

## Decision

Option (b).

- An expansion with a character outside `textstring` leaves the result without an explanation. The result stays `fail`, and its reason doesn't change.
- `spf.explanation` has the outcome `unexplained` and the reason `control_character`. Its `text` parameter keeps the fetched text, as for `not_ascii`.
- The rule looks at the expansion. The published text can't hold a control character, because `explain-string` has none (RFC 7208 §7.1).

An explanation is optional, so leaving it out loses a hint and changes no result. RFC 7208 §6.2 does the same for a text with a syntax error: "proceed as if no "exp" modifier was given". Option (a) makes each caller repeat a rule that assaytrum knows, and one that forgets it lets the client write into its reply. Option (c) shows a text that nobody published.

## Consequences

Positive:

- A caller can put the explanation into an SMTP reply without cleaning it. The length stays the caller's concern.

Negative:

- A `fail` whose explanation would hold such a value has none, although the domain published a text.

## References

- [RFC 7208 §6.2](https://www.rfc-editor.org/rfc/rfc7208.html#section-6.2) and [§7.1](https://www.rfc-editor.org/rfc/rfc7208.html#section-7.1)
- [RFC 5321 §4.2](https://www.rfc-editor.org/rfc/rfc5321.html#section-4.2)
- [SPF design: Explanation](../reference/design/spf.md#explanation), REC-016

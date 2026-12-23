# ADR 0103: A DKIM2 result other than PASS carries a text, in the draft's words where it has them and in assaytrum's own otherwise

- Status: Superseded by ADR 0117
- Date: 2026-12-19
- Supersedes: ADR 0093
- Affects: the DKIM2 result

## Context

Draft-09 §14.1 says that a verifier that gives a human-readable string for a result other than PASS SHOULD use the strings of the draft. When verification runs during the SMTP conversation, the string SHOULD be part of the 5xx or 4xx reply. A delivery status notification SHOULD include it, and so SHOULD a record of the results. authres-02 §3.3 asks the comment of a `dkim2` result other than `pass` or `none` to include the string verbatim. §3.3.2 requires a verifier to escape "(", ")" and "\" as quoted-pair wherever they occur in a value it puts in the string, since those characters end or nest a comment, and asks the verifier to set a limit of its own on the length of each such value. RFC 5321 §4.5.3.1.5 limits an SMTP reply line to 512 octets, the reply code and CRLF included.

`Dkim2Result::draft_text` carries the string of §14 for the case, and none where the draft has none (DK2-013). The draft has none for:

- a Message-Instance or DKIM2-Signature field with no `m=` or `i=` digits to name it by ([ADR 0080](0080-a-dkim2-draft-string-names-a-field-only-by-the-number-the-field-holds.md)),
- a limit of assaytrum's own: `message_instance_count`, `dkim2_signature_count`, `rt_entry_count`, `address_size` for an `mf=` or `rt=` path, `dns_question_count` for a key or policy question, `rsa_key_bits`, and the limits of the header section,
- a malformed Domain Policy Record ([ADR 0027](0027-a-malformed-dkim2-domain-policy-record-gives-permerror.md)),
- a message that awaits the verifying caller's signature ([ADR 0086](0086-a-dkim2-message-that-awaits-the-callers-signature-is-fail-with-a-reason-of-its-own-and-the-check-options-name-the-domains-the-caller-signs-as.md)).

§14.6 and §14.7 add that a combination of signatures or hash-sets can fail in many ways, and the draft "does not try to provide text for all of them". In these cases a receiver that puts the result in an SMTP reply or a delivery status notification has nothing to tell the sender. §14.2 also gives `NONE: No DKIM2 header fields found`, which no result carries yet.

Each value in a string is part of an input that its parser accepted within a limit on its length. A MAIL FROM or RCPT TO is the exception: the verifying caller passes it as it received it, and a value that doesn't parse can hold any octets, at any length. [ADR 0102](0102-a-mail-from-or-rcpt-to-that-doesnt-parse-matches-no-path-of-a-dkim2-signature-and-its-string-shows-at-most-address-size-octets-of-it-with-no-control-octet.md) decides how the strings of §14.4 show such a value.

## Options considered

For the place of the text:

- (a) A field `text` of its own, which holds the draft's string where §14 has one and otherwise a string of assaytrum's own in the draft's form. `draft_text` keeps only the draft's words.
- (b) One field for both kinds of string, with a flag that says whether the words are the draft's.
- (c) No new field: the caller renders a text from the reason and the trace step.

For a field with no `m=` or `i=` digits:

- (d) Name it by its place among the fields of its kind, counted from the top of the header section.
- (e) Leave the number out.

For a limit:

- (f) Say what went over the limit, with the value the caller set.
- (g) Name the limit's option, such as `rt_entry_count`.
- (h) Say that the input went over a limit, without its value, as `JSON is unacceptably complex` does in §14.2.

For NONE:

- (i) `draft_text` and `text` both carry `NONE: No DKIM2 header fields found`.
- (j) Neither carries a string.

For the length of a value:

- (k) Keep each value whole, as long as the limit on its input allows, and leave the length to the writer for each place. A MAIL FROM or RCPT TO over `address_size` shows its first `address_size` octets, as ADR 0102 decides.
- (l) Cut each value over a fixed size in `text` only.
- (m) Cut each value over a fixed size in both fields.

## Decision

Options (a), (d), (f), (i) and (k).

- `Dkim2Result` gets the field `text`, which holds a string for every state other than PASS. Where `draft_text` holds a string, `text` holds the same one. Otherwise `text` holds a string of assaytrum's own, and `draft_text` holds none. [DKIM2](../reference/design/dkim2.md#the-text-of-a-result) lists every string of assaytrum's own.
- A string of assaytrum's own has the draft's form: the state and a colon, then the field with its number, then the problem, as in `PERMERROR: DKIM2-Signature i=2 rt= has more than 1000 addresses`. A limit on the whole message names what the message has too many of, as in `PERMERROR: more than 32 Message-Instance fields`.
- A field with no `m=` or `i=` digits is named `Message-Instance field <n> from the top` or `DKIM2-Signature field <n> from the top`, where `<n>` counts the fields of that kind from 1 at the top of the header section.
- A limit gives what went over it and the value the caller set, in decimal.
- A NONE result carries `NONE: No DKIM2 header fields found` in both fields, so PASS is the only state with no string.
- `draft_text` and `text` hold the string unescaped, with each placeholder filled as the DKIM2 design gives it. Each value stands whole, so it can be as long as the limit on its input, such as `recipe_size` for a recipe step. Only a MAIL FROM or RCPT TO longer than `address_size` shows its first `address_size` octets (ADR 0102). No value holds CR, LF or another control character below U+0020: each value from a tag is one token, such as digits, a selector, a hash name or a domain, whose grammar excludes them, so does an envelope path that parses, the string shows each such octet of a MAIL FROM or RCPT TO that doesn't parse as U+FFFD (ADR 0102), and a recipe step is written as compact JSON, which escapes them (RFC 8259 §7). A value can hold DEL or UTF-8 beyond ASCII. A caller that puts the string into an SMTP reply or a delivery status notification must fit it to the limits of that place, such as the 512 octets of an SMTP reply line and the HT and printable ASCII of its text (RFC 5321 §4.2).
- When the Authentication-Results writer puts the string in a comment, it escapes "(", ")" and "\" as quoted-pair, which authres-02 §3.3.2 requires, and limits the length of each value, which §3.3.2 asks for. It builds the comment from the values apart, as AR-002 builds each explanation from the typed result, so it can treat each value before it joins the string. A comment can't hold DEL as written, since RFC 5322 §3.2.2 has it only in obs-ctext, and holds UTF-8 beyond ASCII only in an internationalized message (RFC 6532 §3.2). How the writer treats them, and the size of its limit, are decided with the comment.
- The trace records `draft_text` and not `text`, since its steps already say which check failed.

§14.1 asks for the string of a result other than PASS in the SMTP reply, the delivery status notification and the record of the results. Where the draft has no string, only one of assaytrum's own can fill those places. A field of its own keeps `draft_text` in the draft's words: a caller that wants only those reads `draft_text` with no flag to check, and a caller that wants a string for every case reads `text` with no render call. A place counted from the top lets the sender find the field, and the words can't be read as an `m=` or `i=` value. The value of a limit tells the sender what the receiver accepts, in words that need no knowledge of assaytrum's options, and `Dkim2Reason::Limit` names the limit for a program. §14.1 asks for the strings for any result other than PASS, and §14.2 gives one for NONE. The escaping and the length that a place allows depend on the place, so the result keeps each value whole, and the writer for each place applies the rules of that place. A MAIL FROM or RCPT TO that doesn't parse is the one value that no parser bounds, so its string shows it within the length and the characters that every other value already keeps to, and the trace keeps the value whole.

## Consequences

Positive:
- Each result other than PASS has a string for the SMTP reply, the delivery status notification and the Authentication-Results comment.
- `draft_text` still holds only the draft's words.

Negative:
- Another verifier may use other words for the same case.
- A string for a limit tells the sender the value the receiver set.
- The place of a field counts the header section as the receiver got it, so a hop that adds a field of that kind above it changes the place.
- In most cases the two fields hold the same string.
- A caller that puts the string into an SMTP reply or a delivery status notification has to fit its length to that place.
- The string of a MAIL FROM or RCPT TO over `address_size` doesn't show the whole value, so a reader of the string alone can't see it.

## References

- [draft-ietf-dkim-dkim2-spec-09 §14.1](https://datatracker.ietf.org/doc/html/draft-ietf-dkim-dkim2-spec-09#section-14.1), [§14.2](https://datatracker.ietf.org/doc/html/draft-ietf-dkim-dkim2-spec-09#section-14.2), [§14.6](https://datatracker.ietf.org/doc/html/draft-ietf-dkim-dkim2-spec-09#section-14.6) and [§14.7](https://datatracker.ietf.org/doc/html/draft-ietf-dkim-dkim2-spec-09#section-14.7)
- [draft-gondwana-dkim2-authres-02 §3.3](https://datatracker.ietf.org/doc/html/draft-gondwana-dkim2-authres-02#section-3.3) and [§3.3.2](https://datatracker.ietf.org/doc/html/draft-gondwana-dkim2-authres-02#section-3.3.2)
- [RFC 5321 §4.2](https://www.rfc-editor.org/rfc/rfc5321.html#section-4.2) and [§4.5.3.1.5](https://www.rfc-editor.org/rfc/rfc5321.html#section-4.5.3.1.5), [RFC 5322 §3.2.2](https://www.rfc-editor.org/rfc/rfc5322.html#section-3.2.2), [RFC 6532 §3.2](https://www.rfc-editor.org/rfc/rfc6532.html#section-3.2) and [RFC 8259 §7](https://www.rfc-editor.org/rfc/rfc8259.html#section-7)
- [assaytrum#253](https://github.com/photom/assaytrum/issues/253)
- [ADR 0102](0102-a-mail-from-or-rcpt-to-that-doesnt-parse-matches-no-path-of-a-dkim2-signature-and-its-string-shows-at-most-address-size-octets-of-it-with-no-control-octet.md), the strings of an envelope value that isn't a path
- [ADR 0080](0080-a-dkim2-draft-string-names-a-field-only-by-the-number-the-field-holds.md), [ADR 0027](0027-a-malformed-dkim2-domain-policy-record-gives-permerror.md) and [ADR 0086](0086-a-dkim2-message-that-awaits-the-callers-signature-is-fail-with-a-reason-of-its-own-and-the-check-options-name-the-domains-the-caller-signs-as.md), the cases with no draft string
- [DKIM2 design: The text of a result](../reference/design/dkim2.md#the-text-of-a-result)
- [Limits](../reference/design/limits.md)

# ADR 0117: A DKIM2 result other than PASS carries a text, and its Authentication-Results comment shows it in ASCII, up to 400 characters

- Status: Accepted
- Date: 2026-12-23
- Supersedes: ADR 0103
- Affects: AR-004, DK2-013, `Dkim2Result::draft_text`, `Dkim2Result::text`, `AuthenticationResults::generate`, scenarios ARH-052 and ARH-060 to ARH-062

## Context

Draft-09 §14.1 says that a verifier that gives a human-readable string for a result other than PASS SHOULD use the strings of the draft. When verification runs during the SMTP conversation, the string SHOULD be part of the 5xx or 4xx reply. A delivery status notification SHOULD include it, and so SHOULD a record of the results.

The draft has no string for:

- a Message-Instance or DKIM2-Signature field with no `m=` or `i=` digits to name it by ([ADR 0080](0080-a-dkim2-draft-string-names-a-field-only-by-the-number-the-field-holds.md)),
- a limit of assaytrum's own: `message_instance_count`, `dkim2_signature_count`, `rt_entry_count`, `address_size` for an `mf=` or `rt=` path, `dns_question_count` for a key or policy question, `rsa_key_bits`, and the limits of the header section,
- a malformed Domain Policy Record ([ADR 0027](0027-a-malformed-dkim2-domain-policy-record-gives-permerror.md)),
- a message that awaits the verifying caller's signature ([ADR 0086](0086-a-dkim2-message-that-awaits-the-callers-signature-is-fail-with-a-reason-of-its-own-and-the-check-options-name-the-domains-the-caller-signs-as.md)).

§14.6 and §14.7 add that a combination of signatures or hash-sets can fail in many ways, and the draft "does not try to provide text for all of them". A receiver that has only the draft's strings has nothing to tell the sender in these cases.

authres-02 §3.3 lets a `dkim2` result carry a comment. For a result other than `pass` or `none`, the comment SHOULD include the draft's string verbatim. The form that §3.3.1 recommends also lists the domain and the outcome of each signature.

Whoever composed or handled the message chooses many of the values in these strings, such as a selector, a domain or a recipe step. Each one is part of an input that its parser accepted within a limit on its length. Only a MAIL FROM or RCPT TO can hold any octets at any length, and [ADR 0102](0102-a-mail-from-or-rcpt-to-that-doesnt-parse-matches-no-path-of-a-dkim2-signature-and-its-string-shows-at-most-address-size-octets-of-it-with-no-control-octet.md) decides how the strings show it. Several rules apply to such values in a comment:

- `(`, `)` and `\` MUST stand as quoted-pairs, because they end or nest a comment (authres-02 §3.3.2).
- A verifier SHOULD limit the length of each value (authres-02 §3.3.2). A line holds at most 998 octets (RFC 5322 §2.1.1).
- A comment holds no control character (RFC 5322 §3.2.2). It holds characters outside ASCII only in an internationalized message (RFC 6532 §3.2), and assaytrum writes the field without knowing whether the message is one.

## Options considered

For the place of the text in the result:

- (a) A field `text` of its own, which holds the draft's string where §14 has one and otherwise a string of assaytrum's own in the draft's form. `draft_text` keeps only the draft's words.
- (b) One field for both kinds of string, with a flag that says whether the words are the draft's.
- (c) No field `text`: the caller renders a text from the reason and the trace step.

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

For the comment of a `dkim2` result other than `pass` or `none`:

- (k) The text of the result.
- (l) The text, after a list of the signatures with their domains and outcomes.
- (m) No comment.

For the length of a value:

- (n) `draft_text` and `text` hold each value whole. The comment leaves out the middle of a text over 400 characters.
- (o) `draft_text` and `text` hold each value whole. The comment cuts each value, and the result carries the place of each value in its text.
- (p) `text` cuts each value over a fixed size.

For a character outside ASCII in the comment:

- (q) Show it as `?`.
- (r) Write it as it is.
- (s) Leave the comment out.

## Decision

Options (a), (d), (f), (i), (k), (n) and (q). The maintainer chose (k) and (q).

The result:

- `Dkim2Result::text` holds a string for every state other than PASS. Where `draft_text` holds a string, `text` holds the same one. Otherwise `text` holds a string of assaytrum's own, and `draft_text` holds none. [DKIM2](../reference/design/dkim2.md#the-text-of-a-result) lists every string of assaytrum's own.
- A string of assaytrum's own has the draft's form: the state and a colon, then the field with its number, then the problem, as in `PERMERROR: DKIM2-Signature i=2 rt= has more than 1000 addresses`. A limit on the whole message names what the message has too many of, as in `PERMERROR: more than 32 Message-Instance fields`.
- A field with no `m=` or `i=` digits is named `Message-Instance field <n> from the top` or `DKIM2-Signature field <n> from the top`, where `<n>` counts the fields of that kind from 1 at the top of the header section.
- A limit gives what went over it and the value the caller set, in decimal.
- A NONE result carries `NONE: No DKIM2 header fields found` in both fields, so PASS is the only state with no string.
- Both fields hold the string unescaped, with each value whole. Only a MAIL FROM or RCPT TO longer than `address_size` shows its first `address_size` octets (ADR 0102). No value holds a control character below U+0020, but a value can hold DEL or characters outside ASCII. A caller that puts the string into an SMTP reply or a delivery status notification fits it to the limits of that place, such as the 512 octets of an SMTP reply line and the HT and printable ASCII of its text (RFC 5321 §4.2, §4.5.3.1.5).
- The trace records `draft_text` and not `text`, since its steps already say which check failed.

The comment:

- A `dkim2` result other than `pass` or `none` has one comment after its value, which holds `text` and nothing else.
- `(`, `)` and `\` stand as quoted-pairs. DEL, any other control character, and each character outside ASCII show as one `?`.
- A text over 400 characters shows its first 200 characters, `...`, and its last 197.
- A line can end at each space of the text.
- With `text` set to `None`, the result has no comment. The verifying caller can do that before it generates the field.

§14.1 asks for the string of a result other than PASS in the SMTP reply, the delivery status notification and the record of the results. Where the draft has no string, only one of assaytrum's own can fill those places. With a field of its own, a caller that wants only the draft's words reads `draft_text` with no flag to check, and a caller that wants a string for every case reads `text`. A place counted from the top lets the sender find the field, and nobody can read those words as an `m=` or `i=` value. The value of a limit tells the sender what the receiver accepts, in words that need no knowledge of assaytrum's options, and `Dkim2Reason::Limit` names the limit for a program.

The comment helps a person who has the message and not the trace. A character outside ASCII would break RFC 5322 in a message that isn't internationalized, and one such character is no reason to leave out the whole comment. A list of the signatures would make the field longer for each hop and show each domain that handled the message (authres-02 §7.4), and the trace has the outcome of each signature already.

The 400 characters hold each string whose value is an address or a domain within the lengths of RFC 5321 §4.5.3.1. In a longer text, the cut falls into the value, because the fixed words stand at both ends. A limit on each value would keep the words between two long values too, but then each string would have to carry the places of its values through the whole of the DKIM2 verification. Even when each of the 400 characters needs a backslash, the comment fits on one line of 998 octets.

## Consequences

Positive:
- Each result other than PASS has a string for the SMTP reply, the delivery status notification and the Authentication-Results comment.
- `draft_text` holds only the draft's words.
- No value can end the comment, add a result to the field, or make the comment longer than about 800 octets.

Negative:
- Another verifier may use other words for a case without a draft string.
- A string for a limit tells the sender the value the receiver set.
- The place of a field counts the header section as the receiver got it, so a hop that adds a field of that kind above it changes the place.
- In most cases the two fields hold the same string.
- The comment isn't verbatim when a value has a character outside ASCII or the text is over 400 characters. Two addresses that differ only in such characters look the same in it.
- The string for a RCPT TO that matches no path of `rt=` holds that address, which can be the address of a blind copy. Each reader of the message can then see it. A verifying caller that delivers one copy of a message to several recipients can set `text` to `None` first.

## References

- [draft-ietf-dkim-dkim2-spec-09 §14.1](https://datatracker.ietf.org/doc/html/draft-ietf-dkim-dkim2-spec-09#section-14.1), [§14.2](https://datatracker.ietf.org/doc/html/draft-ietf-dkim-dkim2-spec-09#section-14.2), [§14.6](https://datatracker.ietf.org/doc/html/draft-ietf-dkim-dkim2-spec-09#section-14.6) and [§14.7](https://datatracker.ietf.org/doc/html/draft-ietf-dkim-dkim2-spec-09#section-14.7)
- [draft-gondwana-dkim2-authres-02 §3.3](https://datatracker.ietf.org/doc/html/draft-gondwana-dkim2-authres-02#section-3.3), [§3.3.1](https://datatracker.ietf.org/doc/html/draft-gondwana-dkim2-authres-02#section-3.3.1), [§3.3.2](https://datatracker.ietf.org/doc/html/draft-gondwana-dkim2-authres-02#section-3.3.2) and [§7.4](https://datatracker.ietf.org/doc/html/draft-gondwana-dkim2-authres-02#section-7.4)
- [RFC 5321 §4.2](https://www.rfc-editor.org/rfc/rfc5321.html#section-4.2) and [§4.5.3.1](https://www.rfc-editor.org/rfc/rfc5321.html#section-4.5.3.1), [RFC 5322 §2.1.1](https://www.rfc-editor.org/rfc/rfc5322.html#section-2.1.1) and [§3.2.2](https://www.rfc-editor.org/rfc/rfc5322.html#section-3.2.2), [RFC 6532 §3.2](https://www.rfc-editor.org/rfc/rfc6532.html#section-3.2)
- [assaytrum#253](https://github.com/photom/assaytrum/issues/253)
- [ADR 0102](0102-a-mail-from-or-rcpt-to-that-doesnt-parse-matches-no-path-of-a-dkim2-signature-and-its-string-shows-at-most-address-size-octets-of-it-with-no-control-octet.md), the strings of an envelope value that isn't a path
- [ADR 0080](0080-a-dkim2-draft-string-names-a-field-only-by-the-number-the-field-holds.md), [ADR 0027](0027-a-malformed-dkim2-domain-policy-record-gives-permerror.md) and [ADR 0086](0086-a-dkim2-message-that-awaits-the-callers-signature-is-fail-with-a-reason-of-its-own-and-the-check-options-name-the-domains-the-caller-signs-as.md), the cases with no draft string
- [DKIM2 design: The text of a result](../reference/design/dkim2.md#the-text-of-a-result) and [Authentication-Results: Comments](../reference/design/authentication-results.md#comments)
- [Limits](../reference/design/limits.md)

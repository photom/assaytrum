# Test scenarios: Demo

Scenarios for the browser demo. CI runs those of the level `browser` in Chromium and Firefox against the built page on every change (DEM-007). Conventions are in [README.md](README.md).

## Contents

- [Line endings](#line-endings)
- [Values and keys](#values-and-keys)
- [Checking a message](#checking-a-message)
- [Examples](#examples)
- [Result screen](#result-screen)

## Line endings

| ID | Level | Given | When | Then | Spec |
|----|-------|-------|------|------|------|
| DEMO-001 | browser | A message with CRLF line endings, pasted into the message box | the user starts the analysis | before the analysis, the demo shows a notice that pasting doesn't keep the original line endings. The core gets the message with each line break as CRLF | [DEM-008](../reference/requirements.md#browser-demo), [STR-011](../reference/requirements.md#streaming), [RFC 6376 §5.3](https://www.rfc-editor.org/rfc/rfc6376.html#section-5.3) |
| DEMO-002 | browser | The pasted message of DEMO-001, analyzed | the user saves the case and replays it | the case holds the message as the text area gave it, with `line_endings` set to `lf`, and the replay gives the same result and the same sorted trace | [DEM-008](../reference/requirements.md#browser-demo), [DEM-004](../reference/requirements.md#browser-demo), [Trace format](../reference/trace-format.md#demo-cases) |
| DEMO-003 | browser | An `.eml` file with CRLF line endings | the user loads it and starts the analysis | the demo shows no warning, and the core gets the file's bytes unchanged | [DEM-008](../reference/requirements.md#browser-demo), [STR-011](../reference/requirements.md#streaming) |
| DEMO-004 | browser | An `.eml` file with LF line endings | the user loads it | before the analysis, the demo warns that the file holds an LF without a CR before it, and offers to convert each such LF to CRLF or to analyze the bytes as they are | [DEM-008](../reference/requirements.md#browser-demo), [RFC 5321 §2.3.8](https://www.rfc-editor.org/rfc/rfc5321.html#section-2.3.8) |
| DEMO-005 | browser | The file of DEMO-004 | the user chooses to convert and starts the analysis | the core gets the file with each LF as CRLF, and a saved case has `line_endings` set to `lf` | [DEM-008](../reference/requirements.md#browser-demo), [RFC 6376 §5.3](https://www.rfc-editor.org/rfc/rfc6376.html#section-5.3) |
| DEMO-006 | browser | The file of DEMO-004 | the user chooses to analyze the bytes as they are | the core gets the bytes unchanged, the trace holds the caution of STR-011 for the bare LFs, and a saved case has `line_endings` set to `crlf` | [DEM-008](../reference/requirements.md#browser-demo), [STR-011](../reference/requirements.md#streaming) |
| DEMO-007 | browser | An `.eml` file whose body holds `A\r\r\n`, a bare CR before a CRLF, and no other bare CR or LF | the user loads it and starts the analysis | the demo shows no warning, because every LF has a CR before it. The core gets the bytes unchanged, and the trace holds the caution of STR-011 for the bare CR | [DEM-008](../reference/requirements.md#browser-demo), [STR-011](../reference/requirements.md#streaming) |

## Values and keys

| ID | Level | Given | When | Then | Spec |
|----|-------|-------|------|------|------|
| DEMO-008 | browser | `From: "<img src=x onerror=alert(1)>" <a@void.test>`, a pasted TXT record whose text is `<script>alert(2)</script>`, and the SPF explanation `<b>x</b>` | the user analyzes the message and opens every trace step | the page shows each value as its literal text, runs no script and adds no element. It shows the explanation as text from a third party | [DEM-010](../reference/requirements.md#browser-demo), [TRC-013](../reference/requirements.md#trace-and-reasoning), [RFC 7208 §6.2](https://www.rfc-editor.org/rfc/rfc7208.html#section-6.2) |
| DEMO-009 | browser | A message that the user signed in the page with a pasted Ed25519 key | the user saves the case | the case holds no byte of the private key, raw or in base64 | [DEM-004](../reference/requirements.md#browser-demo), [DEM-006](../reference/requirements.md#browser-demo), [SEC-002](../reference/requirements.md#private-keys) |

## Checking a message

| ID | Level | Given | When | Then | Spec |
|----|-------|-------|------|------|------|
| DEMO-010 | unit | A message that a mailing list changed, with its envelope and records | the binding checks it | it gives the results of SPF, DKIM, DKIM2 and DMARC, the steps of the summary level, and the steps of the full level. Each step comes as its event and as its English text, in the order of the positions. Each position of the summary level is also in the full level | [DEM-001](../reference/requirements.md#browser-demo), [DEM-013](../reference/requirements.md#browser-demo), [TRC-004](../reference/requirements.md#trace-and-reasoning), [TRC-012](../reference/requirements.md#trace-and-reasoning) |
| DEMO-011 | unit | A message with only a From field, and an envelope with none of its parts, then with the client IP address, HELO name and MAIL FROM, then with MAIL FROM and one RCPT TO | the binding checks it | without the parts that a mechanism needs, that mechanism has no result, and DMARC takes SPF as absent. SPF runs with the first three parts, and DKIM2 with the last two | [DEM-001](../reference/requirements.md#browser-demo) |
| DEMO-012 | unit | MAIL FROM `lunch-bounces@lists.test`, then `<lunch-bounces@lists.test>`, then `<>` | the binding checks the message | the first two give the same SPF result for `lists.test`, because the binding adds the brackets that a path needs. The third is the null reverse-path, and SPF checks the HELO name | [DEM-001](../reference/requirements.md#browser-demo), [ADS-020](../reference/requirements.md#addresses-and-domain-names), [RFC 7208 §2.4](https://www.rfc-editor.org/rfc/rfc7208.html#section-2.4) |
| DEMO-013 | unit | Pasted records whose second line isn't a record | the binding checks a message | it gives an error with the code `document.line_invalid`, line 2 and the offset in the line, and no result | [DEM-002](../reference/requirements.md#browser-demo), [DNS-010](../reference/requirements.md#dns) |
| DEMO-014 | unit | A client IP address that isn't one, such as `198.51.100` | the binding checks a message | it gives an error with the code `demo.client_ip`, and no result | [DEM-001](../reference/requirements.md#browser-demo) |

## Examples

| ID | Level | Given | When | Then | Spec |
|----|-------|-------|------|------|------|
| DEMO-015 | unit | The three examples of the page | each is checked with the envelope, the records and the time that it brings | the message that a mailing list changed gives the DKIM result `permfail` for its body hash and the DMARC result `fail`. The message that passes every check gives `pass` in SPF, DKIM, DKIM2 and DMARC. The message that a DKIM2 forwarder changed gives `permfail` in DKIM, `fail` in DMARC and `pass` in DKIM2 | [DEM-011](../reference/requirements.md#browser-demo) |
| DEMO-016 | browser | The page, with every request to another origin failing the test | the user chooses each example and checks it | each gives its result of DEMO-015, and the page sends no request to another origin | [DEM-011](../reference/requirements.md#browser-demo), [DEM-015](../reference/requirements.md#browser-demo) |
| DEMO-017 | browser | An example, whose time is in the past or the future | the user goes back to the current time | the page shows the current time and checks with it | [DEM-011](../reference/requirements.md#browser-demo), [DEM-005](../reference/requirements.md#browser-demo) |
| DEMO-031 | unit | The form of an example, once as the button filled it in, and once with a client IP address that the user typed | the user opens an `.eml` file | the first form has an empty envelope and no records. The second keeps the envelope that the user changed, and loses the records of the example. Both check with the current time | [DEM-011](../reference/requirements.md#browser-demo) |

## Result screen

| ID | Level | Given | When | Then | Spec |
|----|-------|-------|------|------|------|
| DEMO-018 | unit | Results of a check for each DMARC outcome: `pass`, `fail` with each policy, `none`, `temperror`, `permerror`, `threat` and `not_applied` | the page makes the sentence | each outcome has a sentence of its own that names the outcome. For `fail`, the text below names what the domain asks receivers to do | [DEM-012](../reference/requirements.md#browser-demo), [RFC 9989 §5.3.6](https://www.rfc-editor.org/rfc/rfc9989.html#section-5.3.6) |
| DEMO-019 | unit | Results where SPF passes for another domain, where it fails, where it has a temporary error, where it didn't run, and where its domain aligns | the page makes the SPF path | the path stops at the step that decided, and reaches the domain in From only when SPF passes and the domains align | [DEM-012](../reference/requirements.md#browser-demo), [RFC 9989 §4.4](https://www.rfc-editor.org/rfc/rfc9989.html#section-4.4) |
| DEMO-020 | unit | A message with three DKIM signatures: one passes for another domain, one fails, and one passes for the domain in From | the page makes the DKIM paths | each signature has a path of its own, in the order of the fields from the top, and only the third reaches the domain in From | [DEM-012](../reference/requirements.md#browser-demo) |
| DEMO-021 | unit | DKIM2 passes, and DMARC fails | the page makes the sentence | the sentence says that DMARC fails, and the text below says that the DKIM2 signatures lead back to the signer. The page doesn't say that nothing proves the origin | [DEM-012](../reference/requirements.md#browser-demo), [DK2-013](../reference/requirements.md#dkim2) |
| DEMO-022 | unit | The DKIM2 state `localpass`, with two null recipes | the page makes the DKIM2 part | the page says that this isn't a pass and names both signing domains. It shows the sign of a pass nowhere in that part | [DEM-012](../reference/requirements.md#browser-demo), [DK2-013](../reference/requirements.md#dkim2), [draft-12 §13.1](https://datatracker.ietf.org/doc/html/draft-ietf-dkim-dkim2-spec-12#section-13.1) |
| DEMO-023 | unit | The results and steps of DEMO-010, and the same with every English text replaced by `x` | the page makes the sentence, the paths and the highlights | both give the same sentence, paths and highlights | [DEM-012](../reference/requirements.md#browser-demo), [TRC-011](../reference/requirements.md#trace-and-reasoning) |
| DEMO-024 | browser | The result of DEMO-010 | the user switches between "Deciding steps" and "All steps" | the list shows the steps of the summary level, then those of the full level | [DEM-013](../reference/requirements.md#browser-demo), [TRC-004](../reference/requirements.md#trace-and-reasoning) |
| DEMO-025 | unit | The steps of DEMO-010 | the page looks for the part that each step read | the step of the body hash gives the lines of the body and the line with `bh=`. A step about a header field gives the lines of that field, and a step about the envelope gives the line of that part. A step about a DNS answer or a record gives nothing, with a sentence that says so | [DEM-013](../reference/requirements.md#browser-demo) |
| DEMO-026 | browser | The result of DEMO-010, whose body hash step has a hint | the user chooses that step | the page shows the text of the hint after the words "Possible cause, not proven:", inside the step, and the list has no row for the hint | [DEM-013](../reference/requirements.md#browser-demo), [TRC-003](../reference/requirements.md#trace-and-reasoning) |
| DEMO-027 | browser | The check screen | the user chooses an example, starts the check, opens a step and goes back, with the keyboard alone | each control takes the focus in the order of the page and shows it. After the check, the focus is on the sentence of the result | [DEM-014](../reference/requirements.md#browser-demo) |
| DEMO-028 | browser | A window 390 CSS pixels wide | the user checks each example | no screen scrolls sideways | [DEM-014](../reference/requirements.md#browser-demo) |
| DEMO-029 | browser | The built site | the user loads the page | the page gets its scripts, styles and fonts from the site, the licenses of the fonts and the third-party code are at the addresses that the page links to, and the browser reports no breach of the Content-Security-Policy | [DEM-015](../reference/requirements.md#browser-demo), [ADR 0128](../adr/0128-the-page-of-the-demo-carries-a-content-security-policy-that-allows-only-its-own-site-and-the-dns-providers.md) |
| DEMO-030 | unit | Two DKIM2 signatures. In turn, the body changed after the second, the envelope isn't the one that the second signed, the key of the second is missing, and the question about its key gets a temporary failure | the page makes the chain of signers | for the body and for the envelope, both signers stand in the chain and it stops after them, at the message or at the envelope. For the keys, it stops at the second signer, and the temporary failure has a mark of its own | [DEM-012](../reference/requirements.md#browser-demo), [DK2-013](../reference/requirements.md#dkim2) |

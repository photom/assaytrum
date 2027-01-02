# Threat model

The assets that assaytrum protects, the actors who can reach them, the threats, and the requirement or design rule behind each mitigation. [SECURITY.md](../../../SECURITY.md) tells reporters what counts as a vulnerability.

## Contents

- [Data flow and trust boundaries](#data-flow-and-trust-boundaries)
- [Assets](#assets)
- [Actors](#actors)
- [Threats](#threats)
- [Risks left to the caller](#risks-left-to-the-caller)

## Data flow and trust boundaries

```mermaid
flowchart LR
    subgraph internet["Internet, not trusted"]
        sender["Sender and SMTP client"]
        publisher["DNS publishers"]
        upstream["Upstream hosts and mediators"]
    end
    subgraph host["Caller's host, trusted"]
        mta["MTA and assaytrum-milter"]
        resolver["Resolver"]
        core["assaytrum check or signing"]
        signer["Signer: memory, HSM or key service"]
        logs["Logs and trace stores"]
    end
    subgraph readers["Trace readers"]
        demo["Demo page"]
        tools["Outside tools"]
    end
    sender -->|"envelope and message"| mta
    upstream -->|"Authentication-Results and DKIM2 chains, inside the message"| mta
    publisher -->|"DNS answers"| resolver
    mta -->|"input"| core
    resolver -->|"answers"| core
    core -->|"data to sign"| signer
    signer -->|"signatures"| core
    core -->|"results and header fields"| mta
    core -->|"trace"| logs
    logs --> tools
    core -->|"trace"| demo
```

| Boundary | What crosses it | What assaytrum assumes |
|---|---|---|
| Internet to the caller | The message, the envelope and DNS answers | All of it is hostile (SAF-001) |
| Caller to the core | Options, input, answers, public suffix answers and signatures | The caller is trusted. A mistake of the caller gives an error, never a result (CHK-004) |
| Core to the signer | Data to sign, and signatures back | The signer is the signing caller's. The core checks each signature's size, and verifies it if asked (SGN-004, SGN-006) |
| Core to trace readers | Events that hold values from senders and publishers | A reader displays values in places where they could run as markup (TRC-013) |

## Assets

| Asset | Why it matters | Requirements |
|---|---|---|
| Private signing keys | A stolen key lets anyone sign as the domain | SGN-001, SEC-001 to SEC-003 |
| Correct results | A false `pass` lets forged mail through, and a false `fail` loses mail | TST-001, GEN-005 |
| The host's CPU and memory | assaytrum runs on every message that an MTA accepts | SAF-001 to SAF-004 |
| Personal data in traces | Traces hold addresses and header fields | TRC-006, TRC-010 |
| Trace readers | A reader that renders a hostile value can run script | TRC-013, DEM-010 |
| Other parties' DNS servers | SPF records can make a receiver send lookups to them | SPF-006 |

## Actors

| Actor | Controls | Trust |
|---|---|---|
| Sender | The message, the envelope through its SMTP client, the signatures it makes and the recipes it writes | None |
| DNS publisher | The records of its zone: SPF, DKIM and DKIM2 keys, Domain Policy Records and DMARC records | None |
| Mediator | Changes to messages in transit, and the header fields it adds | None |
| Attacker on the DNS path | Forged answers | Outside assaytrum: the verifying caller's resolver handles it |
| DNS provider of the demo | Each response that the page gets | Trusted for what the DNS holds, as any resolver. The code that reads its responses accepts any octets |
| Caller | Options, input, the resolver and the signer | Trusted |
| Demo user | Pasted messages, records and keys, and cases shared by others | Trusted for their own input. A shared case comes from a stranger |

## Threats

| ID | Type | Threat | Mitigation | Requirements |
|---|---|---|---|---|
| THR-001 | Spoofing | A message claims a From domain it doesn't come from | DMARC aligns the author domain with the domains that SPF and DKIM authenticated | DMC-005 |
| THR-002 | Spoofing | An upstream host adds Authentication-Results with the receiver's authserv-id | assaytrum reports the fields that carry the verifying caller's authserv-id, and the verifying caller deletes them | AR-005 |
| THR-034 | Spoofing | A sender adds an Authentication-Results field with a version that the receiver doesn't support, and a mail program reads its results as those of version 1 | assaytrum gives the version of a field also when the rest of it doesn't parse, and an error when it can't read the field up to the version. The verifying caller deletes the fields with a version that it doesn't support and those with this error | AR-008, [ADR 0148](../../adr/0148-a-function-gives-the-version-of-an-authentication-results-field-and-reads-nothing-after-it.md) |
| THR-003 | Spoofing | A domain that looks like another through U-labels | The conversion to A-labels maps nothing and enforces RFC 5891, and comparisons use the lookup form | ADS-002, ADS-003 |
| THR-026 | Spoofing | From fields or a header section crafted so that DMARC finds no single author domain and stops, as RFC 9989 §11.5 describes: several domains or From fields, a field that doesn't parse, or padding up to a header limit | DMARC gives the outcome `threat`, which the verifying caller rejects as [Handle DMARC threats](../../how-to/handle-dmarc-threats.md) shows | DMC-002, SAF-002 |
| THR-032 | Spoofing | A message claims a From domain and names, in MAIL FROM or in the `d=` and `s=` of a signature, a subdomain or a selector of that domain whose DNS doesn't answer, so that DMARC gives `temperror` in place of `fail` | Only an unfinished result whose domain could align gives `temperror`. It is never a pass, and the verifying caller defers the message as [Handle DMARC temporary errors](../../how-to/handle-dmarc-temporary-errors.md) shows. A caller that treats `temperror` as a pass lets the message in | DMC-013, GEN-005 |
| THR-033 | Spoofing | A message claims a From domain and holds DKIM2-Signature fields with hundreds of selectors, whose key questions use up `dns_question_count`, so that SPF and DMARC give `permerror` in place of `fail` | The other default limits, `dkim2_sig_set_count` among them, keep a message under `dns_question_count` in every kind together. DMARC gives `permerror` only when a limit stopped it, and it is never a pass | SAF-002, [DNS questions within the default limits](limits.md#dns-questions-within-the-default-limits), [ADR 0147](../../adr/0147-a-limit-on-the-signatures-of-all-dkim2-signature-fields-leaves-spf-and-dmarc-their-dns-questions.md) |
| THR-029 | Spoofing | Someone who received a signed message sends another body under the same From field. They record the change as a null body recipe and sign with a domain of their own, so every DKIM2 check passes | The result is LOCALPASS, which isn't a pass, and names each null body recipe with its signing domain. Accepting the message is a [risk left to the caller](#risks-left-to-the-caller) | DK2-007, DK2-013, [ADR 0120](../../adr/0120-a-null-body-recipe-gives-localpass-and-the-result-names-each-one-with-its-signing-domain.md) |
| THR-004 | Tampering | Content appended after signing, under a DKIM `l=` | The result reports how much of the body went unsigned, with a caution | DKV-006, DKV-010 |
| THR-005 | Tampering | A From field added after signing | A caution when `h=` names From only as often as the message has From fields. assaytrum's own signatures oversign | DKV-010, DKS-003 |
| THR-006 | Tampering | A signed message replayed to other recipients | DKIM `x=`, the DKIM2 time window and the DKIM2 chain of custody | TIM-002, ADS-024 |
| THR-007 | Tampering | Weak algorithms or keys | `rsa-sha1` is never valid, an RSA key under 1,024 bits is invalid, and one under 2,048 bits gets a caution | DKV-002, DKV-003, DKV-010 |
| THR-008 | Tampering | A DKIM2 recipe that breaks its own ordering rules | Verification fails with the step that broke the rule, and limits bound the recipe | DK2-007, SAF-002 |
| THR-009 | Tampering | A header section that a verifier and a mail reader parse differently | Parsers follow the ABNF and repair nothing. Lines that aren't header fields stay out of the DKIM2 hash, with a caution | HDR-010, HCN-006 |
| THR-010 | Tampering | A milter loses the leading space of a header value | The trace records the assumption that rebuilt it | STR-008 |
| THR-011 | Repudiation | An operator can't show why a message passed or failed | The trace carries the caller's message ID, and a snapshot replays the check with the same result | TRC-014, DNS-004, CHK-003 |
| THR-012 | Information disclosure | A private key in a trace, an error, a log, `Debug` output, a snapshot or a case | Keys stay inside signers, and key types neither print nor format their contents | SEC-001, SEC-002, INV-011 |
| THR-013 | Information disclosure | Signing time reveals the private key | `rsa` 0.10.0 or later, the first release patched for RUSTSEC-2023-0071. The memory signer blinds each RSA signature with random values from the signing caller's `RandomSource`. `p384` aims for constant time | SEC-003, [ADR 0071](../../adr/0071-signing-goes-through-a-signer-the-caller-supplies-the-caller-can-have-each-signature-verified-and-the-memory-signer-takes-random-values-from-the-caller.md), [ADR 0121](../../adr/0121-assaytrum-depends-on-cryptography-crates-with-p384-for-dkim2-zeroize-and-thiserror-and-writes-everything-else-itself.md) |
| THR-027 | Information disclosure | A core dump or a memory disclosure bug shows a private key after its signer is dropped | assaytrum zeroes its own copies of a key, and the stack after a cryptography crate has worked with an Ed25519, P-384 or ML-DSA-44 key. What `rsa` leaves is a [risk left to the caller](#risks-left-to-the-caller) | SEC-001, [ADR 0122](../../adr/0122-assaytrum-zeroes-the-stack-after-a-cryptography-crate-has-worked-with-an-ed25519-p-384-or-ml-dsa-44-key.md) |
| THR-014 | Information disclosure | Traces stored where others can read them | The body never enters a trace, and the documentation says what a trace holds | TRC-006, TRC-010 |
| THR-030 | Information disclosure | A recipient reads what a system removed from a message, such as a harmful attachment or private text, because the recipes give the earlier lines and field values back | The signing caller can ask for a null body recipe. Doing so is a [risk left to the caller](#risks-left-to-the-caller) | DK2-014, [ADR 0126](../../adr/0126-a-function-compares-the-original-and-the-edited-message-and-describes-the-changes-for-dkim2-signing.md) |
| THR-015 | Information disclosure | The demo sends a message out of the browser | Only the DNS-over-HTTPS queries that the page names leave the browser | DEM-003 |
| THR-031 | Information disclosure | An SPF record puts part of an email address into a name, and the DNS provider of the demo and the servers of that name learn it (RFC 7208 §11.6) | The page shows the name first, and the user decides whether it goes out | DEM-017, [ADR 0130](../../adr/0130-the-demo-sends-dns-messages-in-https-get-requests-and-asks-before-a-name-holds-part-of-an-email-address.md) |
| THR-016 | Denial of service | Input that is too large or nested too deep | Limits with defaults, parsers without recursion, and memory bounded by the limits | SAF-002, PAR-005, SAF-004 |
| THR-017 | Denial of service | Input that makes assaytrum panic | No panic in library code, enforced by lints | SAF-001 |
| THR-018 | Denial of service | SPF records that fan out lookups, against the receiver or a third party | The lookup and void lookup limits, and each name asked once | SPF-006, DNS-007 |
| THR-019 | Denial of service | Costly keys or many signatures | `rsa_key_bits`, `dkim_signature_count`, `dkim2_signature_count` and `dkim2_sig_set_count` | DKV-003, SAF-002 |
| THR-020 | Denial of service | A trace that grows without end | `trace_size` and `trace_place_count` | TRC-005, TRC-010 |
| THR-021 | Denial of service | An author domain with many labels | The DMARC tree walk asks at most 8 questions | DMC-003 |
| THR-022 | Injection | A sender's or publisher's value runs as script or markup in a trace reader | Each such value carries a mark, readers escape it, and the demo shows it as text. The Content-Security-Policy of the demo runs no script but its own | TRC-013, DEM-010, DEM-015, [ADR 0128](../../adr/0128-the-page-of-the-demo-carries-a-content-security-policy-that-allows-only-its-own-site-and-the-dns-providers.md) |
| THR-023 | Injection | A value from the input breaks out of a header field that assaytrum generates | Design rule: a generated field holds no CR or LF except its folds, and no input value that its grammar doesn't allow | AR-001, STR-009 |
| THR-028 | Injection | The first line of the header section starts with a space or a tab, so it becomes part of a field that a caller puts above it, for example as one more result in an Authentication-Results field | Signing stops. The results of a check say it, and what to do about an Authentication-Results field is a [choice left to the caller](#risks-left-to-the-caller) | SGN-007, AR-007, [ADR 0129](../../adr/0129-signing-stops-and-a-check-says-so-when-the-first-line-of-the-header-section-starts-with-a-space-or-a-tab.md) |
| THR-024 | Injection | An SPF explanation that poses as the receiver's own text | The trace marks it as text from a third party | REC-016, TRC-013 |
| THR-025 | Supply chain | A dependency with a vulnerability or a hostile release | Few dependencies, cargo-deny for the advisories, licenses and sources of the crates, `npm audit` for the advisories of the npm packages of the demo, a lockfile with a hash for each package, CodeQL, and pinned CI actions | STB-002, ADR 0121, ADR 0127 |

## Risks left to the caller

| Risk | Why assaytrum leaves it | Who handles it |
|---|---|---|
| Forged DNS answers | assaytrum has no network code | The verifying caller's resolver, with DNSSEC validation if it chooses |
| Keys of the memory signer stay in process memory while it lives | That signer serves tests and the demo | Production signing callers keep keys in an HSM or a key service (SGN-001) |
| `rsa` can leave parts of an RSA key, such as a prime, in memory that it has freed, while the memory signer is in use and after it is dropped | assaytrum can't reach memory that a crate has allocated and freed | Signing callers that can't accept this keep keys in an HSM or a key service (SGN-001) |
| Zeroing the stack can fail to remove a value of an Ed25519, P-384 or ML-DSA-44 key, because no compiler promises it. The registers aren't zeroed | Safe Rust has no way to force it ([ADR 0122](../../adr/0122-assaytrum-zeroes-the-stack-after-a-cryptography-crate-has-worked-with-an-ed25519-p-384-or-ml-dsa-44-key.md)) | Signing callers that can't accept this keep keys in an HSM or a key service (SGN-001) |
| A P-384 signature of the same hash is the same each time, which can help an attacker who measures the memory signer or makes it compute wrong results | With a random number in each signature, a source that repeats its output would give the key away ([ADR 0123](../../adr/0123-the-memory-signer-makes-the-secret-number-of-a-p-384-signature-from-the-key-and-the-hash.md)) | Signing callers that can't accept this keep keys in an HSM or a key service (SGN-001). With verification on, a signature that was computed wrong doesn't leave (SGN-006) |
| A signature made with the wrong key leaves when verification is off | Verification costs one more operation per signature | The signing caller turns on verification (SGN-006) |
| Replay inside the windows that the specifications allow | RFC 6376 and draft-12 set those windows | The verifying caller's own defenses |
| Personal data in stored traces | The trace is the main feature | The caller picks the level and where traces go (TRC-006) |
| Acting on test modes | assaytrum acts on nothing (GEN-006) | The verifying caller ([ADR 0020](../../adr/0020-test-modes-are-reported-and-the-caller-decides-what-they-mean.md)) |
| A first header line that continues the Authentication-Results field put above it | assaytrum doesn't refuse a message or change it (GEN-006) | The verifying caller reads `CheckResults::first_line_folded`. When it is true, the caller refuses the message, or puts another field between the two. After a check with only SPF kinds, which takes no header section, the caller looks at the first line itself |
| A recipient's address in the comment of a `dkim2` result, which can be the address of a blind copy | The string of draft-12 §14.4 names the RCPT TO that matches no path, so that the sender can find the cause | A verifying caller that delivers one copy of the message to several recipients sets `Dkim2Result::text` to `None` before it generates the field ([ADR 0117](../../adr/0117-a-dkim2-result-other-than-pass-carries-a-text-and-its-authentication-results-comment-shows-it-in-ascii-up-to-400-characters.md)) |
| A message with the state LOCALPASS can have a body that its From domain never signed | Local policy decides whether to accept it (draft-12 §13.1), and assaytrum doesn't know which systems the receiver trusts to change a body | The verifying caller refuses the message unless it trusts every signing domain in `Dkim2Result::null_recipes`. It never handles LOCALPASS as it handles PASS ([ADR 0120](../../adr/0120-a-null-body-recipe-gives-localpass-and-the-result-names-each-one-with-its-signing-domain.md)) |
| Text that a system removed from a message goes out again in a recipe | Draft-12 §5.1 and §5.2 ask for the earlier version, and assaytrum doesn't know why a line or a field value is gone | The signing caller asks for a null body recipe when it removed something from the body that recipients must not get. The earlier value of a changed field always goes out, so a message with such a value stays without a DKIM2 signature ([ADR 0126](../../adr/0126-a-function-compares-the-original-and-the-edited-message-and-describes-the-changes-for-dkim2-signing.md)) |
| Another site shows the demo page in a frame | A Content-Security-Policy inside a page can't forbid it, and GitHub Pages sends no header that the site chooses ([ADR 0128](../../adr/0128-the-page-of-the-demo-carries-a-content-security-policy-that-allows-only-its-own-site-and-the-dns-providers.md)) | The page has no login and changes nothing on a server |

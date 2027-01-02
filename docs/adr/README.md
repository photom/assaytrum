# Architecture decision records

Decisions that shape assaytrum's design and specification, with their context and consequences. These records sit outside the Diátaxis structure of the rest of `docs/`: each one is a dated record of a decision, kept as it was made.

| ADR | Title | Status |
|-----|-------|--------|
| [0001](0001-the-core-does-no-io-and-the-caller-drives-it.md) | The core does no I/O, and the caller drives it | Superseded by ADR 0017 |
| [0002](0002-the-code-that-decides-writes-the-trace.md) | The code that decides writes the trace | Superseded by ADR 0031 |
| [0003](0003-rust-code-is-written-in-a-procedural-style.md) | Rust code is written in a procedural style | Superseded by ADR 0064 |
| [0004](0004-no-input-makes-assaytrum-panic.md) | No input makes assaytrum panic | Accepted |
| [0005](0005-the-demo-lives-in-the-library-workspace.md) | The demo lives in the library's workspace | Superseded by ADR 0127 |
| [0006](0006-dkim2-targets-draft-09-behind-an-unstable-feature.md) | DKIM2 targets draft-09 behind an unstable feature | Superseded by ADR 0119 |
| [0007](0007-dmarc-supports-rfc-7489-and-dmarcbis-with-dmarcbis-the-default.md) | DMARC supports RFC 7489 and DMARCbis, with DMARCbis the default | Superseded by ADR 0019 |
| [0008](0008-dkim2-recipe-line-numbers-count-the-raw-body.md) | DKIM2 recipe line numbers count the raw body | Accepted |
| [0009](0009-a-dkim-l-tag-larger-than-the-body-gets-no-special-rule.md) | A DKIM `l=` larger than the body gets no special rule | Accepted |
| [0010](0010-header-parsers-follow-the-abnf-and-never-repair-input.md) | Header parsers follow the ABNF and never repair input | Accepted |
| [0011](0011-assaytrum-reads-no-mime-structure.md) | assaytrum reads no MIME structure | Accepted |
| [0012](0012-assaytrum-converts-domain-names-to-a-labels-with-its-own-rfc-5891-code.md) | assaytrum converts domain names to A-labels with its own RFC 5891 code | Accepted |
| [0013](0013-a-from-domain-literal-gives-dmarc-no-author-domain.md) | A From domain literal gives DMARC no author domain | Superseded by ADR 0074 |
| [0014](0014-assaytrum-looks-up-header-domains-as-written-whatever-ascii-they-hold.md) | assaytrum looks up header domains as written, whatever ASCII they hold | Accepted |
| [0015](0015-spf-macros-expand-the-local-part-as-written.md) | SPF macros expand the local part as written | Accepted |
| [0016](0016-dkim2-compares-local-parts-as-written-and-ignores-source-routes.md) | DKIM2 compares local parts as written and ignores source routes | Accepted |
| [0017](0017-the-core-does-no-io-and-the-caller-drives-it.md) | The core does no I/O, and the caller drives it | Accepted |
| [0018](0018-signing-goes-through-a-signer-the-caller-supplies.md) | Signing goes through a signer the caller supplies | Superseded by ADR 0042 |
| [0019](0019-dmarc-supports-rfc-7489-and-dmarcbis-with-dmarcbis-the-default.md) | DMARC supports RFC 7489 and DMARCbis, with DMARCbis the default | Superseded by ADR 0040 |
| [0020](0020-test-modes-are-reported-and-the-caller-decides-what-they-mean.md) | Test modes are reported, and the caller decides what they mean | Accepted |
| [0021](0021-spf-reads-v-spf1-without-regard-to-case-and-allows-c-r-and-t-only-in-explanations.md) | SPF reads `v=spf1` without regard to case, and allows `c`, `r` and `t` only in explanations | Accepted |
| [0022](0022-an-spf-target-name-that-macro-expansion-makes-invalid-matches-nothing.md) | An SPF target name that macro expansion makes invalid matches nothing | Accepted |
| [0023](0023-dmarc-follows-rfc-9989-section-4-10-1-for-invalid-policy-tags-and-section-4-7-for-nonexistent-subdomains.md) | DMARC follows RFC 9989 §4.10.1 for invalid policy tags and §4.7 for nonexistent subdomains | Accepted |
| [0024](0024-dmarc-tag-names-keep-their-case-white-space-around-a-value-is-not-part-of-it-and-a-repeated-tag-is-invalid.md) | DMARC tag names keep their case, white space around a value is not part of it, and a repeated tag is invalid | Accepted |
| [0025](0025-a-dkim-selector-with-several-key-records-passes-if-any-of-them-verifies-the-signature.md) | A DKIM selector with several key records passes if any of them verifies the signature | Accepted |
| [0026](0026-rsa-keys-in-key-records-may-be-rsapublickey-or-subjectpublickeyinfo.md) | RSA keys in key records may be RSAPublicKey or SubjectPublicKeyInfo | Accepted |
| [0027](0027-a-malformed-dkim2-domain-policy-record-gives-permerror.md) | A malformed DKIM2 Domain Policy Record gives PERMERROR | Accepted |
| [0028](0028-dkim-h-selection-counts-the-signatures-own-dkim-signature-field.md) | DKIM `h=` selection counts the signature's own DKIM-Signature field | Accepted |
| [0029](0029-the-dkim2-header-hash-leaves-out-lines-that-are-not-header-fields.md) | The DKIM2 header hash leaves out lines that are not header fields | Accepted |
| [0030](0030-a-last-header-line-without-a-line-ending-is-a-header-field-that-canonicalization-ends-with-crlf.md) | A last header line without a line ending is a header field that canonicalization ends with CRLF | Accepted |
| [0031](0031-the-code-that-decides-writes-the-trace-as-events-with-tree-positions.md) | The code that decides writes the trace as events with tree positions | Accepted |
| [0032](0032-the-trace-records-places-in-the-body-and-a-separate-api-streams-the-canonical-body.md) | The trace records places in the body, and a separate API streams the canonical body | Superseded by ADR 0041 |
| [0033](0033-trace-events-are-i-json-texts-in-a-json-text-sequence.md) | Trace events are I-JSON texts in a JSON text sequence | Superseded by ADR 0142 |
| [0034](0034-trace-step-codes-are-strings-listed-in-a-reference-page.md) | Trace step codes are strings listed in a reference page | Accepted |
| [0035](0035-dns-snapshots-and-demo-cases-are-documents-in-the-trace-formats-conventions.md) | DNS snapshots and demo cases are documents in the trace format's conventions | Accepted |
| [0036](0036-the-minimum-supported-rust-version-starts-at-1-88-and-rises-when-a-dependency-needs-it.md) | The minimum supported Rust version starts at 1.88 and rises when a dependency needs it | Accepted |
| [0037](0037-the-core-takes-crlf-line-endings-only-and-a-bare-cr-or-lf-in-the-body-is-an-octet.md) | The core takes CRLF line endings only, and a bare CR or LF in the body is an octet | Accepted |
| [0038](0038-in-rfc-7489-mode-the-caller-answers-public-suffix-questions.md) | In RFC 7489 mode, the caller answers public suffix questions | Superseded by ADR 0077 |
| [0039](0039-the-openspf-test-suite-is-copied-unchanged-into-a-test-crate-that-is-never-published.md) | The openspf test suite is copied unchanged into a test crate that is never published | Accepted |
| [0040](0040-dmarc-supports-rfc-7489-and-dmarcbis-with-dmarcbis-the-default.md) | DMARC supports RFC 7489 and DMARCbis, with DMARCbis the default | Accepted |
| [0041](0041-the-trace-records-places-in-the-body-and-a-separate-api-streams-the-canonical-body.md) | The trace records places in the body, and a separate API streams the canonical body | Accepted |
| [0042](0042-signing-goes-through-a-signer-the-caller-supplies-and-the-caller-can-have-each-signature-verified.md) | Signing goes through a signer the caller supplies, and the caller can have each signature verified | Superseded by ADR 0071 |
| [0043](0043-rsa-public-exponents-have-a-size-limit-in-dkim-and-must-be-65537-in-dkim2.md) | RSA public exponents have a size limit in DKIM and must be 65537 in DKIM2 | Accepted |
| [0044](0044-a-dkim-signature-that-breaks-the-s-flag-of-its-key-gets-permfail-domain-mismatch.md) | A DKIM signature that breaks the `s` flag of its key gets PERMFAIL (domain mismatch) | Accepted |
| [0045](0045-the-assaytrum-package-is-licensed-mit-and-unicode-3-0-and-its-source-data-stays-outside-it.md) | The assaytrum package is licensed MIT AND Unicode-3.0, and its source data stays outside it | Accepted |
| [0046](0046-dmarc-asks-whether-the-author-domain-exists-only-when-np-can-change-the-policy.md) | DMARC asks whether the author domain exists only when `np` can change the policy | Superseded by ADR 0050 |
| [0047](0047-one-check-type-runs-any-set-of-checks-and-shares-their-dns-answers.md) | One check type runs any set of checks and shares their DNS answers | Superseded by ADR 0062 |
| [0048](0048-the-resolver-the-suffix-source-and-the-signer-return-futures-that-are-send.md) | The resolver, the suffix source and the signer return futures that are `Send` | Accepted |
| [0049](0049-assaytrum-depends-on-cryptography-crates-zeroize-and-thiserror-and-writes-everything-else-itself.md) | assaytrum depends on cryptography crates, `zeroize` and `thiserror`, and writes everything else itself | Superseded by ADR 0121 |
| [0050](0050-dmarc-asks-whether-the-author-domain-exists-when-np-can-change-the-policy-and-needs-the-answer-only-for-a-message-that-fails.md) | DMARC asks whether the author domain exists when `np` can change the policy, and needs the answer only for a message that fails | Superseded by ADR 0076 |
| [0051](0051-a-bare-cr-or-lf-in-the-header-section-is-an-octet-of-the-line-that-holds-it.md) | A bare CR or LF in the header section is an octet of the line that holds it | Accepted |
| [0052](0052-the-api-reference-is-rustdoc-published-on-github-pages.md) | The API reference is rustdoc, published on GitHub Pages | Accepted |
| [0053](0053-the-tests-run-on-rocky-linux-9-and-debian-13.md) | The tests run on Rocky Linux 9 and Debian 13 | Accepted |
| [0054](0054-the-public-api-follows-one-set-of-conventions.md) | The public API follows one set of conventions | Superseded by ADR 0065 |
| [0055](0055-the-idna-tables-use-unicode-12-0-0.md) | The IDNA tables use Unicode 12.0.0 | Accepted |
| [0056](0056-authentication-results-map-each-typed-reason-to-one-result-value.md) | Authentication-Results map each typed reason to one result value | Accepted |
| [0057](0057-the-conversion-to-a-labels-runs-the-contexto-rules.md) | The conversion to A-labels runs the CONTEXTO rules | Accepted |
| [0058](0058-test-names-are-under-test.md) | Test names are under `.test` | Accepted |
| [0059](0059-the-modules-of-the-assaytrum-crate-are-bounded-contexts-in-five-layers.md) | The modules of the assaytrum crate are bounded contexts in five layers | Superseded by ADR 0143 |
| [0060](0060-a-check-fixes-its-evaluations-when-created-and-each-input-once-it-arrives.md) | A check fixes its evaluations when created, and each input once it arrives | Superseded by ADR 0063 |
| [0061](0061-each-context-owns-its-trace-codes-and-the-english-renderer-sits-in-the-application-layer.md) | Each context owns its trace codes, and the English renderer sits in the application layer | Superseded by ADR 0112 |
| [0062](0062-verification-and-signing-have-separate-entry-types.md) | Verification and signing have separate entry types | Accepted |
| [0063](0063-checks-and-signings-fix-their-evaluations-when-created-and-each-input-once-it-arrives.md) | Checks and signings fix their evaluations when created, and each input once it arrives | Superseded by ADR 0101 |
| [0064](0064-rust-code-is-procedural-and-lints-types-and-size-limits-keep-it-efficient-and-reviewable.md) | Rust code is procedural, and lints, types and size limits keep it efficient and reviewable | Accepted |
| [0065](0065-the-public-api-follows-one-set-of-conventions-and-each-api-checks-the-limits-it-takes.md) | The public API follows one set of conventions, and each API checks the limits it takes | Accepted |
| [0066](0066-base64-values-decode-only-in-their-canonical-form.md) | base64 values decode only in their canonical form | Accepted |
| [0067](0067-dkim-value-keywords-match-only-as-written.md) | DKIM value keywords match only as written | Accepted |
| [0068](0068-a-dkim-signature-with-an-unrecognized-c-algorithm-gets-permfail-unsupported-canonicalization.md) | A DKIM signature with an unrecognized `c=` algorithm gets PERMFAIL (unsupported canonicalization) | Accepted |
| [0069](0069-fuzz-targets-run-with-cargo-fuzz-and-reach-the-internal-parsers-through-a-hidden-fuzzing-feature.md) | Fuzz targets run with cargo-fuzz and reach the internal parsers through a hidden `fuzzing` feature | Accepted |
| [0070](0070-a-snapshot-says-when-it-answers-as-complete-zone-data.md) | A snapshot says when it answers as complete zone data | Accepted |
| [0071](0071-signing-goes-through-a-signer-the-caller-supplies-the-caller-can-have-each-signature-verified-and-the-memory-signer-takes-random-values-from-the-caller.md) | Signing goes through a signer the caller supplies, the caller can have each signature verified, and the memory signer takes random values from the caller | Accepted |
| [0072](0072-the-signing-caller-chooses-how-wide-the-memory-signer-holds-the-primes-of-an-rsa-key.md) | The signing caller chooses how wide the memory signer holds the primes of an RSA key | Accepted |
| [0073](0073-a-dmarc-record-may-start-with-white-space-and-a-piece-that-is-no-tag-is-skipped.md) | A DMARC record may start with white space, and a piece that is no tag is skipped | Accepted |
| [0074](0074-a-from-field-that-gives-dmarc-no-single-readable-domain-is-a-threat-result.md) | A From field that gives DMARC no single readable domain is a threat result | Superseded by ADR 0075 |
| [0075](0075-from-fields-that-dmarc-cant-read-as-one-domain-are-a-threat-result.md) | From fields that DMARC can't read as one domain are a threat result | Accepted |
| [0076](0076-dmarc-asks-whether-the-author-domain-exists-when-np-can-change-the-policy-and-needs-the-answer-only-when-the-result-rests-on-it.md) | DMARC asks whether the author domain exists when `np` can change the policy, and needs the answer only when the result rests on it | Accepted |
| [0077](0077-the-caller-answers-public-suffix-questions-in-rfc-7489-mode-and-relaxed-alignment-asks-only-about-identifiers-that-can-align.md) | The caller answers public suffix questions in RFC 7489 mode, and relaxed alignment asks only about identifiers that can align | Accepted |
| [0078](0078-the-allocation-tests-count-with-a-test-support-crate-that-holds-the-workspaces-only-unsafe-code.md) | The allocation tests count with a test-support crate that holds the workspace's only unsafe code | Accepted |
| [0079](0079-a-tag-name-with-an-uppercase-letter-makes-a-dkim2-header-field-a-syntax-error.md) | A tag name with an uppercase letter makes a DKIM2 header field a syntax error | Accepted |
| [0080](0080-a-dkim2-draft-string-names-a-field-only-by-the-number-the-field-holds.md) | A DKIM2 draft string names a field only by the number the field holds | Accepted |
| [0081](0081-the-numbers-of-a-dkim2-copy-step-are-plain-decimal-integers.md) | The numbers of a DKIM2 copy step are plain decimal integers | Accepted |
| [0082](0082-a-null-body-recipe-gives-permerror-only-above-the-first-message-instance.md) | A null body recipe gives PERMERROR only above the first Message-Instance | Superseded by ADR 0120 |
| [0083](0083-a-dkim2-domain-policy-record-applies-only-when-its-first-tag-is-v-dkim1.md) | A DKIM2 Domain Policy Record applies only when its first tag is v=DKIM1 | Accepted |
| [0084](0084-dkim2-compares-address-literals-in-the-chain-of-custody-as-written-without-regard-to-case.md) | DKIM2 compares address literals in the chain of custody as written, without regard to case | Accepted |
| [0085](0085-the-dkim2-chain-of-custody-follows-the-order-of-section-14-4-and-an-nd-in-the-highest-signature-awaits-a-caller-that-signs-as-it.md) | The DKIM2 chain of custody follows the order of §14.4, and an nd= in the highest signature awaits a caller that signs as it | Accepted |
| [0086](0086-a-dkim2-message-that-awaits-the-callers-signature-is-fail-with-a-reason-of-its-own-and-the-check-options-name-the-domains-the-caller-signs-as.md) | A DKIM2 message that awaits the caller's signature is FAIL with a reason of its own, and the check options name the domains the caller signs as | Accepted |
| [0087](0087-a-dkim2-copy-step-emits-each-line-with-crlf-also-a-last-line-that-has-none.md) | A DKIM2 copy step emits each line with CRLF, also a last line that has none | Accepted |
| [0088](0088-a-dkim2-hash-string-names-the-hash-name-and-only-a-single-group-names-its-first-failing-hash-set.md) | A DKIM2 hash string names the hash-name, and only a single group names its first failing hash-set | Accepted |
| [0089](0089-a-dkim2-key-name-with-no-lookup-form-asks-no-question-and-its-key-does-not-exist.md) | A DKIM2 key name with no lookup form asks no question, and its key does not exist | Accepted |
| [0090](0090-a-dkim2-signature-string-names-the-set-that-decides-and-an-rsa-key-under-1024-bits-is-too-short.md) | A DKIM2 signature string names the set that decides, and an RSA key under 1,024 bits is too short | Accepted |
| [0091](0091-dkim2-from-fields-change-when-their-hash-form-changes-need-exactly-one-address-and-combine-their-checks-as-sig-all.md) | DKIM2 From fields change when their hash form changes, need exactly one address, and combine their checks as sig-all | Superseded by ADR 0092 |
| [0092](0092-dkim2-from-fields-change-when-their-hash-form-changes-need-exactly-one-address-with-a-domain-and-combine-their-checks-as-sig-all.md) | DKIM2 From fields change when their hash form changes, need exactly one address with a domain, and combine their checks as sig-all | Superseded by ADR 0124 |
| [0093](0093-a-dkim2-result-other-than-pass-carries-a-text-in-the-drafts-words-where-it-has-them-and-in-assaytrums-own-otherwise.md) | A DKIM2 result other than PASS carries a text, in the draft's words where it has them and in assaytrum's own otherwise | Superseded by ADR 0103 |
| [0094](0094-a-dkim2-policy-name-with-no-lookup-form-asks-no-question-and-its-domain-has-no-domain-policy-record.md) | A DKIM2 policy name with no lookup form asks no question, and its domain has no Domain Policy Record | Accepted |
| [0095](0095-dkim2-signatures-combine-as-sig-all-and-the-lowest-i-with-the-combined-state-gives-the-string.md) | DKIM2 signatures combine as sig-all, and the lowest i= with the combined state gives the string | Accepted |
| [0096](0096-dkim2-message-instances-combine-as-hash-all-the-highest-m-gives-the-string-and-a-recipe-past-the-end-is-its-holders-permerror.md) | DKIM2 Message-Instances combine as hash-all, the highest m= gives the string, and a recipe past the end is its holder's PERMERROR | Accepted |
| [0097](0097-a-dkim2-body-recipes-steps-are-shared-through-arc-so-a-check-holds-its-fields-and-the-body-chain-together.md) | A DKIM2 body recipe's steps are shared through Arc, so a check holds its fields and the body chain together | Accepted |
| [0098](0098-a-dkim2-permerror-that-a-limit-decides-has-the-reason-limit-also-where-the-draft-gives-it-a-string.md) | A DKIM2 PERMERROR that a limit decides has the reason Limit, also where the draft gives it a string | Accepted |
| [0099](0099-the-dkim2-header-d-and-header-i-of-a-field-failure-come-from-the-tags-that-keep-their-rules.md) | The DKIM2 header.d and header.i of a field failure come from the tags that keep their rules | Accepted |
| [0100](0100-a-mail-from-or-rcpt-to-that-doesnt-parse-matches-no-path-of-a-dkim2-signature.md) | A MAIL FROM or RCPT TO that doesn't parse matches no path of a DKIM2 signature | Superseded by ADR 0102 |
| [0101](0101-checks-and-signings-fix-their-evaluations-when-created-keep-each-input-once-and-lend-it-to-each-call-that-reads-it.md) | Checks and signings fix their evaluations when created, keep each input once, and lend it to each call that reads it | Accepted |
| [0102](0102-a-mail-from-or-rcpt-to-that-doesnt-parse-matches-no-path-of-a-dkim2-signature-and-its-string-shows-at-most-address-size-octets-of-it-with-no-control-octet.md) | A MAIL FROM or RCPT TO that doesn't parse matches no path of a DKIM2 signature, and its string shows at most address_size octets of it with no control octet | Accepted |
| [0103](0103-a-dkim2-result-other-than-pass-carries-a-text-in-the-drafts-words-where-it-has-them-and-in-assaytrums-own-otherwise.md) | A DKIM2 result other than PASS carries a text, in the draft's words where it has them and in assaytrum's own otherwise | Superseded by ADR 0117 |
| [0104](0104-dkim-signing-writes-d-and-s-in-u-labels-only-when-the-header-section-already-holds-utf-8.md) | DKIM signing writes `d=` and `s=` in U-labels only when the header section already holds UTF-8 | Accepted |
| [0105](0105-dkim-signing-oversigns-the-names-the-signing-caller-lists-and-signs-only-a-message-with-one-from-field.md) | DKIM signing oversigns the names the signing caller lists, and signs only a message with one From field | Accepted |
| [0106](0106-a-dkim-signature-field-that-assaytrum-writes-has-a-fixed-tag-order-folds-at-78-characters-and-comes-out-in-the-order-of-the-signings.md) | A DKIM-Signature field that assaytrum writes has a fixed tag order, folds at 78 characters, and comes out in the order of the signings | Accepted |
| [0107](0107-the-memory-signer-states-an-rsa-key-as-a-subjectpublickeyinfo-and-finds-a-key-by-its-decoded-public-key.md) | The memory signer states an RSA key as a SubjectPublicKeyInfo, and finds a key by its decoded public key | Accepted |
| [0108](0108-assaytrum-zeroes-its-own-copies-of-a-private-key-and-documents-what-the-cryptography-crates-leave.md) | assaytrum zeroes its own copies of a private key, and documents what the cryptography crates leave | Superseded by ADR 0109 |
| [0109](0109-assaytrum-zeroes-the-stack-after-a-cryptography-crate-has-worked-with-an-ed25519-or-ml-dsa-44-key.md) | assaytrum zeroes the stack after a cryptography crate has worked with an Ed25519 or ML-DSA-44 key | Superseded by ADR 0122 |
| [0110](0110-dkim2-signing-stops-when-the-earlier-fields-the-chain-of-custody-or-the-from-field-break-a-rule-hashes-with-sha-256-and-writes-its-tags-in-a-fixed-order.md) | DKIM2 signing stops when the earlier fields, the chain of custody or the From field break a rule, hashes with SHA-256, and writes its tags in a fixed order | Superseded by ADR 0125 |
| [0111](0111-each-area-lists-the-parameter-types-of-its-trace-codes-and-event-parse-sits-in-the-application-layer.md) | Each area lists the parameter types of its trace codes, and `Event::parse` sits in the application layer | Accepted |
| [0112](0112-each-context-owns-its-trace-codes-and-a-table-of-their-english-texts-and-the-english-renderer-sits-in-the-application-layer.md) | Each context owns its trace codes and a table of their English texts, and the English renderer sits in the application layer | Accepted |
| [0113](0113-the-english-text-of-a-trace-event-shows-each-value-from-outside-in-quotes-with-escapes.md) | The English text of a trace event shows each value from outside in quotes, with escapes | Accepted |
| [0114](0114-a-generated-authentication-results-field-has-one-result-for-the-dkim-signatures-past-the-limit-and-no-value-over-320-octets.md) | A generated Authentication-Results field has one result for the DKIM signatures past the limit and no value over 320 octets | Accepted |
| [0115](0115-signing-stops-when-the-first-line-of-the-header-section-starts-with-a-space-or-a-tab.md) | Signing stops when the first line of the header section starts with a space or a tab | Superseded by ADR 0129 |
| [0116](0116-an-authentication-results-field-carries-an-authserv-id-that-is-equal-without-regard-to-ascii-case-and-a-labels.md) | An Authentication-Results field carries an authserv-id that is equal without regard to ASCII case and A-labels | Accepted |
| [0117](0117-a-dkim2-result-other-than-pass-carries-a-text-and-its-authentication-results-comment-shows-it-in-ascii-up-to-400-characters.md) | A DKIM2 result other than PASS carries a text, and its Authentication-Results comment shows it in ASCII, up to 400 characters | Accepted |
| [0118](0118-dkim2-signing-records-the-checks-it-shares-with-verification-under-the-trace-codes-of-verification.md) | DKIM2 signing records the checks it shares with verification under the trace codes of verification | Accepted |
| [0119](0119-dkim2-targets-spec-12-dns-04-and-authres-03-behind-an-unstable-feature.md) | DKIM2 targets spec-12, dns-04 and authres-03 behind an unstable feature | Accepted |
| [0120](0120-a-null-body-recipe-gives-localpass-and-the-result-names-each-one-with-its-signing-domain.md) | A null body recipe gives LOCALPASS, and the result names each one with its signing domain | Accepted |
| [0121](0121-assaytrum-depends-on-cryptography-crates-with-p384-for-dkim2-zeroize-and-thiserror-and-writes-everything-else-itself.md) | assaytrum depends on cryptography crates, with `p384` for DKIM2, `zeroize` and `thiserror`, and writes everything else itself | Accepted |
| [0122](0122-assaytrum-zeroes-the-stack-after-a-cryptography-crate-has-worked-with-an-ed25519-p-384-or-ml-dsa-44-key.md) | assaytrum zeroes the stack after a cryptography crate has worked with an Ed25519, P-384 or ML-DSA-44 key | Accepted |
| [0123](0123-the-memory-signer-makes-the-secret-number-of-a-p-384-signature-from-the-key-and-the-hash.md) | The memory signer makes the secret number of a P-384 signature from the key and the hash | Accepted |
| [0124](0124-the-dkim2-from-check-reads-each-version-whose-from-fields-or-body-changed-needs-exactly-one-address-with-a-domain-and-combines-as-sig-all.md) | The DKIM2 From check reads each version whose From fields or body changed, needs exactly one address with a domain, and combines as sig-all | Accepted |
| [0125](0125-dkim2-signing-stops-when-the-earlier-fields-the-chain-of-custody-the-from-field-or-a-body-change-breaks-a-rule-hashes-with-sha-256-and-writes-its-tags-in-a-fixed-order.md) | DKIM2 signing stops when the earlier fields, the chain of custody, the From field or a body change breaks a rule, hashes with SHA-256, and writes its tags in a fixed order | Accepted |
| [0126](0126-a-function-compares-the-original-and-the-edited-message-and-describes-the-changes-for-dkim2-signing.md) | A function compares the original and the edited message and describes the changes for DKIM2 signing | Accepted |
| [0127](0127-the-demo-lives-in-the-library-workspace-and-uses-typescript-preact-and-vite.md) | The demo lives in the library's workspace and uses TypeScript, Preact and Vite | Accepted |
| [0128](0128-the-page-of-the-demo-carries-a-content-security-policy-that-allows-only-its-own-site-and-the-dns-providers.md) | The page of the demo carries a Content-Security-Policy that allows only its own site and the DNS providers | Accepted |
| [0129](0129-signing-stops-and-a-check-says-so-when-the-first-line-of-the-header-section-starts-with-a-space-or-a-tab.md) | Signing stops, and a check says so, when the first line of the header section starts with a space or a tab | Accepted |
| [0130](0130-the-demo-sends-dns-messages-in-https-get-requests-and-asks-before-a-name-holds-part-of-an-email-address.md) | The demo sends DNS messages in HTTPS GET requests, and asks before a name holds part of an email address | Accepted |
| [0131](0131-a-demo-case-holds-the-options-that-decide-its-result-and-goes-from-user-to-user-as-a-file.md) | A demo case holds the options that decide its result, and goes from user to user as a file | Accepted |
| [0132](0132-the-demo-serves-a-copy-of-the-public-suffix-list-as-a-file-of-its-own-and-uses-all-of-its-rules.md) | The demo serves a copy of the Public Suffix List as a file of its own, and uses all of its rules | Superseded by ADR 0136 |
| [0133](0133-the-page-makes-a-test-key-or-reads-a-pasted-one-and-keeps-it-in-memory.md) | The page makes a test key or reads a pasted one, and keeps it in memory | Accepted |
| [0134](0134-dmarc-gives-temperror-when-spf-or-dkim-had-a-temporary-error-at-a-domain-that-could-align.md) | DMARC gives `temperror` when SPF or DKIM had a temporary error at a domain that could align | Accepted |
| [0135](0135-a-public-function-gives-the-lookup-form-of-a-domain-name-and-its-error-names-the-broken-rule.md) | A public function gives the lookup form of a domain name, and its error names the broken rule | Accepted |
| [0136](0136-the-demo-serves-a-copy-of-the-public-suffix-list-as-a-file-of-its-own-and-compares-all-of-its-rules-in-lookup-form.md) | The demo serves a copy of the Public Suffix List as a file of its own, and compares all of its rules in lookup form | Accepted |
| [0137](0137-each-requirement-stands-once-next-to-its-id-in-the-document-that-describes-its-part.md) | Each requirement stands once, next to its ID, in the document that describes its part | Accepted |
| [0138](0138-an-spf-explanation-holds-only-characters-that-the-text-of-an-smtp-reply-can-hold.md) | An SPF explanation holds only characters that the text of an SMTP reply can hold | Accepted |
| [0139](0139-spf-checks-the-domain-of-a-mail-from-whose-local-part-doesnt-parse.md) | SPF checks the domain of a MAIL FROM whose local part doesn't parse | Accepted |
| [0140](0140-a-domain-spec-may-end-in-a-macro-and-a-dot.md) | A `domain-spec` may end in a macro and a dot | Accepted |
| [0141](0141-where-the-abnf-and-the-prose-of-a-specification-disagree-assaytrum-takes-the-stricter-reading.md) | Where the ABNF and the prose of a specification disagree, assaytrum takes the stricter reading | Accepted |
| [0142](0142-trace-events-are-i-json-texts-in-a-json-text-sequence-and-two-reference-pages-describe-them.md) | Trace events are I-JSON texts in a JSON text sequence, and two reference pages describe them | Accepted |
| [0143](0143-the-modules-of-the-assaytrum-crate-are-bounded-contexts-in-five-layers-and-ci-checks-what-each-one-uses.md) | The modules of the assaytrum crate are bounded contexts in five layers, and CI checks what each one uses | Accepted |
| [0144](0144-the-benchmarks-are-a-program-on-the-standard-library-and-ci-fails-when-the-time-per-octet-grows-with-the-input.md) | The benchmarks are a program on the standard library, and CI fails when the time per octet grows with the input | Accepted |
| [0145](0145-the-maintainer-starts-a-workflow-that-creates-the-tag-and-the-github-release-and-uploads-the-package-from-the-tag-by-hand.md) | The maintainer starts a workflow that creates the tag and the GitHub release, and uploads the package from the tag by hand | Superseded by ADR 0146 |
| [0146](0146-the-maintainer-starts-a-workflow-that-creates-the-tag-and-the-github-release-with-the-notes-of-the-pull-request-and-uploads-the-package-by-hand.md) | The maintainer starts a workflow that creates the tag and the GitHub release with the notes of the pull request, and uploads the package by hand | Accepted |
| [0147](0147-a-limit-on-the-signatures-of-all-dkim2-signature-fields-leaves-spf-and-dmarc-their-dns-questions.md) | A limit on the signatures of all DKIM2-Signature fields leaves SPF and DMARC their DNS questions | Accepted |
| [0148](0148-a-function-gives-the-version-of-an-authentication-results-field-and-reads-nothing-after-it.md) | A function gives the version of an Authentication-Results field and reads nothing after it | Accepted |

Conventions:
- One file per decision, named `NNNN-short-title.md`, numbered in order.
- Sections: status and date, context, options considered, decision, consequences, references.
- Status is `Proposed`, `Accepted`, `Superseded by ADR NNNN`, or `Deprecated`.
- An accepted record is not rewritten; only its status line changes, and the target of a link when the linked text moves.
- When a decision turns out wrong or changes, a new ADR restates the whole decision, so that it can be read alone. The old record's status becomes `Superseded by ADR NNNN`, and its body stays as it was.
- Specifications and other documents link only to records in force, and describe current behavior without its history.

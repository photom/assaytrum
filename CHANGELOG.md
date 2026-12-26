# Changelog

The changes in each release of the `assaytrum` crate. While the version is below 1.0.0, a release that breaks the API outside `unstable-dkim2` raises the minor version ([STB-001](docs/reference/design/crates.md#public-interface)).

## 0.1.2

- `Limits.key_record_count` no longer counts key records whose `v=` isn't `DKIM1`. A signature that got `permfail` because such records exceeded the limit can now verify.
- An SPF explanation with a control character other than a tab is left out, so a caller can put `SpfResult::explanation` into an SMTP reply as it is.
- SPF checks the domain of a MAIL FROM whose local part doesn't parse, such as `<a..b@void.test>` or `<@void.test>`. The result was `none` before.
- `Snapshot::from_trace` reads the trace of a check whose SPF record names a target that ends in a dot, such as `a:mail.void.test.`, and of one that got a TXT record with no strings. It gave `document.trace_invalid` before.
- The trace has a new caution, `dkim2.caution.field_order`, for Message-Instance or DKIM2-Signature fields that don't stand in descending order from the top of the header section. The result of the check stays the same.
- With `unstable-dkim2`, the caution about a bare CR or LF in the header section cites draft-ietf-dkim-dkim2-spec-12 §17 when a signing makes DKIM2 signatures. It cited only the rule for DKIM signing before.
- The trace format is version 1.1. It adds the reason `control_character` to `spf.explanation`, the parameters `rule` and `offset` to `spf.mail_from`, and the step `dkim2.caution.field_order`. A reader of version 1.0 can read it.
- The API reference links to the design documents, which state the requirements. The link in 0.1.1 is dead.

## 0.1.1

The code is the same as in 0.1.0.

- The links in the README work on crates.io.
- The package holds the text of the MIT license.
- The README no longer says that there is no release, and the API reference no longer says that some items aren't implemented.

## 0.1.0

The first release. Its API differs from that of the pre-release 0.0.1-alpha.0.

- SPF verification (RFC 7208)
- DKIM verification and signing (RFC 6376, RFC 8301, RFC 8463 and RFC 8616)
- DMARC evaluation (RFC 9989, or RFC 7489 when the caller asks for it)
- Generating and parsing Authentication-Results header fields (RFC 8601)
- A trace of every check and signing, in version 1.0 of the trace format, with an English text for each step
- Snapshots of the DNS answers of a check, to run the check again without a network
- Signing with keys in memory, or with a signer that the caller supplies
- With the feature `unstable-dkim2`: DKIM2 verification and signing, as in draft-ietf-dkim-dkim2-spec-12, draft-ietf-dkim-dkim2-dns-04 and draft-gondwana-dkim2-authres-03. Any release can change it.

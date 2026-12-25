# Security policy

## Contents

- [Reporting a vulnerability](#reporting-a-vulnerability)
- [What counts as a vulnerability](#what-counts-as-a-vulnerability)
- [Supported versions](#supported-versions)

## Reporting a vulnerability

Report vulnerabilities privately through [GitHub's private vulnerability reporting](https://github.com/photom/assaytrum/security/advisories/new). Do not open a public issue, pull request, or discussion for them.

Include the assaytrum version or commit, the check involved (SPF, DKIM, DKIM2, DMARC, or the trace), and the smallest input that shows the problem: the message, the DNS records, the verification time, and the options. Replace real addresses and domains with names under `void.test`, and never send a private key that is in use.

## What counts as a vulnerability

assaytrum reads messages and DNS answers from strangers, so these are vulnerabilities:
- an input that makes assaytrum panic, loop without end, or use memory beyond its configured limits
- a result of `pass` that the specification does not allow, such as a DKIM signature accepted over changed content
- private key material in a trace, an error, a log, `Debug` output, a DNS snapshot, or a saved demo case
- a copy of a private key that assaytrum itself made and leaves in memory after it drops the key
- a value of an Ed25519, P-384 or ML-DSA-44 key that stays on the stack after the memory signer has added the key or signed with it. What `rsa` leaves of an RSA key is a [known limit](docs/reference/design/threat-model.md#risks-left-to-the-caller)
- a timing difference in signing that leaks information about a private key
- a message or a pasted private key that the demo sends out of the browser, other than the DNS-over-HTTPS queries it names
- a value from a message or a DNS record that runs as script or markup in the demo

A result that differs from the specification in the other direction, such as a valid signature reported as `fail`, is a bug. Report it as an issue.

## Supported versions

A fix goes to the `main` branch and into a new release. While the version is below 1.0.0, only the newest release gets fixes.

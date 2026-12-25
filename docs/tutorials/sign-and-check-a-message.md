# Sign a message and check it

In this tutorial, you sign an email message with DKIM and check it with SPF, DKIM and DMARC. Then you change one word of the message, and find in the trace the step that fails. The two programs that you write send no mail and ask no DNS server.

## Contents

- [Before you start](#before-you-start)
- [Create the project](#create-the-project)
- [Sign the message](#sign-the-message)
- [Check the message](#check-the-message)
- [Change the message](#change-the-message)
- [What to read next](#what-to-read-next)

## Before you start

You need Git and Rust 1.88 or later. `cargo --version` prints the version you have.

## Create the project

assaytrum has no release on crates.io yet, so Cargo takes it from the repository:

```sh
cargo new first-check
cd first-check
cargo add assaytrum --git https://github.com/photom/assaytrum
mkdir src/bin
```

## Sign the message

Save this program as `src/bin/sign.rs`:

```rust
//! Signs a message with DKIM and writes it to the file `message.eml`.

use std::error::Error;

use assaytrum::{
    DkimSigning, MemorySigner, Signing, SigningOptions, SigningOutcome, VerificationTime,
};

/// The example key of RFC 8463 Appendix A.1. Everyone knows it, so sign no real mail with it.
const KEY: [u8; 32] = [
    0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfd, 0x5a, 0x60, 0xba, 0x84, 0x4a, 0xf4, 0x92, 0xec, 0x2c, 0xc4,
    0x44, 0x49, 0xc5, 0x69, 0x7b, 0x32, 0x69, 0x19, 0x70, 0x3b, 0xac, 0x03, 0x1c, 0xae, 0x7f, 0x60,
];

/// The message to sign.
const MESSAGE: &str = "From: Alice <alice@void.test>\r\n\
                       To: Bob <bob@next.test>\r\n\
                       Subject: Lunch\r\n\
                       \r\n\
                       See you at noon.\r\n";

/// Signs the message, and gives it with the DKIM-Signature field at the top.
pub fn sign() -> Result<String, Box<dyn Error>> {
    let mut signer = MemorySigner::new();
    let key = signer.add_ed25519_key(&KEY)?;

    let time = VerificationTime::from_unix_seconds(1_800_000_000)?;
    let mut options = SigningOptions::new(time);
    options.dkim = vec![DkimSigning::new("void.test".into(), b"lunch".into(), key)];

    let mut signing = Signing::new(options)?;
    signing.whole_message(MESSAGE.as_bytes())?;
    for request in signing.take_requests() {
        let signature = signer.sign_now(&request, None);
        signing.answer(request.id, signature)?;
    }

    let mut signed = String::new();
    match signing.take_results()?.dkim {
        Some(SigningOutcome::Written(fields)) => {
            for field in fields {
                let value = str::from_utf8(field.value())?;
                signed.push_str(&format!("{}:{value}\r\n", field.name()));
            }
        }
        Some(SigningOutcome::Stopped(error)) => return Err(error.into()),
        None => return Err("the options ask for no DKIM signature".into()),
    }
    signed.push_str(MESSAGE);
    Ok(signed)
}

fn main() -> Result<(), Box<dyn Error>> {
    let signed = sign()?;
    print!("{signed}");
    std::fs::write("message.eml", signed)?;
    Ok(())
}
```

Run it:

```sh
cargo run --bin sign
```

It prints the signed message:

```text
DKIM-Signature: v=1; a=ed25519-sha256; c=relaxed/relaxed; d=void.test;
	s=lunch; t=1800000000; h=from:from:reply-to:subject:subject:to:to:cc;
	bh=TjKZT04mnAOMz6zeirMp9SIBYuN0X0AfX3RUOWqXMOU=; b=4KcSGFV46QfSH7ymLELRztPklz
	62/DIwlJv7cZ4DYEsseUfT6E3bZX37dn0rUvBgrHnUW+0WUmKtZX7D0hqHDA==
From: Alice <alice@void.test>
To: Bob <bob@next.test>
Subject: Lunch

See you at noon.
```

The DKIM-Signature field at the top is new. Its `d=` tag names the domain that signs, `void.test`, and `b=` holds the signature. The program also wrote the message to the file `message.eml`.

## Check the message

Save this program as `src/bin/check.rs`:

```rust
//! Checks the message in the file `message.eml` with SPF, DKIM and DMARC.

use std::error::Error;
use std::io::Write;

use assaytrum::{
    Check, CheckOptions, DocumentLimits, Envelope, Event, EventKind, Kind, Level, PastedRecords,
    Request, SnapshotResolver, VerificationTime, io, sort_trace,
};

/// The DNS records of `void.test`.
const RECORDS: &str = r#"
void.test.                   TXT  "v=spf1 ip4:192.0.2.1 -all"
lunch._domainkey.void.test.  TXT  "k=ed25519; p=11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo="
_dmarc.void.test.            TXT  "v=DMARC1; p=reject"
"#;

/// Checks `message` as if the server 192.0.2.1 sent it, and writes the results and the trace to
/// `out`.
pub fn check(message: &[u8], out: &mut impl Write) -> Result<(), Box<dyn Error>> {
    let time = VerificationTime::from_unix_seconds(1_800_000_060)?;
    let mut options = CheckOptions::new(vec![Kind::SpfMailFrom, Kind::Dkim, Kind::Dmarc], time);
    options.trace_level = Level::Full;

    let mut envelope = Envelope::default();
    envelope.client_ip = Some("192.0.2.1".parse()?);
    envelope.helo = Some(b"mail.void.test".into());
    envelope.mail_from = Some(b"<alice@void.test>".into());

    let mut check = Check::new(options)?;
    check.envelope(envelope)?;
    check.whole_message(message)?;
    answer(&mut check)?;

    let results = check.take_results()?;
    if let Some(spf) = results.spf_mail_from {
        writeln!(out, "SPF: {:?}", spf.outcome)?;
    }
    if let Some(dkim) = results.dkim {
        for signature in dkim.signatures {
            writeln!(out, "DKIM: {:?}", signature.outcome)?;
        }
    }
    if let Some(dmarc) = results.dmarc {
        writeln!(out, "DMARC: {:?}", dmarc.outcome)?;
    }
    write_trace(&mut check, out)
}

/// Answers the DNS questions of `check` from [`RECORDS`] until it has no more.
fn answer(check: &mut Check) -> Result<(), Box<dyn Error>> {
    let records = PastedRecords::parse(RECORDS, &DocumentLimits::default())?;
    let resolver = SnapshotResolver::new(records);
    loop {
        let requests = check.take_requests();
        if requests.is_empty() {
            return Ok(());
        }
        for request in requests {
            if let Request::Question(question) = request {
                check.answer(question.id, resolver.answer(&question))?;
            }
        }
    }
}

/// Writes the steps of `check` to `out` as a tree of three levels, with each hint.
fn write_trace(check: &mut Check, out: &mut impl Write) -> Result<(), Box<dyn Error>> {
    let mut trace = Vec::new();
    io::write_trace(check, &mut trace, &mut [0; 4096])?;
    let limits = DocumentLimits::default();
    let sorted = String::from_utf8(sort_trace(&trace, &limits)?)?;
    for line in sorted.lines() {
        let event = Event::parse(line.as_bytes(), &limits)?;
        let depth = event.position.path.len();
        if depth <= 3 || event.kind == EventKind::Hint {
            write!(out, "{:width$}{}", "", event.code, width = 2 * depth)?;
            if let Some(outcome) = event.outcome {
                write!(out, ": {outcome}")?;
            }
            writeln!(out)?;
        }
    }
    Ok(())
}

fn main() -> Result<(), Box<dyn Error>> {
    let message = std::fs::read("message.eml")?;
    check(&message, &mut std::io::stdout())
}
```

Run it in the same directory:

```sh
cargo run --bin check
```

It prints the three results, then the trace:

```text
SPF: Pass
DKIM: Success
DMARC: Pass
trace
  spf.mail_from: pass
    spf.check_host: pass
      dns.txt: records
      spf.records: one
      spf.parse: parsed
      spf.term: match
  dkim.verify: checked
    dkim.signature: success
      dkim.tags: parsed
      dkim.fields: passed
      dkim.timestamp: passed
      dkim.key: found
      dkim.header_hash
      dkim.body_hash: match
      dkim.verification: verified
  dmarc
    dmarc.author: one
      dmarc.mailbox: lookup_form
    dmarc.result: pass
      dmarc.discovery: found
      dmarc.record
      dmarc.alignment: aligned_pass
      dmarc.policy: applied
  header.section: split
```

Each line of the trace is one step of the check, with its outcome. In the step `dkim.verification: verified`, assaytrum verified the signature with the key in `RECORDS`.

## Change the message

Open `message.eml` in an editor, change `noon` to `one`, and save the file. The lines of an email message end in CRLF, so keep the line endings as they are. Run the check again:

```sh
cargo run --bin check
```

DKIM fails now:

```text
SPF: Pass
DKIM: Permfail
DMARC: Pass
```

Look for the reason in the DKIM part of the trace:

```text
  dkim.verify: checked
    dkim.signature: permfail
      dkim.tags: parsed
      dkim.fields: passed
      dkim.timestamp: passed
      dkim.key: found
      dkim.header_hash
      dkim.body_hash: mismatch
        dkim.hint.body_changed
```

The steps down to `dkim.header_hash` are the same as before. At `dkim.body_hash`, the hash of the body is no longer the one that the signature holds in `bh=`. The hint below it names the likely cause: someone changed the body after the signing.

DMARC still passes, because SPF passes for the domain in the From field.

## What to read next

- [Trace codes](../reference/trace-codes.md): what each step of the trace means
- [API reference](https://photom.github.io/assaytrum/api/assaytrum/): the types and methods in the two programs, such as [`Signing`](https://photom.github.io/assaytrum/api/assaytrum/struct.Signing.html) and [`Check`](https://photom.github.io/assaytrum/api/assaytrum/struct.Check.html)
- [Handle DMARC threats](../how-to/handle-dmarc-threats.md), [Handle DMARC temporary errors](../how-to/handle-dmarc-temporary-errors.md) and [Handle DMARC test modes](../how-to/handle-dmarc-test-modes.md): what to do with a DMARC result

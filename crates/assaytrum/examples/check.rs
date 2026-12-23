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

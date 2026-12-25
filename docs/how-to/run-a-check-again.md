# Run a check again from its trace

Use this guide to find out what another DNS record would have done for a message that you checked before, or to compare two versions of assaytrum on the same mail. The trace of a check at the full level holds each DNS answer that the results rest on. With these answers you can run the check again, even after the domain has changed its records.

## Contents

- [Keep the inputs](#keep-the-inputs)
- [Run the check again](#run-the-check-again)
- [Compare the traces](#compare-the-traces)
- [Change a record](#change-a-record)
- [Related](#related)

## Keep the inputs

The trace holds only parts of the message, the envelope and the options, so keep all three with it:

| Keep | Note |
|---|---|
| The message | Each octet as your check got it. A changed line end can break a DKIM signature |
| The envelope | The client IP address, the HELO name, MAIL FROM and the RCPT TO paths |
| The options | The time of the check, its kinds, whether it compares times, the DMARC mode, the limits and the results of earlier checks. Store the values that your program sets. A [demo case](../reference/trace-format.md#demo-cases) holds the message, the envelope and these options too, except the limits and the results of earlier checks |
| The trace | The whole trace, at `Level::Full` |

```rust
use std::collections::BTreeSet;
use std::error::Error;
use std::fmt::Write;

use assaytrum::{
    Check, CheckOptions, CheckResults, DocumentLimits, Envelope, Event, Request, Snapshot,
    SnapshotResolver, io, sort_trace,
};

/// What you keep of a check.
pub struct Kept {
    /// The message, as the check got it.
    pub message: Vec<u8>,
    /// The envelope.
    pub envelope: Envelope,
    /// The options, with the trace level `Full`.
    pub options: CheckOptions,
    /// The whole trace.
    pub trace: Vec<u8>,
}
```

The message, the envelope and the trace hold personal data, such as addresses. Decide how long you keep them and who may read them.

## Run the check again

A `Snapshot` holds DNS answers, and a `SnapshotResolver` answers the questions of a check from it. This function takes the snapshot as a parameter, so you can change a record later.

```rust
/// Runs the check of `kept` again with the answers in `snapshot`, and gives its results and its
/// trace.
pub fn replay(kept: &Kept, snapshot: Snapshot) -> Result<(CheckResults, Vec<u8>), Box<dyn Error>> {
    let resolver = SnapshotResolver::new(snapshot);
    let mut check = Check::new(kept.options.clone())?;
    check.envelope(kept.envelope.clone())?;
    check.whole_message(&kept.message)?;
    loop {
        let requests = check.take_requests();
        if requests.is_empty() {
            break;
        }
        for request in requests {
            match request {
                Request::Question(question) => {
                    check.answer(question.id, resolver.answer(&question))?;
                }
                Request::Suffix(question) => {
                    check.answer_suffix(question.id, resolver.answer_suffix(&question))?;
                }
                other => return Err(format!("unknown request: {other:?}").into()),
            }
        }
    }
    let results = check.take_results()?;
    let mut trace = Vec::new();
    io::write_trace(&mut check, &mut trace, &mut [0; 4096])?;
    Ok((results, trace))
}
```

Two things may differ for your check:

- Pass the message with the same calls as the first time. The step `header.section` records whether it came from `whole_message`, `header_section` or `header_field`. You can cut the body into other chunks, because the trace doesn't depend on them.
- Leave out `whole_message` when the check has only SPF kinds. Such a check ends with the envelope and refuses a message.

## Compare the traces

The order of the steps in a trace depends on when the answers arrive. `sort_trace` puts them in the order of their positions, so that you can compare two traces line by line:

```rust
/// The steps of the trace `new` that the trace `old` doesn't have, one on each line.
pub fn changed_steps(old: &[u8], new: &[u8]) -> Result<String, Box<dyn Error>> {
    let limits = DocumentLimits::default();
    let old = String::from_utf8(sort_trace(old, &limits)?)?;
    let new = String::from_utf8(sort_trace(new, &limits)?)?;
    let known: BTreeSet<&str> = old.lines().collect();
    let mut changed = String::new();
    for step in new.lines() {
        if !known.contains(step) {
            let event = Event::parse(step.as_bytes(), &limits)?;
            write!(changed, "{:?} {}", event.position.path, event.code)?;
            if let Some(outcome) = event.outcome {
                write!(changed, ": {outcome}")?;
            }
            writeln!(changed)?;
        }
    }
    Ok(changed)
}
```

Make a snapshot with `Snapshot::from_trace`, pass it to `replay`, and compare the new trace with the one you kept. The list is empty when the replay took the same steps. If it isn't, either the inputs or the calls differ from the first time, or another version of assaytrum wrote the first trace.

`Snapshot::from_trace` refuses a trace below the full level and a trace that was cut short, because some answers are missing there.

## Change a record

`Snapshot::to_bytes` gives the answers as one JSON text. You can edit it in a program, as here, or save it and edit the file.

In this example, the domain `void.test` publishes `v=spf1 ip4:192.0.2.1 -all` and `v=DMARC1; p=reject`. A message from 192.0.2.7 got `fail` for SPF and for DMARC. The function shows what happens when the SPF record allows the whole network:

```rust
/// The steps that change when the domain allows all of 192.0.2.0/24 in its SPF record.
pub fn with_the_new_record(kept: &Kept) -> Result<String, Box<dyn Error>> {
    let limits = DocumentLimits::default();
    let snapshot = Snapshot::from_trace(&kept.trace, &limits)?;
    let edited = String::from_utf8(snapshot.to_bytes())?.replace("192.0.2.1 ", "192.0.2.0/24 ");
    let (_, trace) = replay(kept, Snapshot::parse(edited.as_bytes(), &limits)?)?;
    changed_steps(&kept.trace, &trace)
}
```

It gives these steps, each with its position, its code and its outcome:

```text
[2] spf.mail_from: pass
[2, 1] spf.check_host: pass
[2, 1, 2] dns.txt: records
[2, 1, 3, 1] spf.record: selected
[2, 1, 5] spf.term: match
[5, 2] dmarc.result: pass
[5, 2, 3] dmarc.alignment: aligned_pass
[5, 2, 3, 2] dmarc.identifier: aligned
```

The domain's new record gives `pass` for SPF, and then for DMARC. The list doesn't name the steps that only the old trace has, such as the match of `-all`. To see them, swap the two arguments of `changed_steps`.

After a change, the check may ask a question that the snapshot doesn't hold, for example when you add an `include` to the record. The same can happen when you change an address: if the first mail server of an `mx` term no longer matches, the check needs the address of the second, and the [trace leaves that answer out](../reference/trace-format.md#what-a-trace-holds). The check then gets a temporary failure that says so. You can write all the records yourself instead, one on each line as in a zone file, and make the snapshot with `PastedRecords::parse`. Such a snapshot answers for the whole DNS: a record that you leave out doesn't exist.

## Related

- [Sign a message and check it](../tutorials/sign-and-check-a-message.md), the tutorial
- [Answer DNS questions with your DNS client](answer-dns-questions.md)
- [`Snapshot`](https://photom.github.io/assaytrum/api/assaytrum/struct.Snapshot.html), [`SnapshotResolver`](https://photom.github.io/assaytrum/api/assaytrum/struct.SnapshotResolver.html), [`PastedRecords`](https://photom.github.io/assaytrum/api/assaytrum/enum.PastedRecords.html) and [`sort_trace`](https://photom.github.io/assaytrum/api/assaytrum/fn.sort_trace.html) in the API reference
- [Trace format](../reference/trace-format.md) and [trace codes](../reference/trace-codes.md)

//! The code of the how-to guide "Run a check again from its trace".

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

/// The steps that change when the domain allows all of 192.0.2.0/24 in its SPF record.
pub fn with_the_new_record(kept: &Kept) -> Result<String, Box<dyn Error>> {
    let limits = DocumentLimits::default();
    let snapshot = Snapshot::from_trace(&kept.trace, &limits)?;
    let edited = String::from_utf8(snapshot.to_bytes())?.replace("192.0.2.1 ", "192.0.2.0/24 ");
    let (_, trace) = replay(kept, Snapshot::parse(edited.as_bytes(), &limits)?)?;
    changed_steps(&kept.trace, &trace)
}

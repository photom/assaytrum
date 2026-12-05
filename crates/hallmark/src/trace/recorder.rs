//! The recorder: it takes the steps that the deciding code records, and sends
//! or holds their events by the trace level, within `trace_size` (TRC-001,
//! TRC-004, TRC-005,
//! [ADR 0031](https://github.com/photom/hallmark/blob/main/docs/adr/0031-the-code-that-decides-writes-the-trace-as-events-with-tree-positions.md)).

#![cfg_attr(
    not(test),
    expect(dead_code, reason = "the SPF evaluation comes in a later change")
)]

use super::writer::{Step, write_event};
use super::{EventKind, Level, MAX_COUNT, Value, wide};

/// A trace code. Each code owner implements it on its own crate-private enum,
/// so a context records only its own codes and the kernel depends on no
/// context
/// ([ADR 0061](https://github.com/photom/hallmark/blob/main/docs/adr/0061-each-context-owns-its-trace-codes-and-the-english-renderer-sits-in-the-application-layer.md)).
pub(crate) trait Code {
    /// The code as the trace writes it, such as `spf.term`.
    fn text(&self) -> &'static str;
}

/// The codes of the `trace` area
/// ([Trace codes](https://github.com/photom/hallmark/blob/main/docs/reference/trace-codes.md#trace)).
pub(crate) enum TraceCode {
    /// `trace`: the root event of every trace.
    Root,
}

impl Code for TraceCode {
    fn text(&self) -> &'static str {
        match self {
            TraceCode::Root => "trace",
        }
    }
}

/// The trace of one check or one signing, from its first step to its root
/// event.
pub(crate) struct Recorder {
    level: Level,
    message_id: Option<String>,
    /// The octets that events other than the root may take: `trace_size`
    /// less the room for the largest root event.
    room: usize,
    /// The octets of the events written or held so far.
    used: usize,
    /// The events written at the full level.
    events: u64,
    /// An event didn't fit in `room`, so the recorder takes no more.
    cut_short: bool,
    finished: bool,
    /// The events held back at the summary level.
    held: Vec<Held>,
    /// The bytes ready for the caller, of which the first `read` are read.
    out: Vec<u8>,
    read: usize,
}

/// One event held back at the summary level. Held events order by position,
/// and no two share one (TRC-012).
#[derive(PartialEq, Eq, PartialOrd, Ord)]
struct Held {
    position: Vec<u64>,
    caution: bool,
    decided: bool,
    record: Vec<u8>,
}

impl Recorder {
    /// A recorder at `level`. The message ID is the caller's, checked by
    /// VAL-214. At the off level the recorder allocates nothing (TRC-004).
    /// `trace_size` covers the root event too: the recorder keeps room for the
    /// largest root event, which always goes out.
    pub(crate) fn new(level: Level, message_id: Option<&str>, trace_size: u32) -> Recorder {
        let mut recorder = Recorder {
            level,
            message_id: None,
            room: 0,
            used: 0,
            events: 0,
            cut_short: false,
            finished: false,
            held: Vec::new(),
            out: Vec::new(),
            read: 0,
        };
        if level == Level::Off {
            return recorder;
        }
        if let Some(id) = message_id {
            recorder.message_id = Some(id.to_owned());
        }
        let mut largest_root = Vec::new();
        let id = recorder.message_id.as_deref();
        write_root(Level::Summary, MAX_COUNT, false, id, &mut largest_root);
        let size = match usize::try_from(trace_size) {
            Ok(size) => size,
            Err(_) => usize::MAX,
        };
        recorder.room = size.saturating_sub(largest_root.len());
        recorder
    }

    /// Whether the recorder takes steps. A caller checks this before it builds
    /// a step, so the off level builds nothing (TRC-004).
    pub(crate) fn records(&self) -> bool {
        self.level != Level::Off && !self.cut_short && !self.finished
    }

    /// Takes one step. At the full level its event goes out now, and at the
    /// summary level the recorder holds it until [`Recorder::finish`]. When
    /// the event doesn't fit in `trace_size`, the trace stops there (TRC-005).
    pub(crate) fn record(&mut self, step: &Step<'_>) {
        if !self.records() {
            return;
        }
        let mut record = Vec::new();
        let target = if self.level == Level::Full {
            &mut self.out
        } else {
            &mut record
        };
        let start = target.len();
        write_event(step, self.message_id.as_deref(), target);
        let length = target.len() - start;
        if length > self.room - self.used {
            target.truncate(start);
            self.cut_short = true;
            return;
        }
        self.used += length;
        if self.level == Level::Full {
            self.events += 1;
            return;
        }
        self.held.push(Held {
            position: step.position.to_vec(),
            caution: step.kind == EventKind::Caution,
            decided: step.decided,
            record,
        });
    }

    /// Ends the trace with its root event. At the full level it goes out
    /// last. At the summary level it goes out first, then the held events on
    /// the decided path and every caution, in position order (TRC-004).
    pub(crate) fn finish(&mut self) {
        if self.finished {
            return;
        }
        self.finished = true;
        let id = self.message_id.as_deref();
        match self.level {
            Level::Off => {}
            Level::Full => write_root(Level::Full, self.events, self.cut_short, id, &mut self.out),
            Level::Summary => {
                let mut held = core::mem::take(&mut self.held);
                held.sort_unstable();
                let chosen = summary(&held);
                let events = wide(chosen.len());
                write_root(Level::Summary, events, self.cut_short, id, &mut self.out);
                for step in chosen {
                    self.out.extend_from_slice(&step.record);
                }
            }
        }
    }

    /// Copies the next bytes of the trace into `buffer`, and gives how many it
    /// copied (STR-002).
    pub(crate) fn read(&mut self, buffer: &mut [u8]) -> usize {
        let Some(pending) = self.out.get(self.read..) else {
            return 0;
        };
        let length = pending.len().min(buffer.len());
        if let (Some(target), Some(source)) = (buffer.get_mut(..length), pending.get(..length)) {
            target.copy_from_slice(source);
        }
        self.read += length;
        if self.read == self.out.len() {
            self.out.clear();
            self.read = 0;
        }
        length
    }

    /// Whether the recorder finished and every byte has been read.
    pub(crate) fn complete(&self) -> bool {
        self.finished && self.read == self.out.len()
    }
}

/// The held events that the summary sends, from `held` in position order:
/// each top step, each step that decided its parent's outcome when its parent
/// is on the path, and every caution, which goes out without its parent
/// (TRC-004).
fn summary(held: &[Held]) -> Vec<&Held> {
    let mut path: Vec<&[u64]> = Vec::new();
    let mut chosen = Vec::new();
    for step in held {
        let on_path = match step.position.split_last() {
            Some((_, [])) => true,
            Some((_, parent)) => step.decided && path.binary_search(&parent).is_ok(),
            None => false,
        };
        if on_path {
            // Steps come in position order, so the path stays sorted.
            path.push(&step.position);
        }
        if on_path || step.caution {
            chosen.push(step);
        }
    }
    chosen
}

/// Appends the root event: the level, the number of other events that went
/// out, and whether a size limit cut the trace short (Trace format, The root
/// event).
fn write_root(
    level: Level,
    events: u64,
    cut_short: bool,
    message_id: Option<&str>,
    out: &mut Vec<u8>,
) {
    let keyword = match level {
        Level::Full => "full",
        Level::Summary | Level::Off => "summary",
    };
    let params = [
        ("level", Value::Keyword(keyword.to_owned())),
        ("events", Value::Count(events)),
        ("cut_short", Value::Boolean(cut_short)),
    ];
    let root = Step {
        position: &[],
        kind: EventKind::Fact,
        code: &TraceCode::Root,
        outcome: None,
        params: &params,
        cite: &[],
        decided: false,
    };
    write_event(&root, message_id, out);
}

#[cfg(test)]
mod tests {
    use super::{Code, Recorder};
    use crate::trace::writer::{Step, write_event};
    use crate::trace::{EventKind, Level, Position, event_position, split_records};

    /// Codes for the tests, of two lengths.
    enum Test {
        Long,
        Short,
    }

    impl Code for Test {
        fn text(&self) -> &'static str {
            match self {
                Test::Long => "test.long_step",
                Test::Short => "test.s",
            }
        }
    }

    /// A step of `code` at `position`.
    fn step<'a>(position: &'a [u64], kind: EventKind, decided: bool, code: &'a Test) -> Step<'a> {
        Step {
            position,
            kind,
            code,
            outcome: None,
            params: &[],
            cite: &[],
            decided,
        }
    }

    /// Everything the recorder has ready.
    fn read_all(recorder: &mut Recorder) -> Vec<u8> {
        let mut buffer = [0_u8; 4096];
        let length = recorder.read(&mut buffer);
        buffer[..length].to_vec()
    }

    /// The positions of the records in `trace`, and the text of each record.
    fn records(trace: &[u8]) -> Vec<(Position, String)> {
        let mut found = Vec::new();
        for (offset, record) in split_records(trace).unwrap() {
            let position = event_position(record, offset, 16).unwrap();
            found.push((position, String::from_utf8(record.to_vec()).unwrap()));
        }
        found
    }

    /// The parameters of a root event.
    fn root(level: &str, events: u64, cut_short: bool) -> String {
        format!(r#""params":{{"level":"{level}","events":{events},"cut_short":{cut_short}}}"#)
    }

    /// TRC-004: the summary keeps each top step, each step that decided its
    /// parent when its parent is kept, and every caution (STEP-007).
    #[test]
    fn step_007_the_summary_follows_the_decided_path() {
        let mut recorder = Recorder::new(Level::Summary, None, 1 << 20);
        let code = Test::Long;
        let given: [(&[u64], EventKind, bool); 8] = [
            (&[3, 1, 2], EventKind::Fact, true),
            (&[3], EventKind::Fact, false),
            (&[3, 2, 1], EventKind::Fact, true),
            (&[3, 1], EventKind::Fact, true),
            (&[3, 2], EventKind::Fact, false),
            (&[3, 1, 1], EventKind::Fact, false),
            (&[3, 2, 2], EventKind::Caution, false),
            (&[3, 1, 3], EventKind::Hint, false),
        ];
        for (position, kind, decided) in given {
            assert!(recorder.records());
            recorder.record(&step(position, kind, decided, &code));
        }
        assert_eq!(read_all(&mut recorder), b"");
        recorder.finish();
        let found = records(&read_all(&mut recorder));
        assert!(recorder.complete());
        let mut positions = Vec::new();
        for (position, _) in &found {
            positions.push(position.path.as_slice());
        }
        let expected: [&[u64]; 5] = [&[], &[3], &[3, 1], &[3, 1, 2], &[3, 2, 2]];
        assert_eq!(positions, expected);
        assert!(found[0].1.contains(&root("summary", 4, false)));
    }

    /// TRC-004 and TRC-014: at the full level each event goes out when it is
    /// recorded, and the root event last. At the off level nothing does
    /// (STEP-008).
    #[test]
    fn step_008_the_full_and_off_levels() {
        let code = Test::Long;
        let mut whole = Vec::new();
        let mut recorder = Recorder::new(Level::Full, Some("4XyZ12"), 1 << 20);
        for position in [[1_u64, 2], [1, 1]] {
            recorder.record(&step(&position, EventKind::Fact, false, &code));
            let chunk = read_all(&mut recorder);
            let found = records(&chunk);
            assert_eq!(found.len(), 1);
            assert_eq!(found[0].0.path, position);
            whole.extend_from_slice(&chunk);
        }
        assert!(!recorder.complete());
        recorder.finish();
        // A buffer of one octet reads the root event one octet at a time.
        let mut last = Vec::new();
        let mut one = [0_u8; 1];
        while recorder.read(&mut one) == 1 {
            last.push(one[0]);
        }
        assert!(recorder.complete());
        let found = records(&last);
        assert_eq!(found.len(), 1);
        assert!(found[0].0.path.is_empty());
        assert!(found[0].1.contains(&root("full", 2, false)));
        whole.extend_from_slice(&last);
        for (_, text) in records(&whole) {
            assert!(text.contains(r#""msg":"4XyZ12""#), "{text}");
        }
        let mut off = Recorder::new(Level::Off, Some("4XyZ12"), 1 << 20);
        assert!(!off.records());
        off.record(&step(&[1], EventKind::Fact, false, &code));
        assert!(!off.complete());
        off.finish();
        assert_eq!(read_all(&mut off), b"");
        assert!(off.complete());
    }

    /// TRC-005: once an event doesn't fit, the recorder takes no more, and the
    /// root event says the trace was cut short. At the summary level the limit
    /// counts the events held back (STEP-009).
    #[test]
    fn step_009_the_size_limit_stops_the_trace() {
        let long = Test::Long;
        let short = Test::Short;
        let positions: [[u64; 2]; 3] = [[1, 1], [1, 2], [1, 3]];
        let mut first = Vec::new();
        let first_step = step(&positions[0], EventKind::Fact, false, &long);
        write_event(&first_step, None, &mut first);
        let mut largest_root = Vec::new();
        super::write_root(
            Level::Summary,
            super::MAX_COUNT,
            false,
            None,
            &mut largest_root,
        );
        let size = u32::try_from(largest_root.len() + 2 * first.len()).unwrap();
        for (level, keyword, events) in [(Level::Full, "full", 2), (Level::Summary, "summary", 0)] {
            let mut recorder = Recorder::new(level, None, size);
            for position in &positions {
                recorder.record(&step(position, EventKind::Fact, false, &long));
            }
            assert!(!recorder.records());
            recorder.record(&step(&[1, 4], EventKind::Fact, false, &short));
            recorder.finish();
            let found = records(&read_all(&mut recorder));
            assert_eq!(found.len(), events + 1, "{keyword}");
            // The root goes out last at the full level and first at the summary level.
            let root_at = if level == Level::Full { events } else { 0 };
            let (position, text) = &found[root_at];
            assert!(position.path.is_empty(), "{keyword}");
            assert!(text.contains(&root(keyword, events as u64, true)), "{text}");
        }
    }
}

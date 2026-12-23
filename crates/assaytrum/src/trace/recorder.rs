//! The recorder: it takes the steps that the deciding code records, and sends
//! or holds their events by the trace level, within `trace_size` (TRC-001,
//! TRC-004, TRC-005,
//! [ADR 0031](https://github.com/photom/assaytrum/blob/main/docs/adr/0031-the-code-that-decides-writes-the-trace-as-events-with-tree-positions.md)).

use super::codes::{CodeEntry, ParamType, Text};
use super::writer::{Step, write_event};
use super::{EventKind, Level, Value, wide};

/// The most octets of the message ID that a check or a signing takes, which
/// the root event carries (TRC-014, VAL-214, VAL-251).
pub(crate) const MESSAGE_ID_SIZE: usize = 256;

/// A trace code. Each code owner implements it on its own crate-private enum,
/// so a context records only its own codes and the kernel depends on no
/// context
/// ([ADR 0112](https://github.com/photom/assaytrum/blob/main/docs/adr/0112-each-context-owns-its-trace-codes-and-a-table-of-their-english-texts-and-the-english-renderer-sits-in-the-application-layer.md)).
pub(crate) trait Code {
    /// The code as the trace writes it, such as `spf.term`.
    fn text(&self) -> &'static str;
}

/// The codes of the `trace` area
/// ([Trace codes](https://github.com/photom/assaytrum/blob/main/docs/reference/trace-codes.md#trace)).
pub(crate) enum TraceCode {
    /// `trace`: the root event of every trace.
    Root,
}

/// The entries of the `trace` codes.
pub(crate) const TRACE_CODES: &[CodeEntry] = &[CodeEntry {
    code: "trace",
    params: &[
        ("level", ParamType::Keyword),
        ("events", ParamType::Count),
        ("cut_short", ParamType::Boolean),
    ],
}];

/// The English texts of the `trace` codes, in the order of the page.
#[rustfmt::skip]
pub(crate) const TRACE_TEXTS: &[Text] = &[
    Text("trace", &[], "Trace at the {level} level. Events: {events}."),
    Text("trace", &[("cut_short", "true")], " A size limit cut the trace short."),
];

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
    /// `trace_size`: the octets that the events other than the root may take.
    room: usize,
    /// The octets of the events written or held so far.
    used: usize,
    /// The events written at the full level.
    events: u64,
    /// An event didn't fit in `room`.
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
    /// VAL-214 or VAL-251. At the off level the recorder allocates nothing (TRC-004).
    /// `trace_size` counts the events other than the root event, which always
    /// goes out and which the message ID limit bounds.
    pub(crate) fn new(level: Level, message_id: Option<&str>, trace_size: u32) -> Recorder {
        let room = match usize::try_from(trace_size) {
            Ok(size) => size,
            Err(_) => usize::MAX,
        };
        let mut recorder = Recorder {
            level,
            message_id: None,
            room,
            used: 0,
            events: 0,
            cut_short: false,
            finished: false,
            held: Vec::new(),
            out: Vec::new(),
            read: 0,
        };
        if level != Level::Off
            && let Some(id) = message_id
        {
            recorder.message_id = Some(id.to_owned());
        }
        recorder
    }

    /// Whether the recorder takes steps. A caller checks this before it builds
    /// a step, so the off level builds nothing (TRC-004). The full level
    /// takes none once the trace is cut short.
    pub(crate) fn records(&self) -> bool {
        match self.level {
            Level::Off => false,
            Level::Summary => !self.finished,
            Level::Full => !self.finished && !self.cut_short,
        }
    }

    /// Takes one step. At the full level its event goes out now, and the trace
    /// stops at the first event that doesn't fit in `trace_size` (TRC-005).
    /// At the summary level the recorder holds it until [`Recorder::finish`].
    pub(crate) fn record(&mut self, step: &Step<'_>) {
        if !self.records() {
            return;
        }
        #[cfg(test)]
        super::page::check(step);
        if self.level == Level::Summary {
            self.hold(step);
            return;
        }
        let start = self.out.len();
        write_event(step, self.message_id.as_deref(), &mut self.out);
        let length = self.out.len() - start;
        if length > self.room - self.used {
            self.out.truncate(start);
            self.cut_short = true;
            return;
        }
        self.used += length;
        self.events += 1;
    }

    /// Holds a step at the summary level when the summary can send it: a top
    /// step, a step that decided its parent's outcome, or a caution. An event
    /// that doesn't fit in what is left of `trace_size` is dropped, and later
    /// ones that fit are still held, so the parents and top steps that finish
    /// last can still go out (TRC-005).
    fn hold(&mut self, step: &Step<'_>) {
        let caution = step.kind == EventKind::Caution;
        let top = step.position.len() == 1;
        if step.position.is_empty() || !(top || step.decided || caution) {
            return;
        }
        let mut record = Vec::new();
        write_event(step, self.message_id.as_deref(), &mut record);
        if record.len() > self.room - self.used {
            self.cut_short = true;
            return;
        }
        self.used += record.len();
        self.held.push(Held {
            position: step.position.to_vec(),
            caution,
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
    use crate::trace::{EventKind, Level, event_position, split_records};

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

    /// The paths of the positions of the records in `trace`, and the text of
    /// each record.
    fn records(trace: &[u8]) -> (Vec<Vec<u64>>, Vec<String>) {
        let (mut paths, mut texts) = (Vec::new(), Vec::new());
        for (offset, record) in split_records(trace).unwrap() {
            paths.push(event_position(record, offset, 16).unwrap().path);
            texts.push(String::from_utf8(record.to_vec()).unwrap());
        }
        (paths, texts)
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
        let (paths, texts) = records(&read_all(&mut recorder));
        assert!(recorder.complete());
        let expected: [&[u64]; 5] = [&[], &[3], &[3, 1], &[3, 1, 2], &[3, 2, 2]];
        assert_eq!(paths, expected);
        assert!(texts[0].contains(&root("summary", 4, false)));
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
            assert_eq!(records(&chunk).0, [position]);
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
        let (paths, texts) = records(&last);
        assert_eq!(paths, [Vec::<u64>::new()]);
        assert!(texts[0].contains(&root("full", 2, false)));
        whole.extend_from_slice(&last);
        for text in records(&whole).1 {
            assert!(text.contains(r#""msg":"4XyZ12""#), "{text}");
        }
        let mut off = Recorder::new(Level::Off, Some("4XyZ12"), 1 << 20);
        assert!(!off.records());
        for position in [[1_u64, 2], [1, 1]] {
            off.record(&step(&position, EventKind::Fact, false, &code));
        }
        assert!(!off.complete());
        off.finish();
        assert_eq!(read_all(&mut off), b"");
        assert!(off.complete());
    }

    /// TRC-005: at the full level the trace stops at the first event that
    /// doesn't fit. At the summary level that event is dropped and later ones
    /// that fit are held. The root event, outside the limit, says the trace
    /// was cut short either way (STEP-009).
    #[test]
    fn step_009_the_size_limit_cuts_the_trace_short() {
        let long = Test::Long;
        let short = Test::Short;
        let mut first = Vec::new();
        let first_step = step(&[1, 1], EventKind::Fact, true, &long);
        write_event(&first_step, None, &mut first);
        let mut top = Vec::new();
        write_event(&step(&[1], EventKind::Fact, false, &short), None, &mut top);
        let size = u32::try_from(2 * first.len() + top.len()).unwrap();
        let given: [(&[u64], bool, &Test); 5] = [
            (&[1, 1], true, &long),
            (&[1, 2], true, &long),
            (&[1, 3], true, &long),
            (&[1, 4], false, &long),
            (&[1], false, &short),
        ];
        let expected: [(Level, &str, &[&[u64]]); 2] = [
            (Level::Full, "full", &[&[1, 1], &[1, 2], &[]]),
            (Level::Summary, "summary", &[&[], &[1], &[1, 1], &[1, 2]]),
        ];
        for (level, keyword, positions) in expected {
            let mut recorder = Recorder::new(level, None, size);
            for (position, decided, code) in given {
                recorder.record(&step(position, EventKind::Fact, decided, code));
            }
            recorder.finish();
            let (paths, texts) = records(&read_all(&mut recorder));
            assert_eq!(paths, positions, "{keyword}");
            // The root event goes out last at the full level, first at the summary level.
            let events = positions.len() - 1;
            let root_at = if level == Level::Full { events } else { 0 };
            assert!(texts[root_at].contains(&root(keyword, events as u64, true)));
        }
    }

    /// TRC-004: at the off level the recorder allocates nothing, whatever
    /// steps it takes, and however its trace is read (part of STEP-003).
    #[test]
    fn step_003_the_recorder_allocates_nothing_at_the_off_level() {
        let code = Test::Long;
        let before = assaytrum_test_alloc::allocations();
        let mut recorder = Recorder::new(Level::Off, Some("<a@void.test>"), 1 << 20);
        recorder.record(&step(&[1], EventKind::Fact, true, &code));
        recorder.record(&step(&[1, 1], EventKind::Caution, false, &code));
        recorder.finish();
        let mut buffer = [0_u8; 64];
        let written = recorder.read(&mut buffer);
        let made = assaytrum_test_alloc::allocations() - before;
        assert_eq!((written, made), (0, 0));
        // The counter sees what the full level allocates for the same step.
        let before = assaytrum_test_alloc::allocations();
        let mut full = Recorder::new(Level::Full, None, 1 << 20);
        full.record(&step(&[1], EventKind::Fact, true, &code));
        assert!(assaytrum_test_alloc::allocations() > before);
    }
}

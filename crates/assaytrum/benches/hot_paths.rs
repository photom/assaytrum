//! Benchmarks of the hot paths: body canonicalization and the header section splitter (TST-008,
//! ADR 0144).
//!
//! `cargo bench` measures each case with a small and a large input and prints the time per octet.
//! It fails when an octet of the large input takes much longer than one of the small input: the
//! work then grows faster than the input. Without `--bench`, as in `cargo test --benches`, the
//! program runs each case once and measures nothing.

#![forbid(clippy::disallowed_methods)]
#![expect(
    clippy::unwrap_used,
    reason = "a call that goes wrong stops the benchmark"
)]

use assaytrum::{
    Canonicalizer, CanonicalizerMode, Check, CheckOptions, Envelope, Kind, Level, Limits,
    VerificationTime,
};
use std::hint::black_box;
use std::process::ExitCode;
use std::time::{Duration, Instant};

/// The octets of the small input.
const SMALL: usize = 1 << 14;
/// The octets of the large input. The shortest lines of a header section, of three octets, stay
/// within the largest `header_field_count` at this size.
const LARGE: usize = 1 << 18;
/// How often each input runs. The fastest run counts, because other work on the machine can only
/// slow a run down.
const RUNS: usize = 51;
/// The time after which a case starts no further run. Only work that grows too fast needs it.
const BUDGET: Duration = Duration::from_secs(2);
/// How many times as long an octet of the large input may take. Work that grows with the square of
/// the input takes about 16 times as long.
const GROWTH: f64 = 4.0;

/// The code that a case runs.
#[derive(Debug, Clone, Copy)]
enum HotPath {
    /// `Canonicalizer`, with one of its modes.
    Body(CanonicalizerMode),
    /// `Check::header_section`, which splits the header section.
    HeaderSection,
}

/// A hot path with one kind of input.
struct Case {
    name: &'static str,
    path: HotPath,
    /// The octets that start the input.
    start: &'static str,
    /// The octets that fill the rest of it.
    repeat: &'static str,
}

/// An ordinary input for each hot path, and the inputs that make it count or skip the most.
const CASES: [Case; 9] = [
    Case {
        name: "simple body, text",
        path: HotPath::Body(CanonicalizerMode::Simple),
        start: "",
        repeat: "The quick brown fox jumps over the lazy dog, and then it runs away.\r\n",
    },
    Case {
        name: "simple body, empty lines",
        path: HotPath::Body(CanonicalizerMode::Simple),
        start: "",
        repeat: "\r\n",
    },
    Case {
        name: "relaxed body, text",
        path: HotPath::Body(CanonicalizerMode::Relaxed),
        start: "",
        repeat: "The quick brown fox jumps over the lazy dog, and then it runs away.\r\n",
    },
    Case {
        name: "relaxed body, empty lines",
        path: HotPath::Body(CanonicalizerMode::Relaxed),
        start: "",
        repeat: "\r\n",
    },
    Case {
        name: "relaxed body, one line of white space",
        path: HotPath::Body(CanonicalizerMode::Relaxed),
        start: "",
        repeat: " \t",
    },
    Case {
        name: "header section, fields",
        path: HotPath::HeaderSection,
        start: "",
        repeat: "X-Header: The quick brown fox jumps over the lazy dog.\r\n",
    },
    Case {
        name: "header section, shortest fields",
        path: HotPath::HeaderSection,
        start: "",
        repeat: "A:\r\n",
    },
    Case {
        name: "header section, one folded field",
        path: HotPath::HeaderSection,
        start: "A:\r\n",
        repeat: " b\r\n",
    },
    Case {
        name: "header section, malformed lines",
        path: HotPath::HeaderSection,
        start: "",
        repeat: "b\r\n",
    },
];

fn main() -> ExitCode {
    if !measures() {
        for case in &CASES {
            run(case.path, &input(case, SMALL));
        }
        return ExitCode::SUCCESS;
    }
    println!("nanoseconds per octet, fastest of up to {RUNS} runs");
    println!("{:<38} {:>8} {:>8}", "", "16 KiB", "256 KiB");
    let mut grows = false;
    for case in &CASES {
        let (small, large) = measure(case);
        let mut remark = "";
        if large > small * GROWTH {
            grows = true;
            remark = "  grows faster than the input";
        }
        println!("{:<38} {small:>8.3} {large:>8.3}{remark}", case.name);
    }
    if grows {
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

/// Whether `cargo bench` started the program. It passes `--bench`, and `cargo test` doesn't.
fn measures() -> bool {
    for argument in std::env::args() {
        if argument == "--bench" {
            return true;
        }
    }
    false
}

/// An input of about `size` octets for `case`.
fn input(case: &Case, size: usize) -> Vec<u8> {
    let mut input = case.start.as_bytes().to_vec();
    input.extend_from_slice(case.repeat.repeat(size / case.repeat.len()).as_bytes());
    input
}

/// The nanoseconds that the fastest run of `case` takes for an octet of the small input and of the
/// large one. The inputs take turns, so both meet the same load on the machine.
fn measure(case: &Case) -> (f64, f64) {
    let small = input(case, SMALL);
    let large = input(case, LARGE);
    let mut fastest_small = Duration::MAX;
    let mut fastest_large = Duration::MAX;
    let start = Instant::now();
    for _ in 0..RUNS {
        fastest_small = fastest_small.min(time(case.path, &small));
        fastest_large = fastest_large.min(time(case.path, &large));
        if start.elapsed() > BUDGET {
            break;
        }
    }
    (
        per_octet(fastest_small, &small),
        per_octet(fastest_large, &large),
    )
}

/// The time that one run takes.
fn time(path: HotPath, input: &[u8]) -> Duration {
    let start = Instant::now();
    run(path, black_box(input));
    start.elapsed()
}

/// The nanoseconds of `time` for each octet of `input`.
fn per_octet(time: Duration, input: &[u8]) -> f64 {
    time.as_secs_f64() * 1e9 / input.len() as f64
}

/// Runs the code of `path` once.
fn run(path: HotPath, input: &[u8]) {
    match path {
        HotPath::Body(mode) => canonicalize(mode, input),
        HotPath::HeaderSection => split(input),
    }
}

/// Canonicalizes `body` into a buffer that each call uses again.
fn canonicalize(mode: CanonicalizerMode, body: &[u8]) {
    let mut canonicalizer = Canonicalizer::new(mode, None, None, &Limits::default()).unwrap();
    let mut output = [0_u8; 4096];
    let mut rest = body;
    while !rest.is_empty() {
        let progress = canonicalizer.canonicalize(rest, &mut output).unwrap();
        black_box(&output);
        rest = rest.get(progress.read..).unwrap();
    }
    loop {
        let finish = canonicalizer.finish(&mut output).unwrap();
        black_box(&output);
        if finish.complete {
            break;
        }
    }
}

/// Gives `section` to a check for DKIM. It holds no DKIM-Signature field, so the check copies the
/// header section, splits it and looks at each field name.
fn split(section: &[u8]) {
    let time = VerificationTime::from_unix_seconds(0).unwrap();
    let mut options = CheckOptions::new(vec![Kind::Dkim], time);
    // A trace step for each malformed line would take longer than the split.
    options.trace_level = Level::Off;
    // Room for the shortest fields, and for one field that fills the header section.
    options.limits.header_field_count = 100_000;
    options.limits.header_field_size = 16_777_216;
    options.limits.header_section_size = 16_777_216;
    let mut check = Check::new(options).unwrap();
    check.envelope(Envelope::default()).unwrap();
    check.header_section(section).unwrap();
    black_box(&check);
}

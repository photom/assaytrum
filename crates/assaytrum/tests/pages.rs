//! The pages in `docs/` that hold programs: each shows the code that a test runs here, and what it
//! prints.

#![forbid(clippy::disallowed_methods)]
#![expect(
    clippy::unwrap_used,
    reason = "a step that goes wrong in a helper fails the test"
)]

#[expect(dead_code, reason = "the test calls what `main` calls")]
#[path = "../examples/check.rs"]
mod check;
#[expect(dead_code, reason = "the test calls what `main` calls")]
#[path = "../examples/sign.rs"]
mod sign;

/// The code blocks of `page` that start with a fence of `language`.
fn blocks(page: &str, language: &str) -> Vec<String> {
    let fence = format!("```{language}");
    let mut blocks = Vec::new();
    let mut open = None;
    for line in page.lines() {
        open = match open {
            None if line == fence => Some(String::new()),
            None => None,
            Some(block) if line == "```" => {
                blocks.push(block);
                None
            }
            Some(block) => Some(block + line + "\n"),
        };
    }
    blocks
}

/// What the program `check` prints for `message`.
fn checked(message: &str) -> String {
    let mut out = Vec::new();
    check::check(message.as_bytes(), &mut out).unwrap();
    String::from_utf8(out).unwrap()
}

/// CHK-001, DKS-005, TRC-002: the programs of the tutorial are those of `examples/`, and they print
/// what the page shows.
#[test]
fn run_040_the_tutorial_shows_its_programs_and_their_output() {
    let page = include_str!("../../../docs/tutorials/sign-and-check-a-message.md");
    let programs = [
        include_str!("../examples/sign.rs"),
        include_str!("../examples/check.rs"),
    ];
    assert_eq!(blocks(page, "rust"), programs);
    let signed = sign::sign().unwrap();
    let output = blocks(page, "text");
    let [message, passes, fails, reason] = output.as_slice() else {
        panic!("{output:?}");
    };
    assert_eq!(*message, signed.replace("\r\n", "\n"));
    assert_eq!(*passes, checked(&signed));
    let changed = signed.replace("noon", "one");
    assert_ne!(changed, signed);
    let changed = checked(&changed);
    assert!(changed.starts_with(fails), "{changed}");
    assert!(changed.contains(reason), "{changed}");
}

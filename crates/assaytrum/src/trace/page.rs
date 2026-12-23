//! The page
//! [Trace codes](https://github.com/photom/assaytrum/blob/main/docs/reference/trace-codes.md), for
//! the unit tests: `event` compares the table of each area with it (STEP-059), and the recorder
//! compares each step (STEP-263).

use super::codes::{CodeEntry, ParamType, Text};
use super::writer::Step;
use super::{EventKind, Value};
use crate::json;
use std::sync::OnceLock;

/// The start of each type on the page, a longer one before a shorter one that starts it.
const TYPES: [(&str, ParamType); 15] = [
    (
        "list of lists of data",
        ParamType::List(&ParamType::List(&ParamType::Data)),
    ),
    ("list of data", ParamType::List(&ParamType::Data)),
    ("list of counts", ParamType::List(&ParamType::Count)),
    ("list of keywords", ParamType::List(&ParamType::Keyword)),
    ("list of addresses", ParamType::List(&ParamType::Address)),
    ("list of places", ParamType::List(&ParamType::Place)),
    ("count", ParamType::Count),
    ("number", ParamType::Number),
    ("keyword", ParamType::Keyword),
    ("boolean", ParamType::Boolean),
    ("position", ParamType::Position),
    ("hash", ParamType::Hash),
    ("address", ParamType::Address),
    ("place", ParamType::Place),
    ("data", ParamType::Data),
];

/// The entry of one code on the page.
#[derive(Default)]
struct PageEntry {
    code: String,
    /// The cell of its kind.
    kind: String,
    params: Vec<(String, ParamType)>,
    /// The cell of its outcomes, which is `none` for a code without them.
    outcomes: String,
    /// The cell of its English texts.
    english: String,
}

impl PageEntry {
    /// The type of the parameter `name`, or of the outcome for `outcome`, that a step of the code
    /// can have.
    fn type_of(&self, name: &str) -> Option<ParamType> {
        for (param, param_type) in &self.params {
            if param == name {
                return Some(*param_type);
            }
        }
        if name == "outcome" && self.outcomes != "none" {
            Some(ParamType::Keyword)
        } else {
            None
        }
    }
}

/// The entries of the page.
fn page() -> &'static [PageEntry] {
    static PAGE: OnceLock<Vec<PageEntry>> = OnceLock::new();
    if PAGE.get().is_none() {
        // Another test may have set the same entries since.
        let _ = PAGE.set(read_page());
    }
    PAGE.get().unwrap()
}

/// Reads the page: a table under a heading that names one code or several, with a row for each
/// field, and the tables of cautions, with a row for each code.
fn read_page() -> Vec<PageEntry> {
    let path = "/../../docs/reference/trace-codes.md";
    let path = format!("{}{path}", env!("CARGO_MANIFEST_DIR"));
    let text = std::fs::read_to_string(path).unwrap();
    let mut entries: Vec<PageEntry> = Vec::new();
    // The codes of the heading above the line have the last `named` entries.
    let mut named = 0;
    for line in text.lines() {
        let cells = cells(line);
        if line.starts_with('#') {
            named = 0;
            for (code, _) in quoted(line) {
                named += 1;
                entries.push(PageEntry {
                    code: code.to_owned(),
                    ..PageEntry::default()
                });
            }
        } else if let [code, _, params, _, english, _] = cells[..]
            && let [(code, "")] = quoted(code)[..]
        {
            entries.push(PageEntry {
                code: code.to_owned(),
                kind: "`caution`".to_owned(),
                params: params_of(params),
                outcomes: "none".to_owned(),
                english: english.to_owned(),
            });
        } else if let [field, values @ ..] = &cells[..] {
            let start = entries.len() - named;
            read_row(&mut entries[start..], field, values);
        }
    }
    entries
}

/// Reads the row of `field` into the entries of one table. The row has a value for each entry, or
/// one for all.
fn read_row(entries: &mut [PageEntry], field: &str, values: &[&str]) {
    let each = values.len() == entries.len();
    for (index, entry) in entries.iter_mut().enumerate() {
        let value = if each { values[index] } else { values[0] };
        match field {
            "Kind" => value.clone_into(&mut entry.kind),
            "Parameters" => entry.params = params_of(value),
            "Outcomes" => value.clone_into(&mut entry.outcomes),
            "English" => value.clone_into(&mut entry.english),
            _ => {}
        }
    }
}

/// The cells of a row, or none for another line.
fn cells(line: &str) -> Vec<&str> {
    let mut cells = Vec::new();
    if let Some(row) = line.strip_prefix('|')
        && let Some(row) = row.strip_suffix('|')
    {
        for cell in row.split('|') {
            cells.push(cell.trim());
        }
    }
    cells
}

/// Each word that `text` holds between backquotes, with the text after it.
fn quoted(text: &str) -> Vec<(&str, &str)> {
    let mut words = Vec::new();
    let mut rest = text;
    while let Some((_, after)) = rest.split_once('`')
        && let Some((word, after)) = after.split_once('`')
    {
        words.push((word, after));
        rest = after;
    }
    words
}

/// The parameters that a cell names: each name with a colon and a type after it, or after the
/// names that follow it, as in "`label` and `code_point`: counts".
fn params_of(cell: &str) -> Vec<(String, ParamType)> {
    let mut params = Vec::new();
    let mut names = Vec::new();
    for (word, after) in quoted(cell) {
        names.push(word);
        if after.starts_with(", `") || after.starts_with(" and `") {
            continue;
        }
        if let Some(param_type) = type_of(after) {
            for name in &names {
                params.push(((*name).to_owned(), param_type));
            }
        }
        names.clear();
    }
    params
}

/// The type that `text` names after a colon.
fn type_of(text: &str) -> Option<ParamType> {
    let text = text.strip_prefix(": ")?;
    for (start, param_type) in TYPES {
        if text.starts_with(start) {
            return Some(param_type);
        }
    }
    None
}

/// Checks a step against its entry on the page: the kind, the outcome, and each parameter with its
/// type, in the order of the page (STEP-263). The recorder's own tests use codes under `test.`.
pub(super) fn check(step: &Step<'_>) {
    let code = step.code.text();
    if code.starts_with("test.") {
        return;
    }
    let mut found = None;
    for entry in page() {
        if entry.code == code {
            found = Some(entry);
        }
    }
    let Some(entry) = found else {
        panic!("{code} isn't on the page");
    };
    let kind = match step.kind {
        EventKind::Fact => "`fact`",
        EventKind::Caution => "`caution`",
        EventKind::Hint => "`hint`",
    };
    assert_eq!(entry.kind, kind, "{code}");
    match step.outcome {
        None => assert_eq!(entry.outcomes, "none", "{code}"),
        Some(outcome) => {
            let quoted = format!("`{outcome}`");
            assert!(entry.outcomes.contains(&quoted), "{code}: {outcome}");
        }
    }
    let mut listed = entry.params.iter();
    for (name, value) in step.params {
        let param_type = loop {
            match listed.next() {
                Some((listed, param_type)) if listed == name => break param_type,
                Some(_) => {}
                None => panic!("{code}: {name}, or its place"),
            }
        };
        let mut text = Vec::new();
        value.write_json(&mut text);
        let read = param_type.read(&json::read(&text, 16).unwrap());
        assert_eq!(read.as_ref(), Some(value), "{code}: {name}");
    }
    // The parents that some tests put in place of the real ones have no parameters.
    if step.outcome.is_none() && step.params.is_empty() {
        return;
    }
    for (conditions, text) in texts_of(&entry.english) {
        if !text.starts_with(' ') && applies(step, &conditions, text) {
            return;
        }
    }
    panic!(
        "{code}: no English text for {:?} {:?}",
        step.outcome, step.params
    );
}

/// Whether `text` applies to `step`: the step meets `conditions` and has each name in the text.
fn applies(step: &Step<'_>, conditions: &[(&str, &str)], text: &str) -> bool {
    let mut names = Vec::new();
    let mut held = Vec::new();
    if let Some(outcome) = step.outcome {
        names.push("outcome");
        held.push(("outcome", outcome.to_owned()));
    }
    for (name, value) in step.params {
        names.push(name);
        if let Value::Keyword(keyword) = value {
            held.push((name, keyword.clone()));
        }
    }
    for (name, word) in conditions {
        if !held.contains(&(name, (*word).to_owned())) {
            return false;
        }
    }
    for part in text.split('{').skip(1) {
        let (name, _) = part.split_once('}').unwrap();
        if !names.contains(&name) {
            return false;
        }
    }
    true
}

/// Checks that `entries` holds the codes of `area` on the page, in the order of the page, each
/// with its parameters and their types (STEP-059).
pub(crate) fn check_table(area: &str, entries: &[CodeEntry]) {
    let mut entries = entries.iter();
    for entry in page() {
        if entry.code.split('.').next() == Some(area) {
            let listed = entries.next().unwrap();
            assert_eq!(listed.code, entry.code);
            let mut params = Vec::new();
            for (name, param_type) in listed.params {
                params.push(((*name).to_owned(), *param_type));
            }
            assert_eq!(params, entry.params, "{}", entry.code);
        }
    }
    assert!(entries.next().is_none(), "{area}");
}

/// Checks that `texts` holds the English texts of the codes of `area` on the page, in the order of
/// the page, with their conditions. Each name in a text is a parameter or `outcome`, and each name
/// in a condition is a keyword or a boolean (STEP-268).
pub(crate) fn check_texts(area: &str, texts: &[Text]) {
    let mut texts = texts.iter();
    for entry in page() {
        if entry.code.split('.').next() != Some(area) {
            continue;
        }
        for (conditions, on_page) in texts_of(&entry.english) {
            let Text(code, when, text) = texts.next().unwrap();
            assert_eq!((*code, *text), (entry.code.as_str(), on_page));
            assert_eq!(**when, conditions, "{code}: {text}");
            for part in text.split('{').skip(1) {
                let (name, _) = part.split_once('}').unwrap();
                assert!(entry.type_of(name).is_some(), "{code}: {name}");
            }
            for (name, _) in conditions {
                let of = entry.type_of(name);
                let words = matches!(of, Some(ParamType::Keyword | ParamType::Boolean));
                assert!(words, "{code}: {name}");
            }
        }
    }
    assert!(texts.next().is_none(), "{area}");
}

/// The texts of an English cell, each with the conditions after it, such as "when the outcome is
/// `split`" or "when `cut_short` is `true`".
fn texts_of(cell: &str) -> Vec<(Vec<(&str, &str)>, &str)> {
    let mut texts = Vec::new();
    let mut parts = cell.split('"').skip(1);
    while let (Some(text), Some(after)) = (parts.next(), parts.next()) {
        let mut conditions = Vec::new();
        for condition in after.split(" and ") {
            match quoted(condition)[..] {
                [(word, _)] => conditions.push(("outcome", word)),
                [(name, _), (word, _)] => conditions.push((name, word)),
                _ => {}
            }
        }
        texts.push((conditions, text));
    }
    texts
}

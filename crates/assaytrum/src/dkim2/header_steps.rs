//! The trace steps of the DKIM2 header hash of one version (draft-12 §6.2, HCN-009): a
//! `dkim2.taken_field` for each field it took, a `dkim2.left_out_line` for each line it left out,
//! with `dkim2.caution.not_a_field` under a line that isn't a header field (HCN-006).

use super::codes::{Dkim2Code, FROM_SENDER, data, keyword, sender_data, step};
use super::hashes::Computed;
use super::header_hash::{LeftOut, Rule};
use super::header_sets::{Field, HeaderSet, write};
use crate::header::section::{HeaderLine, LineKind};
use crate::header::steps::Lines;
use crate::trace::recorder::Recorder;
use crate::trace::writer::Step;
use crate::{EventKind, Parties, Value};

/// The child of `dkim2.instance` or `dkim2.sign.instance` that `dkim2.header_hash` is.
const HEADER_HASH: u64 = 1;

/// `dkim2.caution.not_a_field`, child 1 of `dkim2.left_out_line`.
const NOT_A_FIELD: u64 = 1;

/// The cite of `dkim2.header_hash`, and of the fields and lines that §6.2 takes or leaves out.
const HASH_CITES: [&str; 1] = ["draft-ietf-dkim-dkim2-spec-12 §6.2"];

/// The cites of a field that a header recipe gave.
const RECIPE_CITES: [&str; 2] = [
    "draft-ietf-dkim-dkim2-spec-12 §6.2",
    "draft-ietf-dkim-dkim2-spec-12 §5.1",
];

/// The cite of a field that draft-12 §4.1 lists as not signed.
const UNSIGNED_CITES: [&str; 1] = ["draft-ietf-dkim-dkim2-spec-12 §4.1"];

/// The cite of a field of the header section that header recipes replaced or removed.
const REPLACED_CITES: [&str; 1] = ["draft-ietf-dkim-dkim2-spec-12 §5.1"];

/// Why a version's header hash input has no field of a line of the header section.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Exclusion {
    /// A rule of the hash leaves the line out (draft-12 §4.1, §6.2, HCN-006).
    Rule(Rule),
    /// Header recipes replaced or removed the field, in an earlier version (draft-12 §5.1).
    Recipe,
}

/// The cites of `dkim2.caution.not_a_field`.
const NOT_A_FIELD_CITES: [&str; 2] = [
    "draft-ietf-dkim-dkim2-spec-12 §2.7",
    "draft-ietf-dkim-dkim2-spec-12 §6.2",
];

/// Records the header hash of a version at child 1 of the step of its instance, `instance`, which
/// `decided` puts on the decided path or not: `set`, the version's fields, read from the current
/// header section `input` split into `lines`, and the header digests of `computed`. `given` names who
/// gave the values of its header recipes: the sender, or the signing caller for a revision (ADR
/// 0118). The children are never on the path, apart from the cautions, which the summary keeps
/// anyway.
pub(crate) fn record_header_hash(
    recorder: &mut Recorder,
    (instance, decided): (&[u64], bool),
    (input, lines): (&[u8], &[HeaderLine]),
    (set, given): (&HeaderSet<'_>, Parties),
    computed: &Computed,
) {
    if !recorder.records() {
        return;
    }
    let header_hash = [instance, &[HEADER_HASH]].concat();
    let fields = set.taken();
    let raw = Lines::of(input);
    let section = (input, lines, &raw);
    let taken = record_taken(recorder, &header_hash, section, (&fields, given));
    let Some(taken) = taken else {
        return;
    };
    let place = (header_hash.as_slice(), taken);
    record_left_out_lines(recorder, place, section, (set.left_out(), &fields));
    let sha256 = Value::Hash(computed.sha256.as_bytes().to_vec());
    let sha512 = Value::Hash(computed.sha512.as_bytes().to_vec());
    let params = [("sha256", sha256), ("sha512", sha512)];
    let (code, cites) = (&Dkim2Code::HeaderHash, &HASH_CITES);
    recorder.record(&step(&header_hash, code, None, &params, cites, decided));
}

/// Records a `dkim2.taken_field` under `header_hash` for each of `fields`, and gives their count,
/// or `None` when a field doesn't write from the header section `input` split into `lines`, whose
/// raw lines are `raw`. The values of the header recipes come from `given`.
fn record_taken(
    recorder: &mut Recorder,
    header_hash: &[u64],
    (input, lines, raw): (&[u8], &[HeaderLine], &Lines),
    (fields, given): (&[Field<'_>], Parties),
) -> Option<u64> {
    let mut child = 0;
    let mut form = Vec::new();
    for field in fields {
        child += 1;
        form.clear();
        // The set was built from this input, so only another input fails to write.
        if !write(field, input, lines, &mut form) {
            return None;
        }
        let mut params = Vec::new();
        let (from, cites): (Parties, &[&str]) = match *field {
            Field::Line(index) => {
                params.push(("source", keyword("header")));
                params.push(first_line(raw, lines.get(index)?));
                (FROM_SENDER, &HASH_CITES)
            }
            Field::Given { .. } => {
                params.push(("source", keyword("recipe")));
                (given, &RECIPE_CITES)
            }
        };
        params.push(("field", data(&form, from)));
        let position = [header_hash, &[child]].concat();
        let code = &Dkim2Code::TakenField;
        recorder.record(&step(&position, code, None, &params, cites, false));
    }
    Some(child)
}

/// Records a `dkim2.left_out_line` under `header_hash`, after its `taken` fields, for each line
/// of the header section `input`, split into `lines`, from the top, that the version's input
/// has no field of: the lines `left_out` by a rule of the hash, and the fields of the header
/// section that none of the version's `fields` is, which header recipes replaced or removed.
/// `raw` numbers the raw lines of the section.
fn record_left_out_lines(
    recorder: &mut Recorder,
    (header_hash, taken): (&[u64], u64),
    (input, lines, raw): (&[u8], &[HeaderLine], &Lines),
    (left_out, fields): (&[LeftOut], &[Field<'_>]),
) {
    let mut hashed = vec![false; lines.len()];
    for field in fields {
        if let Field::Line(index) = field
            && let Some(mark) = hashed.get_mut(*index)
        {
            *mark = true;
        }
    }
    let (mut rest, mut child) = (left_out, taken);
    for (index, line) in lines.iter().enumerate() {
        let field = matches!(line.kind, LineKind::Field { .. });
        let replaced = field && hashed.get(index) == Some(&false);
        // `left_out` lists its lines in the order of the header section.
        let exclusion = match rest {
            [first, others @ ..] if first.line == index => {
                rest = others;
                Exclusion::Rule(first.rule)
            }
            _ if replaced => Exclusion::Recipe,
            _ => continue,
        };
        child += 1;
        let position = [header_hash, &[child]].concat();
        let number = first_line(raw, line);
        record_left_out(recorder, &position, input, (number, line, exclusion));
    }
}

/// The parameter `line` of a step for `line`: its first line among the lines `raw` of the header
/// section, from 1.
fn first_line(raw: &Lines, line: &HeaderLine) -> (&'static str, Value) {
    ("line", Value::Count(raw.at(line.raw.start)))
}

/// Records the `dkim2.left_out_line` at `position` for `line` of the header section `input`, whose
/// parameter `line` is `number`, which `exclusion` leaves out, and the caution under a line that
/// isn't a field.
fn record_left_out(
    recorder: &mut Recorder,
    position: &[u64],
    input: &[u8],
    (number, line, exclusion): ((&'static str, Value), &HeaderLine, Exclusion),
) {
    let mut params = vec![number];
    let (rule, cites): (&str, &[&str]) = match exclusion {
        Exclusion::Rule(Rule::Unsigned) => ("unsigned", &UNSIGNED_CITES),
        Exclusion::Rule(Rule::Dkim2Field) => ("dkim2_field", &HASH_CITES),
        Exclusion::Rule(Rule::NotAField) => ("not_a_field", &HASH_CITES),
        Exclusion::Recipe => ("recipe", &REPLACED_CITES),
    };
    params.push(("rule", keyword(rule)));
    if let LineKind::Field { name, .. } = &line.kind
        && let Some(name) = input.get(name.clone())
    {
        params.push(("name", sender_data(name)));
    }
    if exclusion == Exclusion::Rule(Rule::NotAField)
        && let Some(raw) = input.get(line.raw.clone())
    {
        let caution = [position, &[NOT_A_FIELD]].concat();
        let raw = [("raw", sender_data(raw))];
        recorder.record(&Step {
            position: &caution,
            kind: EventKind::Caution,
            code: &Dkim2Code::NotAField,
            outcome: None,
            params: &raw,
            cite: &NOT_A_FIELD_CITES,
            decided: false,
        });
    }
    let code = &Dkim2Code::LeftOutLine;
    recorder.record(&step(position, code, None, &params, cites, false));
}

#[cfg(test)]
mod tests {
    use super::record_header_hash;
    use crate::Level;
    use crate::base64;
    use crate::dkim2::codes::{Dkim2Code, FROM_SENDER, step};
    use crate::dkim2::field_steps::tests::{Events, at, events, has_step};
    use crate::dkim2::hashes::tests::both;
    use crate::dkim2::header_sets::HeaderSet;
    use crate::dkim2::recipe::Step;
    use crate::dkim2::recipe::tests::data;
    use crate::header::section::split;
    use crate::trace::recorder::Recorder;

    /// The header section of STEP-222.
    const HEADER: &str = concat!(
        "Subject: Hi\r\n there\r\n",
        "not a field\r\n",
        "Received: from void.test\r\n",
        "Message-Instance: m=1; h=sha256:AAAA:BBBB\r\n",
        "From: a@void.test\r\n",
    );

    /// The positions of the instance and of its header hash.
    const INSTANCE: [u64; 3] = [4, 5, 1];
    const HEADER_HASH: [u64; 4] = [4, 5, 1, 1];

    /// The codes of the children.
    const TAKEN: &str = "dkim2.taken_field";
    const LEFT_OUT: &str = "dkim2.left_out_line";
    const NOT_A_FIELD: &str = "dkim2.caution.not_a_field";

    /// The steps that recording the header hash of the version of [`HEADER`] that `recipes`
    /// rebuild, or of the current version for no recipe, gives at `level`, with the header hash
    /// on the decided path or not. At the summary level, stand-ins for the steps above it are on
    /// the path.
    fn steps(recipes: &[(String, Vec<Step>)], (level, decided): (Level, bool)) -> Events {
        let input = HEADER.as_bytes();
        let section = split(input);
        let lines = section.lines();
        let mut set = HeaderSet::current(input, lines).unwrap();
        if !recipes.is_empty() {
            set = set.earlier(recipes).unwrap();
        }
        let mut recorder = Recorder::new(level, None, 1 << 20);
        let place = (INSTANCE.as_slice(), decided);
        let set = (&set, FROM_SENDER);
        record_header_hash(&mut recorder, place, (input, lines), set, &both());
        if level == Level::Summary {
            for end in 1..=3 {
                let above = step(&INSTANCE[..end], &Dkim2Code::Tag, None, &[], &[], true);
                recorder.record(&above);
            }
        }
        events(&mut recorder)
    }

    /// The position of child `child` of the header hash.
    fn child(child: u64) -> Vec<u64> {
        [HEADER_HASH.as_slice(), &[child]].concat()
    }

    /// The position of the caution under the line left out at child 3.
    fn caution() -> Vec<u64> {
        [child(3).as_slice(), &[1]].concat()
    }

    /// The parameters of a field that the hash took from line `line`, in the form `field`, with
    /// JSON escapes.
    fn from_header(line: u64, field: &str) -> String {
        let field = format!(r#"{{"text":"{field}","from":["sender"]}}"#);
        format!(r#"{{"source":"header","line":{line},"field":{field}}}"#)
    }

    /// The parameters of line `line`, left out by `rule`, with the field name `name`, if any.
    fn left_out(line: u64, rule: &str, name: Option<&str>) -> String {
        let name = match name {
            Some(name) => format!(r#","name":{{"text":"{name}","from":["sender"]}}"#),
            None => String::new(),
        };
        format!(r#"{{"line":{line},"rule":"{rule}"{name}}}"#)
    }

    /// The parameters of `dkim2.header_hash` with the header digests of [`both`].
    fn digests() -> String {
        let computed = both();
        let (mut sha256, mut sha512) = (Vec::new(), Vec::new());
        base64::encode(computed.sha256.as_bytes(), &mut sha256);
        base64::encode(computed.sha512.as_bytes(), &mut sha512);
        let sha256 = String::from_utf8(sha256).unwrap();
        let sha512 = String::from_utf8(sha512).unwrap();
        format!(r#"{{"sha256":"{sha256}","sha512":"{sha512}"}}"#)
    }

    /// The positions below the instance that [`steps`] gives at the summary level.
    fn path(decided: bool) -> Vec<Vec<u64>> {
        let mut positions = Vec::new();
        for (position, _) in steps(&[], (Level::Summary, decided)) {
            if position.len() > INSTANCE.len() {
                positions.push(position);
            }
        }
        positions
    }

    /// HCN-005, HCN-006, HCN-009, draft-12 §2.7, §4.1, §6.2, ADR 0029: the fields the header
    /// hash took, in hash order, then the lines it left out with their rules, and the caution
    /// for a line that isn't a header field (STEP-222).
    #[test]
    fn step_222_the_header_hash() {
        let events = steps(&[], (Level::Full, true));
        let from = from_header(6, r"from:a@void.test\r\n");
        has_step(&events, &child(1), (TAKEN, None), &from);
        let subject = from_header(1, r"subject:Hi there\r\n");
        has_step(&events, &child(2), (TAKEN, None), &subject);
        let malformed = left_out(3, "not_a_field", None);
        has_step(&events, &child(3), (LEFT_OUT, None), &malformed);
        let raw = r#"{"raw":{"text":"not a field\r\n","from":["sender"]}}"#;
        has_step(&events, &caution(), (NOT_A_FIELD, None), raw);
        let event = at(&events, &caution()).unwrap();
        assert!(event.contains(r#""kind":"caution""#));
        assert!(event.contains(r#"§2.7","draft-ietf-dkim-dkim2-spec-12 §6.2"]"#));
        let received = left_out(4, "unsigned", Some("Received"));
        has_step(&events, &child(4), (LEFT_OUT, None), &received);
        let unsigned = r#""cite":["draft-ietf-dkim-dkim2-spec-12 §4.1"]"#;
        assert!(at(&events, &child(4)).unwrap().contains(unsigned));
        let instance = left_out(5, "dkim2_field", Some("Message-Instance"));
        has_step(&events, &child(5), (LEFT_OUT, None), &instance);
        let hashes = digests();
        has_step(&events, &HEADER_HASH, ("dkim2.header_hash", None), &hashes);
    }

    /// HCN-009, draft-12 §5.1, §6.2: a field that a header recipe gave, in the version before
    /// the current one, and the field of the header section that it replaced (STEP-223).
    #[test]
    fn step_223_a_field_from_a_recipe() {
        let old = vec![data(&["Old"])];
        let recipes = vec![("subject".to_owned(), old)];
        let events = steps(&recipes, (Level::Full, true));
        let from = from_header(6, r"from:a@void.test\r\n");
        has_step(&events, &child(1), (TAKEN, None), &from);
        let given = r#"{"source":"recipe","field":{"text":"subject:Old\r\n","from":["sender"]}}"#;
        has_step(&events, &child(2), (TAKEN, None), given);
        let cites = r#"§6.2","draft-ietf-dkim-dkim2-spec-12 §5.1"]"#;
        assert!(at(&events, &child(2)).unwrap().contains(cites));
        let replaced = left_out(1, "recipe", Some("Subject"));
        has_step(&events, &child(3), (LEFT_OUT, None), &replaced);
        let recipe = r#""cite":["draft-ietf-dkim-dkim2-spec-12 §5.1"]"#;
        assert!(at(&events, &child(3)).unwrap().contains(recipe));
        let malformed = left_out(3, "not_a_field", None);
        has_step(&events, &child(4), (LEFT_OUT, None), &malformed);
        let instance = left_out(5, "dkim2_field", Some("Message-Instance"));
        has_step(&events, &child(6), (LEFT_OUT, None), &instance);
    }

    /// TRC-004, HCN-009: at the summary level, the header hash when it is on the decided path,
    /// none of its fields, and the caution, which every summary keeps (STEP-224).
    #[test]
    fn step_224_the_decided_path() {
        assert_eq!(path(true), vec![HEADER_HASH.to_vec(), caution()]);
        assert_eq!(path(false), vec![caution()]);
    }
}

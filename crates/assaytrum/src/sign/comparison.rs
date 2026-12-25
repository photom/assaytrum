//! The comparison of a message as it arrived with the message as it goes out, which gives the
//! [`Revision`] for DKIM2 signing (ADR 0126).

mod body;

use std::collections::{BTreeMap, BTreeSet};

use super::validation::revision::breaks_only_in_folds;
use crate::canonical::header::write_relaxed;
use crate::dkim2::header_hash::rule_for;
use crate::dkim2::signing::options::{BodyRevision, FieldRevision, Revision};
use crate::header::input::empty_line;
use crate::header::section::{LineKind, split};
use crate::{FieldForm, LeadingSpace, LineBreak};

/// What [`Revision::between`] says about the earlier body when the body changed (draft-12 §5.2,
/// DK2-014). Available with the `unstable-dkim2` feature.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EarlierBody {
    /// Its lines, as [`BodyRevision::Earlier`], so that a receiver can rebuild it. A recipient can
    /// then read each line that the edited message doesn't hold any more, because the recipe in
    /// the Message-Instance gives it back.
    Lines,
    /// None of its lines, as [`BodyRevision::NullRecipe`]. This keeps a harmful attachment or
    /// private text that the system removed out of the message. A check then gives LOCALPASS,
    /// which isn't a pass, and a receiver that doesn't know the signing domain may refuse the
    /// message (ADR 0120).
    Null,
}

impl Revision {
    /// Compares a message as it arrived with the message as it goes out, and describes the changes
    /// for DKIM2 signing
    /// ([ADR 0126](https://github.com/photom/assaytrum/blob/main/docs/adr/0126-a-function-compares-the-original-and-the-edited-message-and-describes-the-changes-for-dkim2-signing.md)).
    ///
    /// Use it when one program edits a message and another one signs it, or when describing the
    /// changes yourself takes too much code. Call it after the last change, and put the result in
    /// [`Dkim2Signing::revision`](crate::Dkim2Signing::revision).
    ///
    /// [`header_fields`](Revision::header_fields) gets one entry for each name whose fields differ,
    /// in the order of the names in lowercase. It holds all the earlier values of that name. The
    /// function compares the fields in the form of the header hash (draft-12 §6.2). In that form,
    /// other folds or more white space don't change a field. It skips the fields that DKIM2 doesn't
    /// sign, such as Received, and lines that aren't header fields.
    ///
    /// [`body`](Revision::body) is `None` when the bodies differ in nothing, or only in the empty
    /// lines at the end and the CRLF of the last line (draft-12 §6.1). Otherwise it holds what
    /// `earlier_body` asks for. The function finds the unchanged lines at the start and at the end.
    /// In the rest of both bodies, it finds the lines that occur once in each, as far as they keep
    /// their order, and the unchanged lines next to those. All other lines of the original count
    /// as replaced. So a line that moved can count as replaced, and the recipe can be larger than
    /// the smallest possible one.
    ///
    /// The time grows as n log n with the size of the messages, whatever they hold. No limit of
    /// [`Limits`](crate::Limits) applies here. DKIM2 signing checks the recipes against its limits.
    ///
    /// DKIM2 signing also checks the result itself. It rebuilds the original from the recipes, and
    /// stops with [`SignatureError::RevisionMismatch`](crate::SignatureError::RevisionMismatch) when
    /// that isn't the message that the last signer signed. A message with no Message-Instance has
    /// no hashes to compare with, so there signing can't find a wrong `original`.
    ///
    /// When the body changed, the From field usually has to change too (draft-12 §11.2). This
    /// function doesn't check that, because it doesn't know the signing domain. DKIM2 signing stops
    /// with [`SignatureError::FromUnchanged`](crate::SignatureError::FromUnchanged).
    ///
    /// # Parameters
    ///
    /// - `original`: the whole message as it arrived, before any change: the header section, the
    ///   empty line and the body, with CRLF at the end of each line. A message with no empty line
    ///   has no body.
    /// - `edited`: the whole message as it goes out, in the same form. It needs no field that
    ///   signing adds.
    /// - `earlier_body`: whether the result holds the earlier lines of a changed body or asks for a
    ///   null body recipe.
    /// - `form`: the form of the values in [`header_fields`](Revision::header_fields). Pass the one
    ///   of [`SigningOptions::field_form`](crate::SigningOptions::field_form). It says nothing about
    ///   the two messages.
    ///
    /// A milter can append the header fields, the empty line and the body chunks to one buffer as
    /// they arrive, so it needs no second copy of the original. It ends each field with CRLF, and
    /// writes CRLF for each line break inside a folded value.
    ///
    /// # Validation
    ///
    /// | ID | Input | Rule | Error code | Requirement | Scenario |
    /// |---|---|---|---|---|---|
    /// | VAL-260 | `original` | Each earlier value of a name whose fields differ holds a CR or an LF only in a fold, a CRLF before white space | [`revision.header_field_break`](RevisionError::HeaderFieldBreak), which names the field | DK2-014, draft-12 §5.1 | API-260 |
    /// | VAL-261 | `original` | With [`EarlierBody::Lines`], no line of the body that counts as replaced holds a bare CR or LF | [`revision.body_line_break`](RevisionError::BodyLineBreak), which names the line | DK2-014, draft-12 §5.2 | API-261 |
    ///
    /// Requirements: DK2-014, SAF-004.
    pub fn between(
        original: &[u8],
        edited: &[u8],
        earlier_body: EarlierBody,
        form: FieldForm,
    ) -> Result<Revision, RevisionError> {
        let ((earlier_header, original), (header, edited)) = (parts(original), parts(edited));
        let header_fields = changed_fields(earlier_header, header, form)?;
        let (original, edited) = (body::lines(original), body::lines(edited));
        let body = if original == edited {
            None
        } else {
            match earlier_body {
                EarlierBody::Lines => {
                    let runs = body::earlier_lines(&original, &edited)?;
                    Some(BodyRevision::Earlier(runs))
                }
                EarlierBody::Null => Some(BodyRevision::NullRecipe),
            }
        };
        Ok(Revision {
            body,
            header_fields,
        })
    }
}

/// The header section and the body of `message`, without the empty line between them. A message
/// with no empty line has no body.
fn parts(message: &[u8]) -> (&[u8], &[u8]) {
    let Some(end) = empty_line(message) else {
        return (message, b"");
    };
    match (message.get(..end), message.get(end + 2..)) {
        (Some(header), Some(body)) => (header, body),
        _ => (message, b""),
    }
}

/// The values of the fields that DKIM2 signs in a header section, by their names in lowercase, from
/// the bottom up (draft-12 §5.1).
type SignedFields<'m> = BTreeMap<String, Vec<&'m [u8]>>;

/// The fields of the header section `header` that DKIM2 signs (HCN-005, HCN-006).
fn signed_fields(header: &[u8]) -> SignedFields<'_> {
    let mut fields = SignedFields::new();
    for line in split(header).lines().iter().rev() {
        let LineKind::Field { name, value } = &line.kind else {
            continue;
        };
        let (Some(name), Some(value)) = (header.get(name.clone()), header.get(value.clone()))
        else {
            continue;
        };
        if rule_for(name).is_some() {
            continue;
        }
        // A field name is ASCII (RFC 5322 §3.6.8).
        let name = String::from_utf8_lossy(name).to_ascii_lowercase();
        match fields.get_mut(&name) {
            Some(values) => values.push(value),
            None => {
                fields.insert(name, vec![value]);
            }
        }
    }
    fields
}

/// The names whose fields differ between the header sections `original` and `edited` in the form of
/// draft-12 §6.2, with their values in `original` in the form `form`, or the error for the first
/// one with a value that no recipe can hold (VAL-260).
fn changed_fields(
    original: &[u8],
    edited: &[u8],
    form: FieldForm,
) -> Result<Vec<FieldRevision>, RevisionError> {
    let (earlier, fields) = (signed_fields(original), signed_fields(edited));
    let mut names = BTreeSet::new();
    names.extend(earlier.keys());
    names.extend(fields.keys());
    let mut changed = Vec::new();
    for name in names {
        if relaxed(name, &earlier) == relaxed(name, &fields) {
            continue;
        }
        let mut earlier_values = Vec::new();
        for value in earlier.get(name).into_iter().flatten() {
            if !breaks_only_in_folds(value, LineBreak::Crlf) {
                let name = name.clone();
                return Err(RevisionError::HeaderFieldBreak { name });
            }
            earlier_values.push(in_form(value, form));
        }
        changed.push(FieldRevision::new(name.clone(), earlier_values));
    }
    Ok(changed)
}

/// The fields named `name` of `fields`, from the bottom up, as the header hash of draft-12 §6.2
/// takes them.
fn relaxed(name: &str, fields: &SignedFields<'_>) -> Vec<u8> {
    let mut output = Vec::new();
    for value in fields.get(name).into_iter().flatten() {
        write_relaxed(name.as_bytes(), value, &mut output);
    }
    output
}

/// `value`, a raw value whose only CR and LF are those of its folds, in the form `form` (STR-008).
fn in_form(value: &[u8], form: FieldForm) -> Vec<u8> {
    let value = match (form.leading_space, value) {
        (LeadingSpace::Removed, [b' ', rest @ ..]) => rest,
        _ => value,
    };
    let mut output = Vec::with_capacity(value.len());
    for octet in value {
        if form.folds == LineBreak::Crlf || *octet != b'\r' {
            output.push(*octet);
        }
    }
    output
}

/// Why [`Revision::between`] can't describe the changes: no string of a recipe can hold a CR or an
/// LF (draft-12 §5). Available with the `unstable-dkim2` feature.
///
/// | Code | Variant | Given by | Rules | Requirements |
/// |---|---|---|---|---|
/// | `revision.header_field_break` | [`HeaderFieldBreak`](Self::HeaderFieldBreak) | [`Revision::between`] | VAL-260 | DK2-014 |
/// | `revision.body_line_break` | [`BodyLineBreak`](Self::BodyLineBreak) | [`Revision::between`] | VAL-261 | DK2-014 |
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum RevisionError {
    /// `revision.header_field_break`: the fields of a name changed, and one of its earlier values
    /// holds a bare CR or LF. [`EarlierBody::Null`] doesn't help, because a header recipe can't be
    /// null (draft-12 §5.1). Send the message with the fields of that name as they arrived, or
    /// without a DKIM2 signature.
    HeaderFieldBreak {
        /// The name of the fields, in lowercase.
        name: String,
    },
    /// `revision.body_line_break`: a line of the original body that the edited message doesn't
    /// hold has a bare CR or LF in it. Keep that line, or ask for [`EarlierBody::Null`].
    BodyLineBreak {
        /// The line in the body of the original, counted from 1.
        line: u64,
    },
}

impl RevisionError {
    /// The error's code, such as `revision.body_line_break` (STB-001).
    pub fn code(&self) -> &'static str {
        match self {
            RevisionError::HeaderFieldBreak { .. } => "revision.header_field_break",
            RevisionError::BodyLineBreak { .. } => "revision.body_line_break",
        }
    }
}

impl core::fmt::Display for RevisionError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let code = self.code();
        match self {
            RevisionError::HeaderFieldBreak { name } => write!(
                f,
                "{code}: an earlier value of the header field {name} holds a bare CR or LF"
            ),
            RevisionError::BodyLineBreak { line } => write!(
                f,
                "{code}: line {line} of the original body holds a bare CR or LF and isn't in the \
                 edited one"
            ),
        }
    }
}

impl core::error::Error for RevisionError {}

#[cfg(test)]
mod tests {
    use super::super::validation::revision::validate;
    use super::EarlierBody;
    use super::EarlierBody::{Lines, Null};
    use crate::{
        BodyRevision, EarlierLines, FieldForm, FieldRevision, LeadingSpace, LineBreak, Revision,
    };

    /// What the comparison of `original` with `edited` gives, for values in the default form.
    fn compared(original: &str, edited: &str, body: EarlierBody) -> Result<Revision, String> {
        let (original, edited) = (original.as_bytes(), edited.as_bytes());
        match Revision::between(original, edited, body, FieldForm::default()) {
            Ok(revision) => Ok(revision),
            Err(error) => {
                assert!(error.to_string().starts_with(error.code()), "{error}");
                Err(error.to_string())
            }
        }
    }

    /// The changed fields of `revision`, each a name with its earlier values.
    fn fields(revision: &Revision) -> Vec<(&str, Vec<&str>)> {
        let mut fields = Vec::new();
        for FieldRevision {
            name,
            earlier_values,
        } in &revision.header_fields
        {
            let mut values = Vec::new();
            for value in earlier_values {
                values.push(std::str::from_utf8(value).unwrap());
            }
            fields.push((name.as_str(), values));
        }
        fields
    }

    /// SIGN-117, DK2-014, HCN-005, HCN-006, ADR 0126, draft-12 §5.1, §6.2: the names whose fields
    /// changed, with their earlier values from the bottom up.
    #[test]
    fn sign_117_the_fields_that_changed() {
        let original = concat!(
            "Received: a\r\nSubject: Old\r\n text\r\nCC: a@void.test\r\nno field\r\n",
            "cc: b@void.test\r\nDate: now\r\nTo: b@void.test\r\n\r\nHi\r\n",
        );
        let edited = concat!(
            "Received: b\r\nReceived: a\r\nSubject: [list] Old text\r\nCC: a@void.test\r\n",
            "cc: c@void.test\r\nDate:now\r\nList-Id: <l.lists.test>\r\nX-Loop: l\r\n\r\nHi\r\n",
        );
        let revision = compared(original, edited, Lines).unwrap();
        let expected = [
            ("cc", vec![" b@void.test", " a@void.test"]),
            ("list-id", Vec::new()),
            ("subject", vec![" Old\r\n text"]),
            ("to", vec![" b@void.test"]),
        ];
        assert_eq!(fields(&revision), expected);
        assert_eq!(revision.body, None);
    }

    /// SIGN-118, DK2-014, STR-008, ADR 0126: the earlier values in the form that the signing caller
    /// names.
    #[test]
    fn sign_118_the_form_of_the_earlier_values() {
        let original = b"Subject: Old\r\n text\r\nTo:b@void.test\r\n\r\n";
        let edited = b"Subject: New\r\nTo:c@void.test\r\n\r\n";
        for (folds, leading_space, subject) in [
            (LineBreak::Crlf, LeadingSpace::Kept, " Old\r\n text"),
            (LineBreak::Lf, LeadingSpace::Kept, " Old\n text"),
            (LineBreak::Lf, LeadingSpace::Removed, "Old\n text"),
        ] {
            let form = FieldForm {
                folds,
                leading_space,
            };
            let revision = Revision::between(original, edited, Lines, form).unwrap();
            let expected = [("subject", vec![subject]), ("to", vec!["b@void.test"])];
            assert_eq!(fields(&revision), expected);
        }
    }

    /// API-260, VAL-260, DK2-014, draft-12 §5.1: a value with a bare CR or LF, in a field that
    /// changed and in one that didn't.
    #[test]
    fn api_260_a_bare_cr_or_lf_in_an_earlier_value() {
        let break_in = "revision.header_field_break: an earlier value of the header field subject \
                        holds a bare CR or LF";
        let original = "Subject: a\nb\r\nTo: b@void.test\r\n\r\n";
        for value in [original, "Subject: a\r b\r\n\r\n"] {
            for body in [Lines, Null] {
                let error = compared(value, "Subject: c\r\n\r\n", body).unwrap_err();
                assert_eq!(error, break_in);
            }
        }
        let edited = original.replace("b@void.test", "c@void.test");
        let revision = compared(original, &edited, Lines).unwrap();
        assert_eq!(fields(&revision), [("to", vec![" b@void.test"])]);
    }

    /// The body change that the comparison of the body `original` with the body `edited` gives.
    fn body(original: &str, edited: &str, body: EarlierBody) -> Option<BodyRevision> {
        let original = format!("From: a@void.test\r\n\r\n{original}");
        let edited = format!("From: a@void.test\r\n\r\n{edited}");
        compared(&original, &edited, body).unwrap().body
    }

    /// SIGN-119, DK2-014, ADR 0126, draft-12 §6.1: bodies with the same canonical form, and what
    /// the signing caller asks for when they differ.
    #[test]
    fn sign_119_a_body_that_stays_the_same() {
        for same in ["Hi\r\n", "Hi", "Hi\r\n\r\n\r\n"] {
            assert_eq!(body(same, "Hi\r\n", Lines), None, "{same:?}");
            assert_eq!(body(same, "Hi\r\n", Null), None, "{same:?}");
        }
        let (section, empty) = ("From: a@void.test\r\n", "From: a@void.test\r\n\r\n");
        assert_eq!(compared(section, empty, Null), Ok(Revision::default()));
        let earlier = EarlierLines::Replaced(vec![b"Hi".to_vec()]);
        let earlier = Some(BodyRevision::Earlier(vec![earlier]));
        assert_eq!(body("Hi\r\n", "Bye\r\n", Lines), earlier);
        let null = Some(BodyRevision::NullRecipe);
        assert_eq!(body("Hi\r\n", "Bye\r\n", Null), null);
    }

    /// The body of the lines in `text`, which `/` separates.
    fn body_of(text: &str) -> String {
        text.replace('/', "\r\n")
    }

    /// The runs of the comparison of `original` with `edited`, whose lines `/` separates: `1-2` for
    /// unchanged lines and `-A/B` for replaced ones.
    fn runs(original: &str, edited: &str) -> String {
        let change = body(&body_of(original), &body_of(edited), Lines);
        let Some(BodyRevision::Earlier(runs)) = change else {
            panic!("no earlier lines: {change:?}");
        };
        let mut texts = Vec::new();
        for run in runs {
            texts.push(match run {
                EarlierLines::Unchanged { first, last } => format!("{first}-{last}"),
                EarlierLines::Replaced(lines) => {
                    format!("-{}", String::from_utf8(lines.join(&b'/')).unwrap())
                }
            });
        }
        texts.join(" ")
    }

    /// SIGN-120, DK2-014, ADR 0126, draft-12 §5.2: which lines count as unchanged.
    #[test]
    fn sign_120_the_runs_of_a_changed_body() {
        for (original, edited, expected) in [
            ("A/B/", "A/B/-- /list/", "1-2"),
            ("A/B", "A/B//C", "1-2"),
            ("A/B/C/", "A/B/", "1-2 -C"),
            ("A/B/", "C/D/", "-A/B"),
            ("", "A/", ""),
            ("A/B/", "", "-A/B"),
            ("a/L/b/c/d/M/e/", "a/l/b/c/d/m/e/", "1-1 -L 3-5 -M 7-7"),
            ("P/x/Q/y/R/", "p/x/q/y/r/", "-P 2-2 -Q 4-4 -R"),
            ("x/P/x/Q/", "x/p/x/q/", "1-1 -P 3-3 -Q"),
            ("A/B/C/D/", "A/C/B/D/", "1-1 3-3 -C 4-4"),
            ("P//x//Q/", "p//x//q/", "-P 2-4 -Q"),
            ("P/x/y/x/y/Q/", "p/y/x/y/x/q/", "-P/x/y/x/y/Q"),
            ("a\nb/C/", "a\nb/D/", "1-1 -C"),
        ] {
            assert_eq!(runs(original, edited), expected, "{original:?} {edited:?}");
        }
    }

    /// API-261, VAL-261, DK2-014, draft-12 §5, §5.2: a removed line with a bare CR or LF.
    #[test]
    fn api_261_a_bare_cr_or_lf_in_a_removed_line() {
        let head = "From: a@void.test\r\n\r\n";
        let error = "revision.body_line_break: line 2 of the original body holds a bare CR or LF \
                     and isn't in the edited one";
        let edited = format!("{head}A\r\nD\r\n");
        for line in ["B\nC", "B\rC"] {
            let original = format!("{head}A\r\n{line}\r\nD\r\n");
            assert_eq!(compared(&original, &edited, Lines), Err(error.to_owned()));
        }
        let original = format!("{head}A\r\nB\nC\r\nD\r\n");
        assert_eq!(runs("A/B\nC/D/", "B\nC/D/"), "-A 1-2");
        let null = compared(&original, &edited, Null).unwrap();
        assert_eq!(null.body, Some(BodyRevision::NullRecipe));
    }

    /// Each body of at most four lines, each line empty, `A`, `B` or `C`.
    fn small_bodies() -> Vec<Vec<&'static str>> {
        let mut bodies = vec![Vec::new()];
        let mut index = 0;
        while bodies[index].len() < 4 {
            for line in ["", "A", "B", "C"] {
                let mut longer = bodies[index].clone();
                longer.push(line);
                bodies.push(longer);
            }
            index += 1;
        }
        bodies
    }

    /// The lines that `change` describes in terms of the lines `edited`.
    fn earlier<'e>(change: &'e BodyRevision, edited: &[&'e str]) -> Vec<&'e str> {
        let BodyRevision::Earlier(runs) = change else {
            panic!("{change:?}");
        };
        let mut lines = Vec::new();
        for run in runs {
            let replaced = match run {
                EarlierLines::Unchanged { first, last } => {
                    let last = usize::try_from(*last).unwrap();
                    lines.extend_from_slice(&edited[usize::try_from(*first).unwrap() - 1..last]);
                    continue;
                }
                EarlierLines::Replaced(replaced) => replaced,
            };
            for line in replaced {
                lines.push(std::str::from_utf8(line).unwrap());
            }
        }
        lines
    }

    /// `lines` without the empty ones at the end.
    fn trimmed<'l>(lines: &[&'l str]) -> Vec<&'l str> {
        let mut lines = lines.to_vec();
        while let Some(&"") = lines.last() {
            lines.pop();
        }
        lines
    }

    /// SIGN-121, DK2-014, DK2-006, ADR 0126, draft-12 §5.2, §6.1: the runs give the original back,
    /// and DKIM2 signing accepts them (VAL-242, VAL-243).
    #[test]
    fn sign_121_the_runs_give_the_original_back() {
        let bodies = small_bodies();
        assert_eq!(bodies.len(), 341);
        for original in &bodies {
            let expected = trimmed(original);
            for edited in &bodies {
                let (before, after) = (original.join("\r\n"), edited.join("\r\n"));
                let (before, after) = (format!("\r\n{before}"), format!("\r\n{after}"));
                let form = FieldForm::default();
                let revision =
                    Revision::between(before.as_bytes(), after.as_bytes(), Lines, form).unwrap();
                assert_eq!(validate(&revision, LineBreak::Crlf), Ok(()));
                let lines = match &revision.body {
                    Some(change) => earlier(change, edited),
                    None => trimmed(edited),
                };
                assert_eq!(lines, expected, "{original:?} {edited:?}");
            }
        }
    }
}

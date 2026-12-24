//! The trace steps of the From check of draft-12 §11 and §14.8: `dkim2.from`, and a
//! `dkim2.from_version` for each version (ADR 0124), or in DKIM2 signing for the version that the
//! new signature covers (ADR 0118).

use std::collections::BTreeMap;

use super::authentic::{
    Change, FromCheck, FromFailed, Matched, NotAuthentic, Unauthentic, body_recipe,
};
use super::codes::{
    Dkim2Code, FROM_CALLER, FROM_SENDER, SLOT, count, data, keyword, sender_data, step,
};
use super::custody::digits;
use super::fields::set::Fields;
use super::from_check::VersionCheck;
use super::policy_steps::{Asked, failed_step as policy_step, record_policy};
use super::recipe::Body;
use super::signature_steps::state_outcome;
use crate::address::header::AddressError;
use crate::tags::groups::OneOrMore;
use crate::trace::recorder::Recorder;
use crate::trace::wide;
use crate::{Limit, Parties, Value};

/// The child number of `dkim2.from` under `dkim2.verify`.
const FROM: u64 = 6;

/// The cites of `dkim2.from`.
const FROM_CITES: [&str; 3] = [
    "draft-ietf-dkim-dkim2-spec-12 §11",
    BODY_CITE,
    "draft-ietf-dkim-dkim2-spec-12 §14.8",
];

/// The cite for a version whose body decides whether the check reads it.
const BODY_CITE: &str = "draft-ietf-dkim-dkim2-spec-12 §11.2";

/// The cites of `dkim2.from_version`, then with a match of a subdomain.
const VERSION_CITES: [&str; 3] = [
    "draft-ietf-dkim-dkim2-spec-12 §7.1",
    "draft-ietf-dkim-dkim2-spec-12 §11",
    "draft-ietf-dkim-dkim2-spec-12 §14.8",
];
const SUBDOMAIN_CITES: [&str; 4] = [
    "draft-ietf-dkim-dkim2-spec-12 §7.1",
    "draft-ietf-dkim-dkim2-spec-12 §11",
    "draft-ietf-dkim-dkim2-spec-12 §11.1",
    "draft-ietf-dkim-dkim2-spec-12 §14.8",
];

/// The cites of `dkim2.from_version` with a From field that doesn't parse.
const PARSE_CITES: [&str; 4] = [
    "draft-ietf-dkim-dkim2-spec-12 §7.1",
    "draft-ietf-dkim-dkim2-spec-12 §11",
    "draft-ietf-dkim-dkim2-spec-12 §14.8",
    "RFC 5322 §3.6.2",
];

/// The cites of `dkim2.from` when a header recipe copies past the end.
const UNBUILT_CITES: [&str; 2] = [
    "draft-ietf-dkim-dkim2-spec-12 §11",
    "draft-ietf-dkim-dkim2-spec-12 §14.2",
];

/// The outcome in DKIM2 signing when the Domain Policy Record of the From domain decides.
const UNDECIDED: &str = "undecided";

/// The parameters of a step.
type Params = Vec<(&'static str, Value)>;

/// The header section and its DKIM2 fields.
type Source<'a> = (&'a [u8], &'a Fields);

/// Which domain of a match lost its leftmost labels (draft-12 §7.1 item 3).
#[derive(Debug, Clone, Copy)]
enum Direction {
    /// The From domain, which then matches `d=`.
    FromDomain,
    /// `d=`, which then matches the From domain, so that `d=` is a subdomain of it.
    Subdomain,
}

/// What the From check did with one version.
#[derive(Debug, Clone, Copy)]
enum Read<'c> {
    /// It checked the version.
    Checked(&'c FromCheck),
    /// DKIM2 signing checked the version, which the new signature covers.
    ToSign(&'c VersionCheck),
    /// The version has the From fields of the version before, with the value of `body`.
    Unchanged(&'static str),
    /// The version comes before the one that the `m=` of `i=1` names.
    Unsigned,
}

/// Records `dkim2.from` for `checks`, the From checks of the versions that the check read, in
/// any order, which combine to `combined`, with a `dkim2.from_version` for each version of
/// `fields`, read from the header section `raw`. `policies` holds the policy question of each
/// version whose `d=` matched the From domain as its subdomain, by version. `deciding` says
/// whether every check before the From check passed.
pub(crate) fn record_from(
    recorder: &mut Recorder,
    deciding: bool,
    (raw, fields): Source<'_>,
    (checks, combined): (&OneOrMore<FromCheck>, &Result<(), FromFailed>),
    policies: &BTreeMap<usize, Asked<'_>>,
) {
    if !recorder.records() {
        return;
    }
    // §11: the check reads the version that the `m=` of `i=1` names first, and only later ones.
    let mut first = checks.first.relevant.version;
    let mut read = BTreeMap::new();
    for check in checks {
        first = first.min(check.relevant.version);
        read.insert(check.relevant.version, check);
    }
    let decided = match combined {
        Ok(()) => None,
        Err(failed) => Some(failed.relevant.version),
    };
    for version in 1..=fields.instances.len() {
        let position = [SLOT, FROM, wide(version)];
        let what = match read.get(&version) {
            Some(check) => Read::Checked(check),
            None if version < first => Read::Unsigned,
            None => Read::Unchanged(kept_body(fields, version)),
        };
        let on_path = deciding && decided == Some(version);
        if let Some(asked) = policies.get(&version) {
            record_policy(recorder, (&position, on_path), *asked);
        }
        record_version(recorder, (&position, on_path), (raw, fields), what);
    }
    let mut params = Vec::new();
    let outcome = match combined {
        Ok(()) => "passed",
        Err(failed) => {
            params.push(("version", count(failed.relevant.version)));
            state_outcome(failed.state())
        }
    };
    let position = [SLOT, FROM];
    let decided = deciding && decided.is_some();
    let (code, cites) = (&Dkim2Code::From, FROM_CITES.as_slice());
    let step = step(&position, code, Some(outcome), &params, cites, decided);
    recorder.record(&step);
}

/// Records `dkim2.from` at `position` for DKIM2 signing with a new Message-Instance, which describes
/// `version`, and the `dkim2.from_version` of that version. `check` is the check of its From fields
/// against the new signature in the DKIM2 fields of `source`, or `None` when they are those of the
/// version before.
pub(crate) fn record_new(
    recorder: &mut Recorder,
    position: &[u64],
    source: Source<'_>,
    (version, check): (u64, Option<&VersionCheck>),
) {
    if !recorder.records() {
        return;
    }
    let mut params = Vec::new();
    let (what, outcome, decided) = match check {
        None => {
            // The new Message-Instance is the highest.
            let body = kept_body(source.1, source.1.instance_order.len());
            (Read::Unchanged(body), "passed", false)
        }
        Some(check) => match &check.matched {
            Ok(Matched::Authentic { .. }) => (Read::ToSign(check), "passed", false),
            Ok(Matched::Subdomain { .. }) => (Read::ToSign(check), UNDECIDED, false),
            Err(reason) => {
                params.push(("version", Value::Count(version)));
                let state = Unauthentic::Fields(reason.clone()).state(check.relevant.change);
                (Read::ToSign(check), state_outcome(state), true)
            }
        },
    };
    let child = [position, &[version]].concat();
    record_version(recorder, (&child, decided), source, what);
    let code = &Dkim2Code::From;
    let step = step(position, code, Some(outcome), &params, &FROM_CITES, decided);
    recorder.record(&step);
}

/// Records `dkim2.from` at `position` for DKIM2 signing of a message with a header recipe that
/// copies past the end, so the check has no earlier version to read. `text` is the string of
/// draft-12 §14.2 for the recipe (ADR 0096).
pub(crate) fn record_unbuilt(recorder: &mut Recorder, position: &[u64], text: &str) {
    if !recorder.records() {
        return;
    }
    let params = [("draft_text", sender_data(text.as_bytes()))];
    let (code, outcome) = (&Dkim2Code::From, Some("permerror"));
    let step = step(position, code, outcome, &params, &UNBUILT_CITES, true);
    recorder.record(&step);
}

/// The step that decided the From check that `failed` gives, with `policies`, the policy
/// question of each version whose `d=` matched the From domain as its subdomain: the version's
/// `dkim2.from_version` for From fields that don't match, or the step of its policy that
/// [`policy_step`] names.
pub(crate) fn failed_step(failed: &FromFailed, policies: &BTreeMap<usize, Asked<'_>>) -> Vec<u64> {
    let version = [SLOT, FROM, wide(failed.relevant.version)];
    match &failed.why {
        Unauthentic::Fields(_) => version.to_vec(),
        Unauthentic::Policy { failure, .. } => {
            let asked = policies.get(&failed.relevant.version).copied().flatten();
            policy_step(&version, (asked, failure))
        }
    }
}

/// Records the `dkim2.from_version` at `position` of a version that the check did `what` with.
/// `decided` says whether it decides the From check.
fn record_version(
    recorder: &mut Recorder,
    (position, decided): (&[u64], bool),
    source: Source<'_>,
    what: Read<'_>,
) {
    let mut params = Vec::new();
    let (outcome, cites) = match what {
        Read::Checked(check) => checked(&mut params, source, check),
        Read::ToSign(check) => to_sign(&mut params, source, check),
        Read::Unchanged(body) => {
            params.push(("body", keyword(body)));
            ("unchanged", VERSION_CITES.as_slice())
        }
        Read::Unsigned => ("unsigned", VERSION_CITES.as_slice()),
    };
    let mut cites = cites.to_vec();
    if let Some(("body", _)) = params.first() {
        cites.push(BODY_CITE);
    }
    let code = &Dkim2Code::FromVersion;
    let step = step(position, code, Some(outcome), &params, &cites, decided);
    recorder.record(&step);
}

/// The value of `body` for `version` of `fields`, which has the From fields and the body of the
/// version before, or a null body recipe (draft-12 §11.2).
fn kept_body(fields: &Fields, version: usize) -> &'static str {
    match body_recipe(fields, version) {
        Some(Body::Null) => "null_recipe",
        Some(Body::Steps(_)) | None => "unchanged",
    }
}

/// Adds the parameters of the version that `check` read, and gives its outcome and cites.
fn checked(
    params: &mut Params,
    (raw, fields): Source<'_>,
    check: &FromCheck,
) -> (&'static str, &'static [&'static str]) {
    let change = check.relevant.change;
    if change == Change::Body {
        params.push(("body", keyword("changed")));
    }
    push_signature(params, (raw, fields), check.relevant.at, FROM_SENDER);
    let why = match &check.result {
        Ok(Matched::Authentic { removed, domain }) => {
            let cites = push_match(params, (Direction::FromDomain, *removed, domain));
            return ("authentic", cites);
        }
        Ok(Matched::Subdomain { removed, domain }) => {
            let cites = push_match(params, (Direction::Subdomain, *removed, domain));
            return ("authentic", cites);
        }
        Err(why) => why,
    };
    let cites = match why {
        Unauthentic::Fields(reason) => push_problem(params, reason),
        Unauthentic::Policy {
            removed, domain, ..
        } => push_match(params, (Direction::Subdomain, *removed, domain)),
    };
    if let Some(text) = why.draft_text(raw, fields, check.relevant) {
        params.push(("draft_text", sender_data(text.as_bytes())));
    }
    (state_outcome(why.state(change)), cites)
}

/// Adds the parameters of the version that the new signature of DKIM2 signing covers, which `check`
/// read, and gives its outcome and cites. A `d=` that is a subdomain of the From domain leaves the
/// version undecided, because signing doesn't ask for the Domain Policy Record (ADR 0125).
fn to_sign(
    params: &mut Params,
    (raw, fields): Source<'_>,
    check: &VersionCheck,
) -> (&'static str, &'static [&'static str]) {
    let change = check.relevant.change;
    if change == Change::Body {
        params.push(("body", keyword("changed")));
    }
    push_signature(params, (raw, fields), check.relevant.at, FROM_CALLER);
    match &check.matched {
        Ok(Matched::Authentic { removed, domain }) => {
            let cites = push_match(params, (Direction::FromDomain, *removed, domain));
            ("authentic", cites)
        }
        Ok(Matched::Subdomain { removed, domain }) => {
            let cites = push_match(params, (Direction::Subdomain, *removed, domain));
            (UNDECIDED, cites)
        }
        Err(reason) => {
            let cites = push_problem(params, reason);
            let why = Unauthentic::Fields(reason.clone());
            if let Some(text) = why.draft_text(raw, fields, check.relevant) {
                params.push(("draft_text", sender_data(text.as_bytes())));
            }
            (state_outcome(why.state(change)), cites)
        }
    }
}

/// Adds `number`, `i=` of the signature at `at` as written, and `signing_domain`, its `d=`, which
/// `from` controls.
fn push_signature(params: &mut Params, (raw, fields): Source<'_>, at: usize, from: Parties) {
    if let Some(digits) = digits(raw, fields, at) {
        params.push(("number", Value::Number(digits.to_owned())));
    }
    if let Some(placed) = fields.signatures.get(at)
        && let Some(value) = raw.get(placed.value.clone())
        && let Some(signing) = value.get(placed.field.domain.written.clone())
    {
        params.push(("signing_domain", data(signing, from)));
    }
}

/// Adds `domain`, the From domain, `match` for `direction`, and `removed`, the labels gone, and
/// gives the cites of the version.
fn push_match(
    params: &mut Params,
    (direction, removed, domain): (Direction, usize, &str),
) -> &'static [&'static str] {
    let (kind, cites) = match direction {
        Direction::FromDomain => ("from_domain", VERSION_CITES.as_slice()),
        Direction::Subdomain => ("subdomain", SUBDOMAIN_CITES.as_slice()),
    };
    params.push(("domain", sender_data(domain.as_bytes())));
    params.push(("match", keyword(kind)));
    params.push(("removed", count(removed)));
    cites
}

/// Adds `domain` when the From field gave one, `problem` for `reason`, and what the problem
/// names, and gives the cites of the version.
fn push_problem(params: &mut Params, reason: &NotAuthentic) -> &'static [&'static str] {
    let (problem, counted) = match reason {
        NotAuthentic::SeveralFields { count } => ("several_fields", Some(*count)),
        NotAuthentic::NoField => ("no_field", None),
        NotAuthentic::Unparsable(error) => {
            params.push(("problem", keyword("unparsable")));
            push_unparsable(params, *error);
            return PARSE_CITES.as_slice();
        }
        NotAuthentic::NoAddress => ("no_address", None),
        NotAuthentic::SeveralAddresses { count } => ("several_addresses", Some(*count)),
        NotAuthentic::DomainLiteral => ("domain_literal", None),
        NotAuthentic::NoLookupForm => ("no_lookup_form", None),
        NotAuthentic::SigningNoLookupForm { domain } => {
            params.push(("domain", sender_data(domain.as_bytes())));
            ("signing_no_lookup_form", None)
        }
        NotAuthentic::NoMatch { domain } => {
            params.push(("domain", sender_data(domain.as_bytes())));
            ("no_match", None)
        }
    };
    params.push(("problem", keyword(problem)));
    if let Some(counted) = counted {
        params.push(("count", count(counted)));
    }
    VERSION_CITES.as_slice()
}

/// Adds the `rule` or the `limit` that a From field value broke, and the `offset` where it
/// broke it.
fn push_unparsable(params: &mut Params, error: AddressError) {
    let (name, broken, offset) = match error {
        AddressError::Syntax(rule, offset) => ("rule", rule.name(), offset),
        AddressError::CommentDepth(offset) => ("limit", Limit::CommentDepth.name(), offset),
        AddressError::MailboxCount(offset) => ("limit", Limit::MailboxCount.name(), offset),
        AddressError::TooLong(offset) => ("limit", Limit::AddressSize.name(), offset),
    };
    params.push((name, keyword(broken)));
    params.push(("offset", count(offset)));
}

#[cfg(test)]
mod tests {
    use super::record_from;
    use crate::address::header::{AddressError, Rule};
    use crate::base64;
    use crate::dkim2::authentic::{
        Change, FromCheck, Matched, NotAuthentic, Relevant, Unauthentic, body_recipe, combine,
    };
    use crate::dkim2::codes::{Dkim2Code, step};
    use crate::dkim2::field_steps::tests::{Events, events, has, holds};
    use crate::dkim2::fields::set::read;
    use crate::dkim2::policy::PolicyFailure;
    use crate::dkim2::policy_steps::Asked;
    use crate::dns::codes::Lookup;
    use crate::dns::{Answer, Record};
    use crate::header::section::split;
    use crate::tags::groups::OneOrMore;
    use crate::trace::recorder::Recorder;
    use crate::{Level, Limits};
    use std::collections::BTreeMap;

    /// One version that the check read: the version, the `i=` of its signature, and its result.
    type Read = (usize, usize, Result<Matched, Unauthentic>);

    /// A header section with the Message-Instance fields `m=1` to `m=<instances>`, and a
    /// DKIM2-Signature field for each `i=`, `m=` and `d=` of `signatures`.
    fn header(instances: u64, signatures: &[(u64, u64, &str)]) -> String {
        let mut raw = String::new();
        for number in (1..=instances).rev() {
            let line = format!("Message-Instance: m={number}; h=sha256:AAAA:BBBB\r\n");
            raw.push_str(&line);
        }
        for (sequence, instance, domain) in signatures.iter().rev() {
            raw.push_str(&format!(
                "DKIM2-Signature: i={sequence}; m={instance}; t=1700000000; \
                 s=one:rsa-sha256:AAAA; d={domain}; mf=PD4=; rt=PGJAdm9pZC50ZXN0Pg==\r\n"
            ));
        }
        raw
    }

    /// The steps of the From check of `versions` in the header section `raw`, at `level`, with
    /// `deciding`. At the summary level, a stand-in top step at `[4]` keeps the path.
    fn from(raw: &str, versions: Vec<Read>, mode: (Level, bool)) -> Events {
        policed(raw, versions, &BTreeMap::new(), mode)
    }

    /// The steps of [`from`] with `policies`, the policy question of each version that has one.
    fn policed(
        raw: &str,
        versions: Vec<Read>,
        policies: &BTreeMap<usize, Asked<'_>>,
        (level, deciding): (Level, bool),
    ) -> Events {
        let bytes = raw.as_bytes();
        let fields = read(bytes, &split(bytes), &Limits::default());
        let fields = fields.unwrap().unwrap();
        let mut checks = Vec::new();
        for (version, sequence, result) in versions {
            let at = fields.signature_order[sequence - 1];
            let change = match body_recipe(&fields, version) {
                Some(_) => Change::Body,
                None => Change::From,
            };
            let relevant = Relevant {
                version,
                at,
                change,
            };
            checks.push(FromCheck { relevant, result });
        }
        let mut checks = checks.into_iter();
        let first = checks.next().unwrap();
        let rest: Vec<FromCheck> = checks.collect();
        let checks = OneOrMore { first, rest };
        let combined = combine(&checks);
        let mut recorder = Recorder::new(level, None, 1 << 20);
        let (source, result) = ((bytes, &fields), (&checks, &combined));
        record_from(&mut recorder, deciding, source, result, policies);
        if level == Level::Summary {
            recorder.record(&step(&[4], &Dkim2Code::Tag, None, &[], &[], false));
        }
        events(&mut recorder)
    }

    /// The From domain `domain`, which matches `d=` once its `removed` labels are gone.
    fn authentic(removed: usize, domain: &str) -> Result<Matched, Unauthentic> {
        let domain = String::from(domain);
        Ok(Matched::Authentic { removed, domain })
    }

    /// `d=`, which matches the From domain `domain` once its `removed` labels are gone, and
    /// whose Domain Policy Record authorized it.
    fn subdomain(removed: usize, domain: &str) -> Result<Matched, Unauthentic> {
        let domain = String::from(domain);
        Ok(Matched::Subdomain { removed, domain })
    }

    /// `text` as data from the sender.
    fn data(text: &str) -> String {
        format!(r#"{{"text":"{text}","from":["sender"]}}"#)
    }

    /// The parameters of a version read against `i=<number>` with `d=<signing>`, then the
    /// members `more`.
    fn version(number: &str, signing: &str, more: &str) -> String {
        let signing = data(signing);
        format!(r#"{{"number":"{number}","signing_domain":{signing}{more}}}"#)
    }

    /// The members of a match of the From domain `domain` by `kind`, with `removed` labels gone.
    fn matched(domain: &str, kind: &str, removed: usize) -> String {
        let domain = data(domain);
        format!(r#","domain":{domain},"match":"{kind}","removed":{removed}"#)
    }

    /// The signatures `i=1` with `m=1` and `i=2` with `m=3`, both with `d=void.test`.
    const THREE: &[(u64, u64, &str)] = &[(1, 1, "void.test"), (2, 3, "void.test")];

    /// The one signature `i=1` with `m=2` and `d=mail.void.test`.
    const LATE: &[(u64, u64, &str)] = &[(1, 2, "mail.void.test")];

    /// DK2-012, draft-12 §11, §14.8, ADR 0124: every version, read or not (STEP-236).
    #[test]
    fn step_236_every_version() {
        let versions = vec![
            (1, 1, authentic(0, "void.test")),
            (3, 2, authentic(1, "mail.void.test")),
        ];
        let events = from(&header(3, THREE), versions, (Level::Full, true));
        has(&events, &[4, 6], ("dkim2.from", "passed"), "{}");
        let code = "dkim2.from_version";
        let exact = matched("void.test", "from_domain", 0);
        let first = version("1", "void.test", &exact);
        has(&events, &[4, 6, 1], (code, "authentic"), &first);
        holds(&events, &[4, 6, 1], &["§7.1", "§11", "§14.8"], &["§11.1"]);
        has(
            &events,
            &[4, 6, 2],
            (code, "unchanged"),
            r#"{"body":"unchanged"}"#,
        );
        let parent = matched("mail.void.test", "from_domain", 1);
        let third = version("2", "void.test", &parent);
        has(&events, &[4, 6, 3], (code, "authentic"), &third);
    }

    /// DK2-012, draft-12 §11.1, ADR 0124: a version below the first signature, and a match of a
    /// subdomain (STEP-237).
    #[test]
    fn step_237_unsigned_and_a_subdomain() {
        let versions = vec![(2, 1, subdomain(1, "void.test"))];
        let events = from(&header(2, LATE), versions, (Level::Full, true));
        let code = "dkim2.from_version";
        has(&events, &[4, 6, 1], (code, "unsigned"), "{}");
        let up = matched("void.test", "subdomain", 1);
        let second = version("1", "mail.void.test", &up);
        has(&events, &[4, 6, 2], (code, "authentic"), &second);
        holds(&events, &[4, 6, 2], &["§11.1"], &[]);
    }

    /// `raw` with the recipes `recipes` in the Message-Instance `m=<number>`.
    fn with_recipes(raw: &str, number: u64, recipes: &str) -> String {
        let mut encoded = Vec::new();
        base64::encode(recipes.as_bytes(), &mut encoded);
        let field = format!("Message-Instance: m={number};");
        let recipes = format!("{field} r={};", String::from_utf8(encoded).unwrap());
        raw.replacen(&field, &recipes, 1)
    }

    /// STEP-286, DK2-012, draft-12 §11.2, §14.8, ADR 0124: the body of a version that keeps the
    /// From fields.
    #[test]
    fn step_286_the_body_under_the_same_from_fields() {
        let lines = r#"{"b":[{"c":[1,1]}]}"#;
        let code = "dkim2.from_version";
        let first = (1, 1, authentic(0, "void.test"));
        let raw = header(3, &[(1, 1, "void.test"), (2, 3, "lists.test")]);
        let raw = with_recipes(&with_recipes(&raw, 3, lines), 2, r#"{"b":null}"#);
        let domain = String::from("void.test");
        let other = Unauthentic::Fields(NotAuthentic::NoMatch { domain });
        let events = from(
            &raw,
            vec![first.clone(), (3, 2, Err(other))],
            (Level::Full, true),
        );
        has(
            &events,
            &[4, 6, 2],
            (code, "unchanged"),
            r#"{"body":"null_recipe"}"#,
        );
        holds(&events, &[4, 6, 2], &["§11.2"], &[]);
        let draft = "PERMERROR: Message-Instance m=3 From header field is unchanged";
        let unmatched = problem("no_match", "", draft);
        let domain = format!(r#","domain":{}"#, data("void.test"));
        let third = version("2", "lists.test", &format!("{domain}{unmatched}"));
        let third = third.replacen('{', r#"{"body":"changed","#, 1);
        has(&events, &[4, 6, 3], (code, "permerror"), &third);
        holds(&events, &[4, 6, 3], &["§11.2"], &[]);
        has(
            &events,
            &[4, 6],
            ("dkim2.from", "permerror"),
            r#"{"version":3}"#,
        );
        let raw = with_recipes(&header(3, THREE), 3, lines);
        let versions = vec![first, (3, 2, authentic(0, "void.test"))];
        let events = from(&raw, versions, (Level::Full, true));
        has(
            &events,
            &[4, 6, 2],
            (code, "unchanged"),
            r#"{"body":"unchanged"}"#,
        );
        let third = version("2", "void.test", &matched("void.test", "from_domain", 0));
        let third = third.replacen('{', r#"{"body":"changed","#, 1);
        has(&events, &[4, 6, 3], (code, "authentic"), &third);
    }

    /// The member `draft_text` with `text`.
    fn text(text: &str) -> String {
        format!(r#","draft_text":{}"#, data(text))
    }

    /// The members of From fields that fail with `problem`, then `more`, and `draft_text` with
    /// `draft`.
    fn problem(problem: &str, more: &str, draft: &str) -> String {
        format!(r#","problem":"{problem}"{more}{}"#, text(draft))
    }

    /// The From checks of STEP-238 that fail: two From fields in version 1, and a From domain in
    /// version 3 that matches neither way.
    fn failed() -> Vec<Read> {
        let several = Unauthentic::Fields(NotAuthentic::SeveralFields { count: 2 });
        let domain = String::from("other.test");
        let other = Unauthentic::Fields(NotAuthentic::NoMatch { domain });
        vec![(1, 1, Err(several)), (3, 2, Err(other))]
    }

    /// DK2-012, draft-12 §14.8, ADR 0124: failures, and the lowest version that decides
    /// (STEP-238).
    #[test]
    fn step_238_the_version_that_decides() {
        let events = from(&header(3, THREE), failed(), (Level::Full, true));
        let code = "dkim2.from_version";
        let several = "FAIL: DKIM2-Signature i=1 From has more than one address";
        let fields = problem("several_fields", r#","count":2"#, several);
        let first = version("1", "void.test", &fields);
        has(&events, &[4, 6, 1], (code, "fail"), &first);
        let other = "FAIL: DKIM2-Signature i=2 matching From is not authentic";
        let domain = format!(r#","domain":{}"#, data("other.test"));
        let unmatched = format!("{domain}{}", problem("no_match", "", other));
        let third = version("2", "void.test", &unmatched);
        has(&events, &[4, 6, 3], (code, "fail"), &third);
        has(&events, &[4, 6], ("dkim2.from", "fail"), r#"{"version":1}"#);
        let failure = PolicyFailure::Failed(None);
        let policy = Unauthentic::Policy {
            removed: 1,
            domain: String::from("void.test"),
            failure,
        };
        let versions = vec![(2, 1, Err(policy))];
        let events = from(&header(2, LATE), versions, (Level::Full, true));
        let unavailable = "TEMPERROR: DKIM2-Signature i=1 policy for void.test unavailable";
        let text = text(unavailable);
        let up = format!("{}{text}", matched("void.test", "subdomain", 1));
        let second = version("1", "mail.void.test", &up);
        has(&events, &[4, 6, 2], (code, "temperror"), &second);
        let temporary = r#"{"version":2}"#;
        has(&events, &[4, 6], ("dkim2.from", "temperror"), temporary);
    }

    /// The positions below `[4]` that the From checks of STEP-238 that fail give at the summary
    /// level, with `deciding`.
    fn path(deciding: bool) -> Vec<Vec<u64>> {
        let mut positions = Vec::new();
        for (position, _) in from(&header(3, THREE), failed(), (Level::Summary, deciding)) {
            if position.len() > 1 {
                positions.push(position);
            }
        }
        positions
    }

    /// TRC-004, draft-12 §14.1, ADR 0124: the version that decided is on the path (STEP-239).
    #[test]
    fn step_239_the_decided_path() {
        assert_eq!(path(true), [vec![4, 6], vec![4, 6, 1]]);
        assert_eq!(path(false), Vec::<Vec<u64>>::new());
    }

    /// The one signature `i=1` with `m=1` and `d=void.test`.
    const ONE: &[(u64, u64, &str)] = &[(1, 1, "void.test")];

    /// The steps of a version of `raw` whose From fields fail by `reason`.
    fn failing(raw: &str, reason: NotAuthentic) -> Events {
        let versions = vec![(1, 1, Err(Unauthentic::Fields(reason)))];
        from(raw, versions, (Level::Full, true))
    }

    /// DK2-012, draft-12 §11, §14.8, ADR 0124: each problem of the From fields (STEP-240).
    #[test]
    fn step_240_each_problem() {
        let not_authentic = "FAIL: DKIM2-Signature i=1 matching From is not authentic";
        let several = "FAIL: DKIM2-Signature i=1 From has more than one address";
        let literal = "FAIL: DKIM2-Signature i=1 From uses a domain literal";
        let bracket = AddressError::Syntax(Rule::AngleAddr, 18);
        let broken = r#","rule":"angle-addr","offset":18"#;
        let cases = [
            (NotAuthentic::NoField, "no_field", "", not_authentic),
            (
                NotAuthentic::Unparsable(bracket),
                "unparsable",
                broken,
                not_authentic,
            ),
            (NotAuthentic::NoAddress, "no_address", "", not_authentic),
            (
                NotAuthentic::SeveralAddresses { count: 2 },
                "several_addresses",
                r#","count":2"#,
                several,
            ),
            (NotAuthentic::DomainLiteral, "domain_literal", "", literal),
            (
                NotAuthentic::NoLookupForm,
                "no_lookup_form",
                "",
                not_authentic,
            ),
        ];
        let raw = header(1, ONE);
        let code = "dkim2.from_version";
        for (reason, keyword, more, draft) in cases {
            let events = failing(&raw, reason);
            let expected = version("1", "void.test", &problem(keyword, more, draft));
            has(&events, &[4, 6, 1], (code, "fail"), &expected);
        }
        // A `d=` whose first label is too long for a lookup form (ADS-003).
        let long = format!("{}.void.test", "x".repeat(64));
        let domain = String::from("void.test");
        let reason = NotAuthentic::SigningNoLookupForm { domain };
        let events = failing(&header(1, &[(1, 1, &long)]), reason);
        let domain = format!(r#","domain":{}"#, data("void.test"));
        let signing = problem("signing_no_lookup_form", "", not_authentic);
        let expected = version("1", &long, &format!("{domain}{signing}"));
        has(&events, &[4, 6, 1], (code, "fail"), &expected);
    }

    /// PAR-001, SAF-002, RFC 5322 §3.6.2, ADR 0124: the rule or the limit of a From field that
    /// doesn't parse (STEP-241).
    #[test]
    fn step_241_unparsable() {
        let rules = [
            (Rule::Utf8, "UTF8-non-ascii"),
            (Rule::Comment, "comment"),
            (Rule::QuotedString, "quoted-string"),
            (Rule::LocalPart, "local-part"),
            (Rule::AddrSpec, "addr-spec"),
            (Rule::Domain, "domain"),
            (Rule::DomainLiteral, "domain-literal"),
            (Rule::AddressList, "address-list"),
            (Rule::Group, "group"),
            (Rule::Mailbox, "mailbox"),
            (Rule::AngleAddr, "angle-addr"),
        ];
        let mut cases = Vec::new();
        for (rule, name) in rules {
            let more = format!(r#","rule":"{name}","offset":5"#);
            cases.push((AddressError::Syntax(rule, 5), more));
        }
        let limits = [
            (AddressError::CommentDepth(7), "comment_depth"),
            (AddressError::MailboxCount(7), "mailbox_count"),
            (AddressError::TooLong(7), "address_size"),
        ];
        for (error, name) in limits {
            cases.push((error, format!(r#","limit":"{name}","offset":7"#)));
        }
        let raw = header(1, ONE);
        let code = "dkim2.from_version";
        let draft = "FAIL: DKIM2-Signature i=1 matching From is not authentic";
        let cites = r#""draft-ietf-dkim-dkim2-spec-12 §14.8","RFC 5322 §3.6.2"]"#;
        for (error, more) in cases {
            let events = failing(&raw, NotAuthentic::Unparsable(error));
            let expected = version("1", "void.test", &problem("unparsable", &more, draft));
            has(&events, &[4, 6, 1], (code, "fail"), &expected);
            holds(&events, &[4, 6, 1], &[cites], &[]);
        }
    }

    /// A version whose `d=` matched the From domain `void.test` as its subdomain, which its
    /// policy doesn't authorize.
    fn forbidden() -> Result<Matched, Unauthentic> {
        let domain = String::from("void.test");
        let failure = PolicyFailure::Strict;
        Err(Unauthentic::Policy {
            removed: 1,
            domain,
            failure,
        })
    }

    /// Versions 1 and 3, checked against `i=1` and `i=2`, which their policy doesn't authorize.
    fn forbidding() -> Vec<Read> {
        vec![(1, 1, forbidden()), (3, 2, forbidden())]
    }

    /// TRC-004, DK2-012, draft-12 §11.1, ADR 0124: the policy question of each version, and the
    /// path through the version that decides (STEP-245).
    #[test]
    fn step_245_the_policy_of_each_version() {
        let signatures = &[(1, 1, "mail.void.test"), (2, 3, "mail.void.test")];
        let raw = header(3, signatures);
        let record = b"v=DKIM1; f=strict".to_vec();
        let answer = Answer::Records(vec![Record::Txt(vec![record])]);
        let lookup = Lookup::Answer(&answer);
        let asked = Some(("_domainkey.void.test", &lookup));
        let policies = BTreeMap::from([(1, asked), (3, asked)]);
        let events = policed(&raw, forbidding(), &policies, (Level::Full, true));
        let strict = r#"{"policy":"strict"}"#;
        for version in [1, 3] {
            has(
                &events,
                &[4, 6, version, 1],
                ("dkim2.policy", "fail"),
                strict,
            );
            holds(&events, &[4, 6, version, 1, 1], &["dns.txt"], &[]);
            holds(&events, &[4, 6, version, 1, 2], &[r#""passed""#], &[]);
        }
        let summary = (Level::Summary, true);
        let mut positions = Vec::new();
        for (position, _) in policed(&raw, forbidding(), &policies, summary) {
            if position.len() > 1 {
                positions.push(position);
            }
        }
        positions.sort();
        let path = [
            vec![4, 6],
            vec![4, 6, 1],
            vec![4, 6, 1, 1],
            vec![4, 6, 1, 1, 2],
        ];
        assert_eq!(positions, path);
    }
}

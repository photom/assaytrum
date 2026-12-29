//! The trace steps of draft-12 §14.2: `dkim2.fields`, a `dkim2.field` for each DKIM2 field,
//! and a `dkim2.tag` for each tag of a field whose tag list parses (TRC-002, PAR-002). Offsets
//! count in the raw field, name included.

use core::ops::Range;

use super::codes::{Dkim2Code, SLOT, count, keyword, sender_data, step};
use super::fields::instance::{self, Fault};
use super::fields::set::{CountLimit, Fields, INSTANCE, Invalid, SIGNATURE};
use super::fields::signature::{self, Fault as SignatureFault, NumberTag, PathFault};
use super::recipe;
use crate::address::envelope::{PathError, Rule as PathRule};
use crate::base64::Base64Error;
use crate::header::section::{HeaderSection, LineKind};
use crate::ip::IpRule;
use crate::tags::flags::FlagsError;
use crate::tags::groups::GroupsError;
use crate::tags::recipe::RecipeError;
use crate::tags::{Grammar, TagList, TagListError};
use crate::trace::recorder::Recorder;
use crate::trace::wide;
use crate::trace::writer::Step;
use crate::{EventKind, Limits, Value};

/// `dkim2.fields`, child 1 of `dkim2.verify`
/// ([Trace codes](https://github.com/photom/assaytrum/blob/main/docs/reference/trace-codes.md#the-dkim2-tree)).
pub(crate) const FIELDS: u64 = 1;

/// The first `dkim2.tag` under `dkim2.field`: the tag at index i, counted from 0, is at this
/// child plus i ([Trace codes](https://github.com/photom/assaytrum/blob/main/docs/reference/trace-codes.md#the-dkim2-tree)).
const FIRST_TAG: u64 = 1;

/// The cite of `dkim2.fields`.
const FIELDS_CITE: &str = "draft-ietf-dkim-dkim2-spec-12 §14.2";

/// The cites of a numbering rule that the fields break together.
const NUMBERING_CITES: [&str; 3] = [
    "draft-ietf-dkim-dkim2-spec-12 §9.1",
    "draft-ietf-dkim-dkim2-spec-12 §10.1",
    "draft-ietf-dkim-dkim2-spec-12 §10.2",
];

/// The cites of `dkim2.caution.field_order` for Message-Instance fields.
const INSTANCE_ORDER_CITES: [&str; 2] = ["draft-ietf-dkim-dkim2-spec-12 §9", "RFC 5322 §3.6"];

/// The cites of `dkim2.caution.field_order` for DKIM2-Signature fields.
const SIGNATURE_ORDER_CITES: [&str; 2] = ["draft-ietf-dkim-dkim2-spec-12 §10", "RFC 5322 §3.6"];

/// The parameters of a step, in the order its entry lists them.
type Params = Vec<(&'static str, Value)>;

/// The kind of a DKIM2 field, which picks its reader.
#[derive(Debug, Clone, Copy)]
enum Kind {
    /// A Message-Instance field (draft-12 §9).
    Instance,
    /// A DKIM2-Signature field (draft-12 §10).
    Signature,
}

/// Records `dkim2.fields` at `position` for the DKIM2 fields of `section`, which splits `raw`, and
/// a `dkim2.field` for each of them, counted from the top of the header section. `read` holds the
/// fields, or the rule that stopped reading them with `limits`. Within the limits on the counts of
/// the fields, each field is read on its own, so its step says whether it passed, whichever field
/// decided. Valid fields that are out of order get a caution.
pub(crate) fn record_fields(
    recorder: &mut Recorder,
    position: &[u64],
    (raw, section): (&[u8], &HeaderSection),
    limits: &Limits,
    read: Result<&Fields, &Invalid>,
) {
    if !recorder.records() {
        return;
    }
    let mut params = Vec::new();
    let mut cite = vec![FIELDS_CITE];
    let failed = match read {
        // SAF-002: the counts of the fields are checked before any field is read.
        Err(Invalid::Limit(limit @ (CountLimit::Instances | CountLimit::Signatures))) => {
            params.push(("limit", keyword(limit.name())));
            let outcome = Some("permerror");
            let limited = step(position, &Dkim2Code::Fields, outcome, &params, &cite, true);
            recorder.record(&limited);
            return;
        }
        Err(Invalid::Instance { value, .. } | Invalid::Signature { value, .. }) => Some(value),
        Err(_) | Ok(_) => None,
    };
    let mut child = 0;
    for line in section.lines() {
        // As `fields::set::read` picks the fields, so the numbers name the same ones.
        let LineKind::Field { value, .. } = &line.kind else {
            continue;
        };
        let Some(field) = raw.get(value.clone()) else {
            continue;
        };
        let kind = if line.has_name(raw, INSTANCE) {
            Kind::Instance
        } else if line.has_name(raw, SIGNATURE) {
            Kind::Signature
        } else {
            continue;
        };
        child += 1;
        let decided = failed == Some(value);
        if decided {
            params.push(("field", Value::Count(child)));
        }
        let Some(base) = value.start.checked_sub(line.raw.start) else {
            continue;
        };
        let at = [position, &[child]].concat();
        record_field(recorder, &at, (field, base, kind), limits, decided);
    }
    let outcome = match read {
        Ok(fields) => {
            record_order(recorder, (position, child), fields);
            "valid"
        }
        Err(invalid) => {
            if let Invalid::Limit(limit) = invalid {
                params.push(("limit", keyword(limit.name())));
            }
            if let Some((rule, number)) = together(invalid) {
                params.push(("rule", keyword(rule)));
                params.push(("number", Value::Number(number.to_string())));
                cite.extend(NUMBERING_CITES);
            }
            if let Some(text) = together(invalid).and(invalid.draft_text(raw)) {
                params.push(("draft_text", sender_data(text.as_bytes())));
            }
            "permerror"
        }
    };
    let decided = read.is_err();
    let fields = step(
        position,
        &Dkim2Code::Fields,
        Some(outcome),
        &params,
        &cite,
        decided,
    );
    recorder.record(&fields);
}

/// Records a `dkim2.caution.field_order` for each kind of `fields` that doesn't stand in descending
/// order from the top, below the `dkim2.fields` at `position` and after its `count` fields.
fn record_order(recorder: &mut Recorder, (position, count): (&[u64], u64), fields: &Fields) {
    let kinds = [
        (
            "message_instance",
            fields.instances_in_order,
            &INSTANCE_ORDER_CITES,
        ),
        (
            "signature",
            fields.signatures_in_order,
            &SIGNATURE_ORDER_CITES,
        ),
    ];
    let mut child = count;
    for (kind, in_order, cite) in kinds {
        if in_order {
            continue;
        }
        child += 1;
        recorder.record(&Step {
            position: &[position, &[child]].concat(),
            kind: EventKind::Caution,
            code: &Dkim2Code::FieldOrder,
            outcome: None,
            params: &[("kind", keyword(kind))],
            cite,
            decided: false,
        });
    }
}

/// The deepest step on the decided path of `invalid`, the failure of the DKIM2 fields of
/// `section`, which splits `raw`: the `dkim2.field` of a field that failed its own checks,
/// counted as `record_fields` counts it, or else `dkim2.fields`.
pub(crate) fn decided_step(raw: &[u8], section: &HeaderSection, invalid: &Invalid) -> Vec<u64> {
    let failed = match invalid {
        Invalid::Instance { value, .. } | Invalid::Signature { value, .. } => value,
        Invalid::Limit(_)
        | Invalid::InstanceMissing(_)
        | Invalid::InstanceDuplicated(_)
        | Invalid::SignatureMissing(_)
        | Invalid::SignatureDuplicated(_)
        | Invalid::NotSigned(_) => return vec![SLOT, FIELDS],
    };
    let mut child = 0;
    for line in section.lines() {
        let LineKind::Field { value, .. } = &line.kind else {
            continue;
        };
        if raw.get(value.clone()).is_none()
            || !(line.has_name(raw, INSTANCE) || line.has_name(raw, SIGNATURE))
        {
            continue;
        }
        child += 1;
        if value == failed {
            return vec![SLOT, FIELDS, child];
        }
    }
    // The failed field is one of these, as `fields::set::read` picked it from `section`; were
    // it not, `dkim2.fields` still stands on the decided path.
    vec![SLOT, FIELDS]
}

/// The keyword and the number of a rule that fields which passed their own checks break
/// together, as `dkim2.fields` names them.
fn together(invalid: &Invalid) -> Option<(&'static str, u64)> {
    match invalid {
        Invalid::InstanceMissing(number) => Some(("instance_missing", *number)),
        Invalid::InstanceDuplicated(number) => Some(("instance_duplicated", *number)),
        Invalid::SignatureMissing(number) => Some(("signature_missing", *number)),
        Invalid::SignatureDuplicated(number) => Some(("signature_duplicated", *number)),
        Invalid::NotSigned(number) => Some(("not_signed", *number)),
        Invalid::Limit(_) | Invalid::Instance { .. } | Invalid::Signature { .. } => None,
    }
}

/// Records `dkim2.field` at `position` for `field`, of `kind`, whose value starts at `base` in
/// the raw field, read on its own with `limits`, and its `dkim2.tag` steps.
fn record_field(
    recorder: &mut Recorder,
    position: &[u64],
    (field, base, kind): (&[u8], usize, Kind),
    limits: &Limits,
    decided: bool,
) {
    // The parameters of the rule that the field broke, the range of the `m=` or `i=` digits,
    // and the string of draft-12 §14.2, the last two only when the field has digits to name it
    // by (ADR 0080).
    let mut broke = Vec::new();
    let mut cite = vec!["draft-ietf-dkim-dkim2-spec-12 §8", FIELDS_CITE];
    let (name, read): (_, Result<Range<usize>, _>) = match kind {
        Kind::Instance => {
            cite.push("draft-ietf-dkim-dkim2-spec-12 §9");
            let read = match instance::read(field, limits) {
                Ok(read) => Ok(read.number.written),
                Err(invalid) => {
                    fault_params((field, base), &invalid.fault, &mut broke);
                    // §9.2 defines `r=`, and §5 the schema of the recipes it decodes to.
                    if let Fault::Recipe { .. } | Fault::Recipes { .. } = invalid.fault {
                        cite.push("draft-ietf-dkim-dkim2-spec-12 §9.2");
                    }
                    if let Fault::Recipe { .. } = invalid.fault {
                        cite.push("draft-ietf-dkim-dkim2-spec-12 §5");
                    }
                    Err((invalid.number.clone(), invalid.draft_text(field)))
                }
            };
            ("message_instance", read)
        }
        Kind::Signature => {
            cite.push("draft-ietf-dkim-dkim2-spec-12 §10");
            let read = match signature::read(field, limits) {
                Ok(read) => Ok(read.sequence.written),
                Err(invalid) => {
                    signature_params((field, base), &invalid.fault, &mut broke);
                    // The exploded flag's rule stands outside §10, and a path's in RFC 5321.
                    if let SignatureFault::Exploded = invalid.fault {
                        cite.push("draft-ietf-dkim-dkim2-spec-12 §12.5");
                    }
                    if let SignatureFault::Path {
                        error: PathFault::Syntax { .. },
                        ..
                    } = invalid.fault
                    {
                        cite.push("RFC 5321 §4.1.2");
                    }
                    Err((invalid.number.clone(), invalid.draft_text(field)))
                }
            };
            ("signature", read)
        }
    };
    let (outcome, number, text) = match read {
        Ok(number) => ("valid", Some(number), None),
        Err((number, text)) => ("permerror", number, text),
    };
    let mut params = vec![("kind", keyword(name))];
    // The range holds `1*DIGIT`, which is ASCII.
    if let Some(range) = number
        && let Some(digits) = field.get(range)
        && let Ok(digits) = core::str::from_utf8(digits)
    {
        params.push(("number", Value::Number(digits.to_owned())));
    }
    params.append(&mut broke);
    if let Some(text) = text {
        params.push(("draft_text", sender_data(text.as_bytes())));
    }
    if let Ok(list) = TagList::parse(field, Grammar::Dkim2) {
        record_tags(recorder, position, (field, base), &list);
    }
    let checked = step(
        position,
        &Dkim2Code::Field,
        Some(outcome),
        &params,
        &cite,
        decided,
    );
    recorder.record(&checked);
}

/// Pushes the parameters of `fault` in the Message-Instance field `field`, whose value starts at
/// `base` in the raw field: the rule or the limit, then the tag and the offsets, as
/// [DKIM2 field rules](https://github.com/photom/assaytrum/blob/main/docs/reference/trace-codes.md#dkim2-field-rules)
/// names them.
fn fault_params((field, base): (&[u8], usize), fault: &Fault, params: &mut Params) {
    let found = match fault {
        Fault::List(error) => list_rule(field, error),
        Fault::UppercaseName(name) => ("uppercase_name", field.get(name.clone()), name.start),
        Fault::Number(at) => ("mi-m-tag", Some(&b"m"[..]), *at),
        Fault::Hashes { start, error } => {
            let (rule, at) = hashes_rule(error);
            (rule, Some(&b"h"[..]), start + at)
        }
        Fault::Recipes { start, error } => return recipes_params(base + start, error, params),
        Fault::Recipe { fault, .. } => return recipe_params(fault, params),
        Fault::Missing(name) => return missing_params(name, params),
    };
    push_rule(base, found, params);
}

/// Pushes the parameters of `fault` in the DKIM2-Signature field `field`, whose value starts at
/// `base` in the raw field, as
/// [DKIM2 field rules](https://github.com/photom/assaytrum/blob/main/docs/reference/trace-codes.md#dkim2-field-rules)
/// names them.
fn signature_params((field, base): (&[u8], usize), fault: &SignatureFault, params: &mut Params) {
    let found = match fault {
        SignatureFault::List(error) => list_rule(field, error),
        SignatureFault::UppercaseName(name) => {
            ("uppercase_name", field.get(name.clone()), name.start)
        }
        SignatureFault::Number { tag, at } => (number_rule(*tag), Some(tag.name().as_bytes()), *at),
        SignatureFault::Domain { tag, start, error } => {
            let PathError::Syntax(rule, at) = error else {
                // `dkim2_domain` gives no limit, and the limit is no place in the value.
                return named_rule("Domain", tag, params);
            };
            (path_rule(*rule), Some(tag.as_bytes()), start + at)
        }
        SignatureFault::Signatures { start, error } => {
            let (rule, at) = signatures_rule(error);
            (rule, Some(&b"s"[..]), start + at)
        }
        SignatureFault::Nonce(at) => ("nonce-value", Some(&b"n"[..]), *at),
        SignatureFault::Flags { start, error } => {
            let (rule, at) = match error {
                FlagsError::Flag(at) => ("sig-f-tag-data", *at),
                FlagsError::Separator(at) => ("sig-f-tag", *at),
            };
            (rule, Some(&b"f"[..]), start + at)
        }
        SignatureFault::Path {
            tag,
            start,
            error: PathFault::Base64(error),
        } => (
            "base64string",
            Some(tag.as_bytes()),
            start + base64_offset(error),
        ),
        SignatureFault::Path {
            tag,
            error: PathFault::Syntax { rule, at, path },
            ..
        } => {
            params.push(("rule", keyword(path_rule(*rule))));
            params.push(("tag", sender_data(tag.as_bytes())));
            params.push(("path", sender_data(path)));
            params.push(("path_offset", count(*at)));
            return;
        }
        SignatureFault::Limit { tag, limit } => {
            params.push(("limit", keyword(limit.name())));
            params.push(("tag", sender_data(tag.as_bytes())));
            return;
        }
        SignatureFault::Missing(name) => return missing_params(name, params),
        SignatureFault::Unexpected(name) => return named_rule("unexpected_tag", name, params),
        SignatureFault::Exploded => return named_rule("exploded_first", "f", params),
    };
    push_rule(base, found, params);
}

/// The rule, the name of the tag and the offset in the value where a tag list breaks draft-12
/// §8: the rule of the grammar, or a name that occurs again.
pub(crate) fn list_rule<'a>(
    field: &'a [u8],
    error: &TagListError,
) -> (&'static str, Option<&'a [u8]>, usize) {
    match error {
        TagListError::Syntax(rule, offset) => (rule.keyword(), None, *offset),
        TagListError::Duplicate(name) => ("duplicate", field.get(name.clone()), name.start),
    }
}

/// Pushes `rule`, the tag `name` if there is one, and `offset`, an offset in the value, which
/// starts at `base` in the raw field.
fn push_rule(
    base: usize,
    (rule, name, offset): (&'static str, Option<&[u8]>, usize),
    params: &mut Params,
) {
    params.push(("rule", keyword(rule)));
    if let Some(name) = name {
        params.push(("tag", sender_data(name)));
    }
    params.push(("offset", count(base + offset)));
}

/// Pushes the rule `missing_tag` and the tag `name` that the field lacks.
fn missing_params(name: &str, params: &mut Params) {
    params.push(("rule", keyword("missing_tag")));
    params.push(("missing", keyword(name)));
}

/// Pushes `rule`, which the tag `name` of the field breaks as a whole.
fn named_rule(rule: &str, name: &str, params: &mut Params) {
    params.push(("rule", keyword(rule)));
    params.push(("tag", sender_data(name.as_bytes())));
}

/// The ABNF name of the `i=`, `m=` or `t=` value, by draft-12 §10.1, §10.2 and §10.4.
fn number_rule(tag: NumberTag) -> &'static str {
    match tag {
        NumberTag::Sequence => "sig-i-tag",
        NumberTag::Instance => "sig-m-tag",
        NumberTag::Timestamp => "sig-t-tag",
    }
}

/// The keyword of the rule that an `s=` value broke, by the ABNF of draft-12 §10.9, and the
/// offset in the value where it broke it.
fn signatures_rule(error: &GroupsError) -> (&'static str, usize) {
    match error {
        GroupsError::Algorithm(at) => ("sig-name", *at),
        GroupsError::Selector(at) => ("selector", *at),
        GroupsError::Colon(at) => ("sig-set", *at),
        GroupsError::Separator(at) => ("sig-any", *at),
        GroupsError::Value(error) => ("base64string", base64_offset(error)),
        GroupsError::Repeat(name) => ("duplicate_selector", name.start),
    }
}

/// The ABNF name in RFC 5321 §4.1.2 and §4.1.3 of the rule that a path broke.
pub(super) fn path_rule(rule: PathRule) -> &'static str {
    match rule {
        // `ehlo` ends a HELO name, and the path readers give it for no octet.
        PathRule::Path | PathRule::Ehlo => "Path",
        PathRule::Mailbox => "Mailbox",
        PathRule::DotString => "Dot-string",
        PathRule::QuotedString => "Quoted-string",
        PathRule::Domain => "Domain",
        PathRule::AddressLiteral => "address-literal",
        PathRule::Ip(IpRule::Number) => "Snum",
        PathRule::Ip(IpRule::Ipv4) => "IPv4-address-literal",
        PathRule::Ip(IpRule::Group) => "IPv6-hex",
        PathRule::Ip(IpRule::Ipv6) => "IPv6-addr",
    }
}

/// The keyword of the rule that an `h=` value broke, by the ABNF of draft-12 §9.3, and the
/// offset in the value where it broke it.
pub(crate) fn hashes_rule(error: &GroupsError) -> (&'static str, usize) {
    match error {
        GroupsError::Algorithm(at) => ("hash-name", *at),
        // `h=` holds no selector, so its decoder gives this rule for no octet.
        GroupsError::Selector(at) | GroupsError::Colon(at) => ("hash-set", *at),
        GroupsError::Separator(at) => ("hash-any", *at),
        GroupsError::Value(error) => ("base64string", base64_offset(error)),
        GroupsError::Repeat(name) => ("duplicate_algorithm", name.start),
    }
}

/// Pushes the parameters of an `r=` value that doesn't decode, which starts at `start` in the
/// raw field.
fn recipes_params(start: usize, error: &RecipeError, params: &mut Params) {
    let (name, value, at) = match error {
        RecipeError::Value(error) => {
            params.push(("rule", keyword("base64string")));
            params.push(("tag", sender_data(b"r")));
            params.push(("offset", count(start + base64_offset(error))));
            return;
        }
        RecipeError::Size(_) => {
            params.push(("limit", keyword("recipe_size")));
            params.push(("tag", sender_data(b"r")));
            return;
        }
        RecipeError::Json(at) => ("rule", "JSON-text", *at),
        RecipeError::Depth(at) => ("limit", "recipe_depth", *at),
        RecipeError::Object(at) => ("rule", "object", *at),
    };
    params.push((name, keyword(value)));
    params.push(("tag", sender_data(b"r")));
    params.push(("json_offset", count(at)));
}

/// Pushes the parameters of recipes that break the schema of draft-12 §5 or the rules of §5.1
/// and §5.2.
fn recipe_params(fault: &recipe::Fault, params: &mut Params) {
    let Some(rule) = recipe_rule(fault) else {
        params.push(("limit", keyword("recipe_step_count")));
        params.push(("tag", sender_data(b"r")));
        return;
    };
    params.push(("rule", keyword(rule)));
    params.push(("tag", sender_data(b"r")));
    if let recipe::Fault::Step { written, .. } = fault {
        params.push(("step", sender_data(written.as_bytes())));
    }
}

/// The keyword of the rule that `fault` broke, or `None` for the limit `recipe_step_count`.
pub(crate) fn recipe_rule(fault: &recipe::Fault) -> Option<&'static str> {
    match fault {
        recipe::Fault::Empty => Some("no_recipe"),
        recipe::Fault::Header => Some("header_recipes"),
        recipe::Fault::Body => Some("body_recipe"),
        recipe::Fault::UppercaseKey => Some("uppercase_key"),
        recipe::Fault::FieldName => Some("field_name"),
        recipe::Fault::Unsigned => Some("unsigned_field"),
        recipe::Fault::Step { .. } => Some("recipe_step"),
        recipe::Fault::StepCount => None,
    }
}

/// The offset in the value where `error` broke a rule of the base64 decoder.
pub(crate) fn base64_offset(error: &Base64Error) -> usize {
    match error {
        Base64Error::Syntax(at) | Base64Error::Padding(at) | Base64Error::PadBits(at) => *at,
    }
}

/// Records a `dkim2.tag` below `field_position`, the position of `dkim2.field`, for each tag of
/// `list`, in the order of the field (PAR-002).
fn record_tags(
    recorder: &mut Recorder,
    field_position: &[u64],
    (field, base): (&[u8], usize),
    list: &TagList,
) {
    let mut position = field_position.to_vec();
    for (index, tag) in list.tags().iter().enumerate() {
        let (Some(name), Some(value)) = (field.get(tag.name.clone()), field.get(tag.value.clone()))
        else {
            continue;
        };
        let params = [
            ("name", sender_data(name)),
            ("value", sender_data(value)),
            ("start", count(base + tag.value.start)),
            ("end", count(base + tag.value.end)),
        ];
        position.truncate(field_position.len());
        position.push(FIRST_TAG + wide(index));
        recorder.record(&step(&position, &Dkim2Code::Tag, None, &params, &[], false));
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::record_fields;
    use crate::dkim2::fields::set::read;
    use crate::header::section::split;
    use crate::json::{self, Json};
    use crate::trace::recorder::Recorder;
    use crate::trace::{event_position, split_records};
    use crate::{Level, Limits};

    /// The events of a trace, with their positions.
    pub(crate) type Events = Vec<(Vec<u64>, String)>;

    /// A DKIM2-Signature field with `i=1` and `m=<instance>`, valid otherwise.
    fn signature(instance: &str) -> String {
        let tags = "t=1700000000; d=void.test; s=one:rsa-sha256:AAAA; mf=PD4=";
        format!("DKIM2-Signature: i=1; m={instance}; {tags}; rt=PGJAdm9pZC50ZXN0Pg==\r\n")
    }

    /// A DKIM2-Signature field with every tag that draft-12 §10 requires: `mf=` holds `<>`, and
    /// `rt=` `<b@void.test>`. Its value starts at byte 16 of the raw field.
    const SIGNED: &str = concat!(
        " i=1; m=1; t=1700000000; d=void.test; s=one:rsa-sha256:AAAA; ",
        "mf=PD4=; rt=PGJAdm9pZC50ZXN0Pg=="
    );

    /// The DKIM2-Signature field `DKIM2-Signature:<value>`.
    fn signed(value: &str) -> String {
        format!("DKIM2-Signature:{value}\r\n")
    }

    /// The Message-Instance field `Message-Instance:<value>`.
    fn instance(value: &str) -> String {
        format!("Message-Instance:{value}\r\n")
    }

    /// The steps that reading `fields` under a From field records.
    fn steps(fields: &[String]) -> Events {
        steps_within(fields, &Limits::default())
    }

    /// The steps that reading `fields` under a From field with `limits` records.
    fn steps_within(fields: &[String], limits: &Limits) -> Events {
        let raw = format!("From: a@void.test\r\n{}", fields.concat());
        let section = split(raw.as_bytes());
        let fields = read(raw.as_bytes(), &section, limits);
        let mut recorder = Recorder::new(Level::Full, None, 1 << 20);
        let source = (raw.as_bytes(), &section);
        let fields = match &fields {
            Ok(Some(fields)) => Ok(fields),
            Ok(None) => panic!("no DKIM2 field"),
            Err(invalid) => Err(invalid),
        };
        record_fields(&mut recorder, &[4, 1], source, limits, fields);
        events(&mut recorder)
    }

    /// The events that `recorder` holds, once finished.
    pub(crate) fn events(recorder: &mut Recorder) -> Events {
        recorder.finish();
        let mut buffer = vec![0_u8; 1 << 16];
        let length = recorder.read(&mut buffer);
        let mut events = Vec::new();
        for (offset, event) in split_records(&buffer[..length]).unwrap() {
            let position = event_position(event, offset, 16).unwrap().path;
            events.push((position, String::from_utf8(event.to_vec()).unwrap()));
        }
        events
    }

    /// The event at `position`, if there is one.
    pub(crate) fn at<'e>(events: &'e Events, position: &[u64]) -> Option<&'e str> {
        for (at, event) in events {
            if at == position {
                return Some(event);
            }
        }
        None
    }

    /// The event at `position`, which must have the code and the outcome of `step` and the
    /// parameters `params`, a JSON object whose members come in the order the code's entry
    /// lists them, or `{}` for none. Parsed JSON keeps the order of an object's members.
    pub(crate) fn has(events: &Events, position: &[u64], step: (&str, &str), params: &str) {
        let (code, outcome) = step;
        has_step(events, position, (code, Some(outcome)), params);
    }

    /// The event at `position`, which must have the code of `step`, its outcome or none, and the
    /// parameters `params`, as [`has`] reads them.
    pub(crate) fn has_step(
        events: &Events,
        position: &[u64],
        step: (&str, Option<&str>),
        params: &str,
    ) {
        let Some(event) = at(events, position) else {
            panic!("no event at {position:?}: {events:?}");
        };
        // Each record of a trace is RS, the event, then LF (RFC 7464 §2.2).
        let text = event.trim_matches(['\x1e', '\n']);
        let Ok(Json::Object(members)) = json::read(text.as_bytes(), 16) else {
            panic!("{position:?} isn't an object: {event}");
        };
        let (mut code, mut outcome, mut found) = (None, None, Json::Object(Vec::new()));
        for (name, value) in members {
            match (name.as_str(), value) {
                ("code", Json::String(text)) => code = Some(text),
                ("outcome", Json::String(text)) => outcome = Some(text),
                ("params", value) => found = value,
                _ => {}
            }
        }
        let (code, outcome) = (code.as_deref(), outcome.as_deref());
        assert_eq!((code, outcome), (Some(step.0), step.1), "{event}");
        assert_eq!(found, json::read(params.as_bytes(), 16).unwrap(), "{event}");
    }

    /// The event at `position`, which must hold each of `parts` and lack each of `absent`.
    pub(crate) fn holds(events: &Events, position: &[u64], parts: &[&str], absent: &[&str]) {
        let Some(event) = at(events, position) else {
            panic!("no event at {position:?}: {events:?}");
        };
        for part in parts {
            assert!(event.contains(part), "{position:?} lacks {part}: {event}");
        }
        for part in absent {
            assert!(!event.contains(part), "{position:?} holds {part}: {event}");
        }
    }

    /// TRC-002, PAR-002, DK2-004, draft-12 §8, §14.2: each field gets its kind, its number and
    /// a tag step for each tag in the raw field, counted from the top over both kinds
    /// (STEP-186).
    #[test]
    fn step_186_valid_fields() {
        let fields = [signature("1"), instance(" m=1; h=sha256:AAAA:BBBB")];
        let events = steps(&fields);
        let valid = r#""code":"dkim2.fields","outcome":"valid""#;
        holds(&events, &[4, 1], &[valid], &["params"]);
        let signed = r#""outcome":"valid","params":{"kind":"signature","number":"1"}"#;
        let cite = r#""draft-ietf-dkim-dkim2-spec-12 §10"]"#;
        holds(&events, &[4, 1, 1], &[signed, cite], &[]);
        let field = r#""outcome":"valid","params":{"kind":"message_instance","number":"1"}"#;
        holds(&events, &[4, 1, 2], &[field], &[]);
        let tag_m = r#""name":{"text":"m","from":["sender"]},"value":{"text":"1","from":["sender"]},"start":20,"end":21"#;
        holds(&events, &[4, 1, 2, 1], &[tag_m], &[]);
        let tag_h = r#""text":"sha256:AAAA:BBBB","from":["sender"]},"start":25,"end":41"#;
        holds(&events, &[4, 1, 2, 2], &[tag_h], &[]);
        assert!(at(&events, &[4, 1, 2, 3]).is_none());
    }

    /// DK2-003, TRC-003, draft-12 §9, §10, RFC 5322 §3.6: each kind of field that isn't in
    /// descending order from the top gets a caution after the fields, and no other kind does.
    #[test]
    fn dv2_008_a_caution_for_fields_out_of_order() {
        const CODE: (&str, Option<&str>) = ("dkim2.caution.field_order", None);
        const INSTANCES: &str = r#"{"kind":"message_instance"}"#;
        const SIGNATURES: &str = r#"{"kind":"signature"}"#;
        let first = instance(" m=1; h=sha256:AAAA:BBBB");
        let second = instance(" m=2; h=sha256:AAAA:BBBB");
        let third = instance(" m=3; h=sha256:AAAA:BBBB");
        let older = signed(&SIGNED.replace("m=1", "m=3"));
        let newer = signed(&SIGNED.replace("i=1; m=1", "i=2; m=3"));

        let mixed = [&first, &third, &second, &older, &newer].map(String::clone);
        let events = steps(&mixed);
        has(&events, &[4, 1], ("dkim2.fields", "valid"), "{}");
        has_step(&events, &[4, 1, 6], CODE, INSTANCES);
        has_step(&events, &[4, 1, 7], CODE, SIGNATURES);
        let kind = r#""kind":"caution""#;
        let cite = r#""cite":["draft-ietf-dkim-dkim2-spec-12 §9","RFC 5322 §3.6"]"#;
        holds(&events, &[4, 1, 6], &[kind, cite], &[]);
        let cite = r#""cite":["draft-ietf-dkim-dkim2-spec-12 §10","RFC 5322 §3.6"]"#;
        holds(&events, &[4, 1, 7], &[kind, cite], &[]);

        let instances_in_order = [&third, &second, &first, &older, &newer].map(String::clone);
        let events = steps(&instances_in_order);
        has_step(&events, &[4, 1, 6], CODE, SIGNATURES);
        assert!(at(&events, &[4, 1, 7]).is_none(), "{events:?}");

        let events = steps(&[third, second, first, newer, older]);
        assert!(at(&events, &[4, 1, 5]).is_some(), "{events:?}");
        assert!(at(&events, &[4, 1, 6]).is_none(), "{events:?}");
    }

    /// DK2-013, draft-12 §9.3, §14.2: a field that fails its own checks carries its string,
    /// and `dkim2.fields` names it by its place among the fields of both kinds. A field that
    /// `fields::set::read` never reached still gets its own outcome (STEP-187).
    #[test]
    fn step_187_a_field_fails() {
        let failing = instance(" m=1; h=sha256:AAAA:BBBB,sha256:CCCC:DDDD");
        let events = steps(core::slice::from_ref(&failing));
        let number = r#""outcome":"permerror","params":{"kind":"message_instance","number":"1","#;
        let text = r#""draft_text":{"text":"PERMERROR: Message-Instance m=1 has a duplicate hash algorithm""#;
        holds(&events, &[4, 1, 1], &[number, text], &[]);
        assert!(at(&events, &[4, 1, 1, 2]).is_some());
        let fields = r#""outcome":"permerror","params":{"field":1}"#;
        holds(&events, &[4, 1], &[fields], &["draft_text"]);
        let events = steps(&[signature("1"), failing]);
        holds(&events, &[4, 1], &[r#""params":{"field":2}"#], &[]);
        holds(&events, &[4, 1, 1], &[r#""outcome":"valid""#], &[]);
    }

    /// PAR-001, DK2-013, ADR 0080, draft-12 §8: a field whose tag list doesn't parse has no
    /// number, no string and no tag step (STEP-188).
    #[test]
    fn step_188_the_tag_list_fails() {
        let events = steps(&[instance(" m=1; h")]);
        let field = r#""outcome":"permerror","params":{"kind":"message_instance","#;
        holds(&events, &[4, 1, 1], &[field], &["number", "draft_text"]);
        // The root event, `dkim2.fields` and `dkim2.field`.
        assert_eq!(events.len(), 3, "{events:?}");
    }

    /// DK2-013, draft-12 §9.1, §14.2: fields that each pass and break the numbering together
    /// give the rule, the number and the string on `dkim2.fields` (STEP-189).
    #[test]
    fn step_189_the_numbering_fails() {
        let fields = [instance(" m=2; h=sha256:AAAA:BBBB"), signature("2")];
        let events = steps(&fields);
        holds(&events, &[4, 1, 1], &[r#""outcome":"valid""#], &[]);
        holds(&events, &[4, 1, 2], &[r#""outcome":"valid""#], &[]);
        let rule = r#""rule":"instance_missing","number":"1","draft_text":{"text":"PERMERROR: Message-Instance m=1 missing""#;
        let cite =
            r#""cite":["draft-ietf-dkim-dkim2-spec-12 §14.2","draft-ietf-dkim-dkim2-spec-12 §9.1""#;
        let parts = [r#""outcome":"permerror""#, rule, cite];
        holds(&events, &[4, 1], &parts, &[r#""field":"#]);
    }

    /// SAF-002, DK2-013, draft-12 §14.2: a count over its limit leaves every field unread
    /// (STEP-190).
    #[test]
    fn step_190_a_count_limit() {
        let limits = Limits {
            message_instance_count: 1,
            ..Limits::default()
        };
        let one = instance(" m=1; h=sha256:AAAA:BBBB");
        let events = steps_within(&[one.clone(), one], &limits);
        let limit = r#""outcome":"permerror","params":{"limit":"message_instance_count"}"#;
        holds(&events, &[4, 1], &[limit], &["draft_text"]);
        // The root event and `dkim2.fields`.
        assert_eq!(events.len(), 2, "{events:?}");
    }

    /// SAF-002, DK2-013, ADR 0147: a count of signatures over its limit comes after the step of
    /// each field (STEP-291).
    #[test]
    fn step_291_the_limit_on_signatures() {
        let limits = Limits {
            dkim2_sig_set_count: 1,
            ..Limits::default()
        };
        let sets = "s=one:rsa-sha256:AAAA,two:rsa-sha256:AAAA;";
        let signature = signature("1").replace("s=one:rsa-sha256:AAAA;", sets);
        let events = steps_within(&[instance(" m=1; h=sha256:AAAA:BBBB"), signature], &limits);
        holds(&events, &[4, 1, 1], &[r#""outcome":"valid""#], &[]);
        holds(&events, &[4, 1, 2], &[r#""outcome":"valid""#], &[]);
        let limit = r#""outcome":"permerror","params":{"limit":"dkim2_sig_set_count"}"#;
        holds(&events, &[4, 1], &[limit], &["draft_text"]);
    }

    /// PAR-001, DK2-013, draft-12 §8, §9, §9.3: a Message-Instance field that fails names the
    /// rule, the tag and the offset in the raw field, or the tag it lacks (STEP-191).
    #[test]
    fn step_191_the_rule_a_field_broke() {
        let cases = [
            (
                " m=1; h=sha256:AAAA:BBBB,sha256:CCCC:DDDD",
                r#""rule":"duplicate_algorithm","tag":{"text":"h","from":["sender"]},"offset":42,"draft_text""#,
            ),
            (" m=1; h", r#""rule":"tag-spec","offset":24}"#),
            (
                " h=sha256:AAAA:BBBB",
                r#""params":{"kind":"message_instance","rule":"missing_tag","missing":"m"}"#,
            ),
        ];
        for (value, rule) in cases {
            let events = steps(&[instance(value)]);
            holds(&events, &[4, 1, 1], &[rule], &[]);
        }
    }

    /// SAF-002, DK2-007, draft-12 §5, §9.2, §14.2: recipes that break RFC 8259, a step that
    /// breaks the schema and a recipe over `recipe_step_count`, each citing §9.2 for `r=` and
    /// the last two §5 for the schema (STEP-192).
    #[test]
    fn step_192_recipe_faults() {
        let one_step = Limits {
            recipe_step_count: 1,
            ..Limits::default()
        };
        let tag = r#""tag":{"text":"r","from":["sender"]}"#;
        let prefix = "PERMERROR: Message-Instance m=1";
        let step = r#""step":{"text":"{\"c\":[1]}""#;
        let value = r#""draft-ietf-dkim-dkim2-spec-12 §9.2"]"#;
        let schema = r#""draft-ietf-dkim-dkim2-spec-12 §9.2","draft-ietf-dkim-dkim2-spec-12 §5"]"#;
        let cases = [
            (
                "eyJiIjo=",
                &Limits::default(),
                r#""rule":"JSON-text","#,
                r#""json_offset":5,"#,
                "contains invalid JSON",
                value,
            ),
            (
                "eyJiIjpbeyJjIjpbMV19XX0=",
                &Limits::default(),
                r#""rule":"recipe_step","#,
                step,
                r#"recipe {\"c\":[1]} is invalid"#,
                schema,
            ),
            (
                "eyJiIjpbeyJjIjpbMSwxXX0seyJjIjpbMiwyXX1dfQ==",
                &one_step,
                r#""limit":"recipe_step_count","#,
                tag,
                "JSON is unacceptably complex",
                schema,
            ),
        ];
        for (recipe, limits, rule, detail, text, cite) in cases {
            let field = instance(&format!(" m=1; h=sha256:AAAA:BBBB; r={recipe}"));
            let events = steps_within(&[field], limits);
            let text = format!("{prefix} {text}");
            let parts = [rule, tag, detail, text.as_str(), cite];
            holds(&events, &[4, 1, 1], &parts, &[r#""offset":"#]);
        }
    }

    /// PAR-001, SAF-002, DK2-007, draft-12 §5, §8, §9: each other rule of a Message-Instance
    /// field gives its keyword, with the offset in the raw field or in the JSON (STEP-193).
    #[test]
    fn step_193_each_rule_keyword() {
        let hashes = " m=1; h=sha256:AAAA:BBBB";
        let all = Limits::default();
        let size = Limits {
            recipe_size: 1,
            ..Limits::default()
        };
        let depth = Limits {
            recipe_depth: 2,
            ..Limits::default()
        };
        let cases = [
            (
                " m=1; m=1; h=sha256:AAAA:BBBB",
                &all,
                r#""duplicate","tag":{"text":"m","from":["sender"]},"offset":23"#,
            ),
            (
                " M=1; h=sha256:AAAA:BBBB",
                &all,
                r#""uppercase_name","tag":{"text":"M","from":["sender"]},"offset":18"#,
            ),
            (
                " m=x; h=sha256:AAAA:BBBB",
                &all,
                r#""mi-m-tag","tag":{"text":"m","from":["sender"]},"offset":20"#,
            ),
            (
                " m=1; h=:AAAA:BBBB",
                &all,
                r#""hash-name","tag":{"text":"h","from":["sender"]},"offset":25"#,
            ),
            (
                " m=1; h=sha256:AAA:BBBB",
                &all,
                r#""base64string","tag":{"text":"h","from":["sender"]},"offset":35"#,
            ),
            (
                "; r=eyJiIjo",
                &all,
                r#""base64string","tag":{"text":"r","from":["sender"]},"offset":52"#,
            ),
            ("; r=eyJiIjo=", &size, r#""limit":"recipe_size","tag""#),
            (
                "; r=eyJiIjpbW11dfQ==",
                &depth,
                r#""limit":"recipe_depth","tag":{"text":"r","from":["sender"]},"json_offset":6"#,
            ),
            (
                "; r=MQ==",
                &all,
                r#""object","tag":{"text":"r","from":["sender"]},"json_offset":0"#,
            ),
            ("; r=e30=", &all, r#""rule":"no_recipe","tag""#),
            ("; r=eyJoIjoxfQ==", &all, r#""rule":"header_recipes","tag""#),
            ("; r=eyJiIjoxfQ==", &all, r#""rule":"body_recipe","tag""#),
            ("; r=eyJCIjpbXX0=", &all, r#""rule":"uppercase_key","tag""#),
            (
                "; r=eyJoIjp7ImEgYiI6W119fQ==",
                &all,
                r#""rule":"field_name","tag""#,
            ),
            (
                "; r=eyJoIjp7InJlY2VpdmVkIjpbeyJjIjpbMSwxXX1dfX0=",
                &all,
                r#""rule":"unsigned_field","tag""#,
            ),
        ];
        for (value, limits, rule) in cases {
            let value = match value.strip_prefix(';') {
                Some(recipe) => format!("{hashes};{recipe}"),
                None => value.to_owned(),
            };
            let events = steps_within(&[instance(&value)], limits);
            holds(&events, &[4, 1, 1], &[rule], &[]);
        }
    }

    /// PAR-001, DK2-013, draft-12 §8, §10, §10.9: a DKIM2-Signature field that breaks a rule of
    /// its value names the rule, the tag and the offset in the raw field (STEP-194).
    #[test]
    fn step_194_signature_rule_keywords() {
        let nonce = format!("Pg==; n={}", "a".repeat(65));
        let nd = "nd=a..test";
        let selectors = "AAAA|one:ed25519-sha256:BBBB";
        let cases = [
            ("i=1; ", "i=1; i=1; ", "duplicate", "i", 22),
            (" i=1", " I=1", "uppercase_name", "I", 17),
            ("i=1", "i=x", "sig-i-tag", "i", 19),
            ("m=1", "m=x", "sig-m-tag", "m", 24),
            ("t=1700000000", "t=17x", "sig-t-tag", "t", 31),
            ("d=void.test", "d=void..test", "Domain", "d", 48),
            ("mf=PD4=; rt=PGJAdm9pZC50ZXN0Pg==", nd, "Domain", "nd", 82),
            ("s=one:rsa-sha256", "s=one:", "sig-name", "s", 60),
            ("s=one", "s=", "selector", "s", 56),
            ("s=one:rsa-sha256:AAAA", "s=one", "sig-set", "s", 59),
            ("AAAA", "AAAA:", "sig-any", "s", 75),
            ("AAAA", "AAA", "base64string", "s", 74),
            ("AAAA", selectors, "duplicate_selector", "s", 76),
            ("Pg==", nonce.as_str(), "nonce-value", "n", 177),
            ("Pg==", "Pg==; f=,", "sig-f-tag-data", "f", 113),
            ("Pg==", "Pg==; f=feedback feedhere", "sig-f-tag", "f", 122),
            ("mf=PD4=", "mf=PD4", "base64string", "mf", 83),
            ("Pg==", "Pg==,PGJ", "base64string", "rt", 113),
        ];
        let permerror = r#""outcome":"permerror""#;
        for (from, to, rule, tag, offset) in cases {
            let events = steps(&[signed(&SIGNED.replace(from, to))]);
            let part = format!(
                r#""rule":"{rule}","tag":{{"text":"{tag}","from":["sender"]}},"offset":{offset}"#
            );
            holds(&events, &[4, 1, 1], &[permerror, &part], &[]);
        }
    }

    /// PAR-001, ADS-001, draft-12 §10.5, §10.6, RFC 5321 §4.1.2, §4.1.3: a path of `mf=` or `rt=`
    /// that decodes but breaks RFC 5321 names the rule, the tag, the path and the offset in it,
    /// and cites RFC 5321 (STEP-195).
    #[test]
    fn step_195_a_path_that_breaks_rfc_5321() {
        let cases = [
            ("mf=PD4=", "mf=PGFAPg==", "Domain", "mf", "<a@>", 3),
            (
                "mf=PD4=",
                "mf=YUB2b2lkLnRlc3Q=",
                "Path",
                "mf",
                "a@void.test",
                0,
            ),
            (
                "PD4=",
                "PGFAWzEuMi4zXT4=",
                "IPv4-address-literal",
                "mf",
                "<a@[1.2.3]>",
                9,
            ),
            ("Pg==", "Pg==,PGFAPg==", "Domain", "rt", "<a@>", 3),
        ];
        let cite = r#""draft-ietf-dkim-dkim2-spec-12 §10","RFC 5321 §4.1.2"]"#;
        for (from, to, rule, tag, path, offset) in cases {
            let events = steps(&[signed(&SIGNED.replace(from, to))]);
            let part = format!(
                r#""rule":"{rule}","tag":{{"text":"{tag}","from":["sender"]}},"path":{{"text":"{path}","from":["sender"]}},"path_offset":{offset}"#
            );
            holds(&events, &[4, 1, 1], &[&part, cite], &[r#""offset":"#]);
        }
    }

    /// SAF-002, DK2-013, draft-12 §10, §10.7, §12.5: the limits of a DKIM2-Signature field name
    /// their tag, and a field that lacks a tag, has a tag it must not, or carries the exploded
    /// flag at `i=1` names the rule without an offset (STEP-196).
    #[test]
    fn step_196_limits_and_tags() {
        let one_path = Limits {
            rt_entry_count: 1,
            ..Limits::default()
        };
        let short = Limits {
            address_size: 12,
            ..Limits::default()
        };
        let all = Limits::default();
        let two = "Pg==,PGNAdm9pZC50ZXN0Pg==";
        let cases = [
            ("Pg==", two, &one_path, "limit", "rt_entry_count", "rt"),
            (
                "PD4=",
                "PGFAdm9pZC50ZXN0Pg==",
                &short,
                "limit",
                "address_size",
                "mf",
            ),
            ("PD4=", "PD4=", &short, "limit", "address_size", "rt"),
            (
                "Pg==",
                "Pg==; nd=void.test",
                &all,
                "rule",
                "unexpected_tag",
                "mf",
            ),
            (
                "Pg==",
                "Pg==; f=exploded",
                &all,
                "rule",
                "exploded_first",
                "f",
            ),
        ];
        for (from, to, limits, key, name, tag) in cases {
            let events = steps_within(&[signed(&SIGNED.replace(from, to))], limits);
            let part = format!(r#""{key}":"{name}","tag":{{"text":"{tag}","#);
            holds(&events, &[4, 1, 1], &[&part], &[r#""offset":"#]);
        }
        let events = steps(&[signed(&SIGNED.replace("t=1700000000; ", ""))]);
        let missing = r#""rule":"missing_tag","missing":"t","#;
        holds(&events, &[4, 1, 1], &[missing], &[r#""offset":"#]);
        let events = steps(&[signed(&SIGNED.replace("Pg==", "Pg==; f=exploded"))]);
        let cite = r#""draft-ietf-dkim-dkim2-spec-12 §10","draft-ietf-dkim-dkim2-spec-12 §12.5"]"#;
        holds(&events, &[4, 1, 1], &[cite], &[]);
    }
}

//! The codes of the `dkim2` area
//! ([Trace codes](https://github.com/photom/assaytrum/blob/main/docs/reference/trace-codes.md#dkim2-verification),
//! [ADR 0112](https://github.com/photom/assaytrum/blob/main/docs/adr/0112-each-context-owns-its-trace-codes-and-a-table-of-their-english-texts-and-the-english-renderer-sits-in-the-application-layer.md)).

use crate::trace::codes::{CodeEntry, ParamType, Text};
use crate::trace::recorder::Code;
use crate::trace::wide;
use crate::trace::writer::Step;
use crate::{Data, EventKind, Parties, Value};

/// The slot of DKIM2 verification under the root
/// ([Trace codes](https://github.com/photom/assaytrum/blob/main/docs/reference/trace-codes.md#slots-under-the-root)).
pub(crate) const SLOT: u64 = 4;

/// A code of the `dkim2` area.
pub(crate) enum Dkim2Code {
    /// `dkim2.verify`: DKIM2 verification of the message (draft-12 §14).
    Verify,
    /// `dkim2.fields`: the checks of draft-12 §14.2.
    Fields,
    /// `dkim2.field`: one Message-Instance or DKIM2-Signature field.
    Field,
    /// `dkim2.tag`: one tag of a field.
    Tag,
    /// `dkim2.timestamps`: the checks of draft-12 §14.3.
    Timestamps,
    /// `dkim2.timestamp`: the `t=` of one DKIM2-Signature field.
    Timestamp,
    /// `dkim2.custody`: the chain of custody of draft-12 §14.4.
    Custody,
    /// `dkim2.envelope`: the envelope against the highest signature.
    Envelope,
    /// `dkim2.domain_match`: `d=` against `mf=` of one signature.
    DomainMatch,
    /// `dkim2.link`: one signature against the one below it.
    Link,
    /// `dkim2.signatures`: the signatures of draft-12 §14.6.
    Signatures,
    /// `dkim2.signature`: one DKIM2-Signature field.
    Signature,
    /// `dkim2.sig_set`: one sig-set of a DKIM2-Signature.
    SigSet,
    /// `dkim2.key`: the key of one sig-set's selector.
    Key,
    /// `dkim2.key_record`: one TXT record at a selector.
    KeyRecord,
    /// `dkim2.hashes`: the hashes of every Message-Instance.
    Hashes,
    /// `dkim2.instance`: one Message-Instance field.
    Instance,
    /// `dkim2.header_hash`: the header hash of one version.
    HeaderHash,
    /// `dkim2.taken_field`: one field that a header hash took.
    TakenField,
    /// `dkim2.left_out_line`: one line of the header section that a header hash left out.
    LeftOutLine,
    /// `dkim2.body_hash`: the body hash of one version.
    BodyHash,
    /// `dkim2.hash_set`: one hash-set of a Message-Instance.
    HashSet,
    /// `dkim2.recipe`: one recipe of a Message-Instance.
    Recipe,
    /// `dkim2.recipe_step`: one step of a recipe.
    RecipeStep,
    /// `dkim2.raw_line`: a `c` step copied an empty line at the end of the raw body (ADR 0008).
    RawLine,
    /// `dkim2.added_line_ending`: a `c` step copied a last line with no CRLF (ADR 0087).
    AddedLineEnding,
    /// `dkim2.from`: the From check of draft-12 §14.8.
    From,
    /// `dkim2.from_version`: the From fields of one version.
    FromVersion,
    /// `dkim2.policy`: the Domain Policy Record of a From domain.
    Policy,
    /// `dkim2.policy_record`: one TXT record of the policy question.
    PolicyRecord,
    /// `dkim2.result`: the output state of draft-12 §14.1.
    Result,
    /// `dkim2.null_recipe`: one Message-Instance with a null body recipe, with the signing domain
    /// for the change (draft-12 §11.2).
    NullRecipe,
    /// `dkim2.caution.field_order`: DKIM2 fields of one kind that aren't in descending order.
    FieldOrder,
    /// `dkim2.caution.not_a_field`: a line of the header section that isn't a header field.
    NotAField,
    /// `dkim2.sign`: DKIM2 signing of the message (draft-12 §12).
    Sign,
    /// `dkim2.sign.instance`: the new Message-Instance field (draft-12 §12.1).
    SignInstance,
    /// `dkim2.sign.signature`: the new DKIM2-Signature field (draft-12 §12.8).
    SignSignature,
    /// `dkim2.sign.sig_set`: what one signer gave for its sig-set (SGN-004).
    SignSigSet,
    /// `dkim2.hint.quoted_local_part`: two local parts that differ only in quoting.
    QuotedLocalPart,
}

/// The entries of the `dkim2` codes, in the order of the page.
pub(crate) const DKIM2_CODES: &[CodeEntry] = &[
    CodeEntry {
        code: "dkim2.verify",
        params: &[
            ("instances", ParamType::Count),
            ("signatures", ParamType::Count),
            ("limit", ParamType::Keyword),
        ],
    },
    CodeEntry {
        code: "dkim2.fields",
        params: &[
            ("field", ParamType::Count),
            ("rule", ParamType::Keyword),
            ("number", ParamType::Number),
            ("draft_text", ParamType::Data),
            ("limit", ParamType::Keyword),
        ],
    },
    CodeEntry {
        code: "dkim2.field",
        params: &[
            ("kind", ParamType::Keyword),
            ("number", ParamType::Number),
            ("rule", ParamType::Keyword),
            ("limit", ParamType::Keyword),
            ("tag", ParamType::Data),
            ("missing", ParamType::Keyword),
            ("offset", ParamType::Count),
            ("json_offset", ParamType::Count),
            ("step", ParamType::Data),
            ("path", ParamType::Data),
            ("path_offset", ParamType::Count),
            ("draft_text", ParamType::Data),
        ],
    },
    CodeEntry {
        code: "dkim2.tag",
        params: &[
            ("name", ParamType::Data),
            ("value", ParamType::Data),
            ("start", ParamType::Count),
            ("end", ParamType::Count),
        ],
    },
    CodeEntry {
        code: "dkim2.timestamps",
        params: &[("time", ParamType::Count), ("signature", ParamType::Count)],
    },
    CodeEntry {
        code: "dkim2.timestamp",
        params: &[
            ("number", ParamType::Number),
            ("t", ParamType::Number),
            ("stale", ParamType::Keyword),
            ("draft_text", ParamType::Data),
            ("would", ParamType::Keyword),
        ],
    },
    CodeEntry {
        code: "dkim2.custody",
        params: &[("check", ParamType::Count)],
    },
    CodeEntry {
        code: "dkim2.envelope",
        params: &[
            ("number", ParamType::Number),
            ("next", ParamType::Data),
            ("rule", ParamType::Keyword),
            ("index", ParamType::Count),
            ("sent", ParamType::Data),
            ("path_rule", ParamType::Keyword),
            ("limit", ParamType::Keyword),
            ("path_offset", ParamType::Count),
            ("draft_text", ParamType::Data),
        ],
    },
    CodeEntry {
        code: "dkim2.domain_match",
        params: &[
            ("number", ParamType::Number),
            ("mail_from", ParamType::Data),
            ("domain", ParamType::Data),
            ("draft_text", ParamType::Data),
        ],
    },
    CodeEntry {
        code: "dkim2.link",
        params: &[
            ("number", ParamType::Number),
            ("below", ParamType::Number),
            ("compared", ParamType::Keyword),
            ("draft_text", ParamType::Data),
        ],
    },
    CodeEntry {
        code: "dkim2.signatures",
        params: &[("signature", ParamType::Count)],
    },
    CodeEntry {
        code: "dkim2.signature",
        params: &[
            ("number", ParamType::Number),
            ("set", ParamType::Count),
            ("draft_text", ParamType::Data),
        ],
    },
    CodeEntry {
        code: "dkim2.sig_set",
        params: &[
            ("group", ParamType::Count),
            ("selector", ParamType::Data),
            ("algorithm", ParamType::Data),
            ("problem", ParamType::Keyword),
            ("limit", ParamType::Keyword),
            ("bits", ParamType::Count),
            ("draft_text", ParamType::Data),
        ],
    },
    CodeEntry {
        code: "dkim2.key",
        params: &[
            ("problem", ParamType::Keyword),
            ("limit", ParamType::Keyword),
            ("draft_text", ParamType::Data),
        ],
    },
    CodeEntry {
        code: "dkim2.key_record",
        params: &[
            ("record", ParamType::Data),
            ("problem", ParamType::Keyword),
            ("rule", ParamType::Keyword),
            ("offset", ParamType::Count),
        ],
    },
    CodeEntry {
        code: "dkim2.hashes",
        params: &[("instance", ParamType::Count)],
    },
    CodeEntry {
        code: "dkim2.instance",
        params: &[
            ("number", ParamType::Number),
            ("set", ParamType::Count),
            ("draft_text", ParamType::Data),
        ],
    },
    CodeEntry {
        code: "dkim2.header_hash",
        params: &[("sha256", ParamType::Hash), ("sha512", ParamType::Hash)],
    },
    CodeEntry {
        code: "dkim2.taken_field",
        params: &[
            ("source", ParamType::Keyword),
            ("line", ParamType::Count),
            ("field", ParamType::Data),
        ],
    },
    CodeEntry {
        code: "dkim2.left_out_line",
        params: &[
            ("line", ParamType::Count),
            ("rule", ParamType::Keyword),
            ("name", ParamType::Data),
        ],
    },
    CodeEntry {
        code: "dkim2.body_hash",
        params: &[
            ("sha256", ParamType::Hash),
            ("sha512", ParamType::Hash),
            ("octets", ParamType::Count),
        ],
    },
    CodeEntry {
        code: "dkim2.hash_set",
        params: &[
            ("group", ParamType::Count),
            ("algorithm", ParamType::Data),
            ("header", ParamType::Keyword),
            ("body", ParamType::Keyword),
            ("draft_text", ParamType::Data),
        ],
    },
    CodeEntry {
        code: "dkim2.recipe",
        params: &[("kind", ParamType::Keyword), ("name", ParamType::Data)],
    },
    CodeEntry {
        code: "dkim2.recipe_step",
        params: &[
            ("key", ParamType::Keyword),
            ("start", ParamType::Number),
            ("end", ParamType::Number),
            ("count", ParamType::Count),
        ],
    },
    CodeEntry {
        code: "dkim2.raw_line",
        params: &[("line", ParamType::Count)],
    },
    CodeEntry {
        code: "dkim2.added_line_ending",
        params: &[("line", ParamType::Count)],
    },
    CodeEntry {
        code: "dkim2.from",
        params: &[
            ("version", ParamType::Count),
            ("draft_text", ParamType::Data),
        ],
    },
    CodeEntry {
        code: "dkim2.from_version",
        params: &[
            ("body", ParamType::Keyword),
            ("number", ParamType::Number),
            ("signing_domain", ParamType::Data),
            ("domain", ParamType::Data),
            ("match", ParamType::Keyword),
            ("removed", ParamType::Count),
            ("problem", ParamType::Keyword),
            ("count", ParamType::Count),
            ("unparsable", ParamType::Keyword),
            ("rule", ParamType::Keyword),
            ("limit", ParamType::Keyword),
            ("offset", ParamType::Count),
            ("draft_text", ParamType::Data),
        ],
    },
    CodeEntry {
        code: "dkim2.policy",
        params: &[
            ("policy", ParamType::Keyword),
            ("limit", ParamType::Keyword),
        ],
    },
    CodeEntry {
        code: "dkim2.policy_record",
        params: &[
            ("record", ParamType::Data),
            ("rule", ParamType::Keyword),
            ("offset", ParamType::Count),
        ],
    },
    CodeEntry {
        code: "dkim2.result",
        params: &[
            ("draft_text", ParamType::Data),
            ("limit", ParamType::Keyword),
        ],
    },
    CodeEntry {
        code: "dkim2.null_recipe",
        params: &[
            ("number", ParamType::Number),
            ("signature", ParamType::Number),
            ("domain", ParamType::Data),
        ],
    },
    CodeEntry {
        code: "dkim2.caution.field_order",
        params: &[("kind", ParamType::Keyword)],
    },
    CodeEntry {
        code: "dkim2.caution.not_a_field",
        params: &[("raw", ParamType::Data)],
    },
    CodeEntry {
        code: "dkim2.sign",
        params: &[
            ("signers", ParamType::Count),
            ("error", ParamType::Keyword),
            ("limit", ParamType::Keyword),
        ],
    },
    CodeEntry {
        code: "dkim2.sign.instance",
        params: &[("number", ParamType::Number), ("field", ParamType::Data)],
    },
    CodeEntry {
        code: "dkim2.sign.signature",
        params: &[
            ("number", ParamType::Number),
            ("instance", ParamType::Number),
            ("domain", ParamType::Data),
            ("hash", ParamType::Hash),
            ("set", ParamType::Count),
            ("field", ParamType::Data),
        ],
    },
    CodeEntry {
        code: "dkim2.sign.sig_set",
        params: &[
            ("group", ParamType::Count),
            ("selector", ParamType::Data),
            ("algorithm", ParamType::Keyword),
            ("size", ParamType::Count),
            ("expected", ParamType::Count),
            ("verified", ParamType::Boolean),
        ],
    },
    CodeEntry {
        code: "dkim2.hint.quoted_local_part",
        params: &[("recorded", ParamType::Data), ("envelope", ParamType::Data)],
    },
];

/// The English texts of the `dkim2` codes, in the order of the page.
#[rustfmt::skip]
pub(crate) const DKIM2_TEXTS: &[Text] = &[
    Text("dkim2.verify", &[("outcome", "checked")], "DKIM2 verification. Message-Instance fields: {instances}, DKIM2-Signature fields: {signatures}."),
    Text("dkim2.verify", &[], "A header limit ({limit}) stopped DKIM2 before any field."),
    Text("dkim2.fields", &[("outcome", "valid")], "The DKIM2 fields are valid."),
    Text("dkim2.fields", &[], "DKIM2 field {field} is invalid."),
    Text("dkim2.fields", &[], "The DKIM2 fields break {rule} at {number}."),
    Text("dkim2.fields", &[], "The header section holds more DKIM2 fields than {limit} allows."),
    Text("dkim2.field", &[], "The {kind} field {number}: {outcome}."),
    Text("dkim2.field", &[], "The {kind} field: {outcome}."),
    Text("dkim2.field", &[], " It lacks the tag {missing}."),
    Text("dkim2.field", &[], " It breaks {rule}."),
    Text("dkim2.field", &[], " It goes over {limit}."),
    Text("dkim2.field", &[], " The tag is {tag}."),
    Text("dkim2.field", &[], " The place is byte {offset}."),
    Text("dkim2.field", &[], " The place is byte {json_offset} of the JSON in r=."),
    Text("dkim2.field", &[], " The place is byte {path_offset} of the path."),
    Text("dkim2.tag", &[], "{name}={value}"),
    Text("dkim2.timestamps", &[], "The DKIM2 timestamps at the verification time {time}: {outcome}."),
    Text("dkim2.timestamps", &[], " Child {signature} decided."),
    Text("dkim2.timestamps", &[("outcome", "skipped")], " Time checks are off."),
    Text("dkim2.timestamp", &[("outcome", "skipped")], "Time checks are off. The check would have given {would}."),
    Text("dkim2.timestamp", &[], "The DKIM2-Signature field {number} was made at {t}: {outcome}."),
    Text("dkim2.timestamp", &[], " It is {stale}."),
    Text("dkim2.custody", &[], "The chain of custody: {outcome}."),
    Text("dkim2.custody", &[], " Child {check} decided."),
    Text("dkim2.envelope", &[], "The envelope against the DKIM2-Signature field {number}: {outcome}."),
    Text("dkim2.envelope", &[], " It breaks {rule}."),
    Text("dkim2.envelope", &[], " The value doesn't parse ({path_rule} at byte {path_offset})."),
    Text("dkim2.envelope", &[], " The value goes over {limit}."),
    Text("dkim2.domain_match", &[("outcome", "skipped")], "The DKIM2-Signature field {number} has no domain in mf= to compare."),
    Text("dkim2.domain_match", &[], "The domain of {mail_from} against d={domain} of the DKIM2-Signature field {number}: {outcome}."),
    Text("dkim2.link", &[], "The DKIM2-Signature field {number} against field {below} by {compared}: {outcome}."),
    Text("dkim2.signatures", &[], "The DKIM2 signatures: {outcome}."),
    Text("dkim2.signatures", &[], " Child {signature} decided."),
    Text("dkim2.signature", &[], "The DKIM2-Signature field {number}: {outcome}."),
    Text("dkim2.signature", &[], " Child {set} decided."),
    Text("dkim2.sig_set", &[], "The sig-set {selector} with {algorithm}, in group {group}: {outcome}."),
    Text("dkim2.sig_set", &[], " The problem is {problem}."),
    Text("dkim2.sig_set", &[], " The RSA key of {bits} bits goes over {limit}."),
    Text("dkim2.key", &[], "The key of the selector: {outcome}."),
    Text("dkim2.key", &[], " The problem is {problem}."),
    Text("dkim2.key", &[], " The key question reached the limit {limit}."),
    Text("dkim2.key_record", &[], "The key record {record}: {outcome}."),
    Text("dkim2.key_record", &[], " The problem is {problem}."),
    Text("dkim2.key_record", &[], " It breaks {rule} at byte {offset}."),
    Text("dkim2.hashes", &[], "The DKIM2 hashes: {outcome}."),
    Text("dkim2.hashes", &[], " Child {instance} decided."),
    Text("dkim2.instance", &[("outcome", "skipped")], "A recipe of a higher Message-Instance went past the end, so this version wasn't built."),
    Text("dkim2.instance", &[], "The Message-Instance field {number}: {outcome}."),
    Text("dkim2.instance", &[], " Child {set} decided."),
    Text("dkim2.header_hash", &[], "The header hash of this version is {sha256} with sha256 and {sha512} with sha512."),
    Text("dkim2.taken_field", &[], "The header hash took {field}"),
    Text("dkim2.left_out_line", &[], "Line {line} stays out of the header hash by the rule {rule}."),
    Text("dkim2.body_hash", &[], "The body hash of this version, over {octets} octets, is {sha256} with sha256 and {sha512} with sha512."),
    Text("dkim2.hash_set", &[], "The hash-set {algorithm}, in group {group}: {outcome}."),
    Text("dkim2.recipe", &[("outcome", "null")], "The body recipe is null, so nobody can rebuild the earlier body."),
    Text("dkim2.recipe", &[], "The header recipe for {name}: {outcome}."),
    Text("dkim2.recipe", &[], "The body recipe: {outcome}."),
    Text("dkim2.recipe_step", &[], "The {key} step: {outcome}."),
    Text("dkim2.recipe_step", &[], " It names {start} to {end}."),
    Text("dkim2.recipe_step", &[], " Header fields or body lines that it gave: {count}."),
    Text("dkim2.raw_line", &[], "Recipe line numbers count the raw body, so line {line} exists."),
    Text("dkim2.added_line_ending", &[], "A copy step emits each line with CRLF, so line {line} gets one."),
    Text("dkim2.from", &[], "The From check: {outcome}."),
    Text("dkim2.from", &[], " Child {version} decided."),
    Text("dkim2.from", &[], " The draft gives {draft_text}."),
    Text("dkim2.from_version", &[("outcome", "unchanged")], "The version has the From fields of the version before, so the check doesn't read it."),
    Text("dkim2.from_version", &[("body", "null_recipe")], " Its body recipe is null, which needs no new From field."),
    Text("dkim2.from_version", &[("outcome", "unsigned")], "No DKIM2-Signature field covers the version, so the check doesn't read it."),
    Text("dkim2.from_version", &[], "The From fields against d={signing_domain} of the DKIM2-Signature field {number}: {outcome}."),
    Text("dkim2.from_version", &[("body", "changed")], " The body changed, and the From fields are those of the version before."),
    Text("dkim2.from_version", &[("outcome", "undecided")], " The Domain Policy Record of {domain} decides, and signing doesn't ask for it."),
    Text("dkim2.from_version", &[], " The problem is {problem}."),
    Text("dkim2.from_version", &[], " The From field breaks {rule} at byte {offset}."),
    Text("dkim2.from_version", &[], " The From field goes over {limit} at byte {offset}."),
    Text("dkim2.policy", &[], "The Domain Policy Record of the From domain: {outcome}."),
    Text("dkim2.policy", &[], " The case is {policy}."),
    Text("dkim2.policy", &[], " The policy question reached the limit {limit}."),
    Text("dkim2.policy_record", &[], "The policy record {record}: {outcome}."),
    Text("dkim2.policy_record", &[], " It breaks {rule} at byte {offset}."),
    Text("dkim2.result", &[("outcome", "localpass")], "The DKIM2 result is localpass, which isn't a pass: a null body recipe hides an earlier body."),
    Text("dkim2.result", &[], "The DKIM2 result is {outcome}."),
    Text("dkim2.result", &[], " The draft gives {draft_text}."),
    Text("dkim2.result", &[], " The limit {limit} decided."),
    Text("dkim2.null_recipe", &[], "The Message-Instance field {number} has a null body recipe. The signing domain for the change is {domain}, from the DKIM2-Signature field {signature}."),
    Text("dkim2.caution.field_order", &[], "The {kind} fields don't stand in descending order from the top of the header section, although no system may reorder trace fields."),
    Text("dkim2.caution.not_a_field", &[], "The line isn't a header field, so the DKIM2 header hash leaves it out: {raw}"),
    Text("dkim2.sign", &[], "DKIM2 signing: {outcome}. Signers: {signers}."),
    Text("dkim2.sign", &[], " The error is {error}."),
    Text("dkim2.sign", &[], " The limit is {limit}."),
    Text("dkim2.sign.instance", &[], "The new Message-Instance field {number}: {outcome}."),
    Text("dkim2.sign.instance", &[], " The field to add: {field}"),
    Text("dkim2.sign.signature", &[], "The new DKIM2-Signature field {number} for Message-Instance {instance} and d={domain}: {outcome}."),
    Text("dkim2.sign.signature", &[], " The SHA-256 hash of its signing input is {hash}."),
    Text("dkim2.sign.signature", &[], " Child {set} decided."),
    Text("dkim2.sign.signature", &[], " The field to add: {field}"),
    Text("dkim2.sign.sig_set", &[], "The signer {selector} with {algorithm}, in group {group}: {outcome}."),
    Text("dkim2.sign.sig_set", &[], " The signature has {size} octets, and {expected} are expected."),
    Text("dkim2.hint.quoted_local_part", &[], "The local parts {recorded} and {envelope} differ only in quoting, and RFC 5321 §4.1.2 treats them as one mailbox."),
];

impl Code for Dkim2Code {
    fn text(&self) -> &'static str {
        match self {
            Dkim2Code::Fields => "dkim2.fields",
            Dkim2Code::Field => "dkim2.field",
            Dkim2Code::Tag => "dkim2.tag",
            Dkim2Code::Timestamps => "dkim2.timestamps",
            Dkim2Code::Timestamp => "dkim2.timestamp",
            Dkim2Code::Custody => "dkim2.custody",
            Dkim2Code::Envelope => "dkim2.envelope",
            Dkim2Code::DomainMatch => "dkim2.domain_match",
            Dkim2Code::Link => "dkim2.link",
            Dkim2Code::Signatures => "dkim2.signatures",
            Dkim2Code::Signature => "dkim2.signature",
            Dkim2Code::SigSet => "dkim2.sig_set",
            Dkim2Code::Key => "dkim2.key",
            Dkim2Code::KeyRecord => "dkim2.key_record",
            Dkim2Code::Hashes => "dkim2.hashes",
            Dkim2Code::Instance => "dkim2.instance",
            Dkim2Code::HeaderHash => "dkim2.header_hash",
            Dkim2Code::TakenField => "dkim2.taken_field",
            Dkim2Code::LeftOutLine => "dkim2.left_out_line",
            Dkim2Code::BodyHash => "dkim2.body_hash",
            Dkim2Code::HashSet => "dkim2.hash_set",
            Dkim2Code::Recipe => "dkim2.recipe",
            Dkim2Code::RecipeStep => "dkim2.recipe_step",
            Dkim2Code::RawLine => "dkim2.raw_line",
            Dkim2Code::AddedLineEnding => "dkim2.added_line_ending",
            Dkim2Code::From => "dkim2.from",
            Dkim2Code::FromVersion => "dkim2.from_version",
            Dkim2Code::Policy => "dkim2.policy",
            Dkim2Code::PolicyRecord => "dkim2.policy_record",
            Dkim2Code::Result => "dkim2.result",
            Dkim2Code::NullRecipe => "dkim2.null_recipe",
            Dkim2Code::Verify => "dkim2.verify",
            Dkim2Code::FieldOrder => "dkim2.caution.field_order",
            Dkim2Code::NotAField => "dkim2.caution.not_a_field",
            Dkim2Code::Sign => "dkim2.sign",
            Dkim2Code::SignInstance => "dkim2.sign.instance",
            Dkim2Code::SignSignature => "dkim2.sign.signature",
            Dkim2Code::SignSigSet => "dkim2.sign.sig_set",
            Dkim2Code::QuotedLocalPart => "dkim2.hint.quoted_local_part",
        }
    }
}

/// A fact step of the `dkim2` area.
pub(super) fn step<'a>(
    position: &'a [u64],
    code: &'static Dkim2Code,
    outcome: Option<&'static str>,
    params: &'a [(&'static str, Value)],
    cite: &'a [&'static str],
    decided: bool,
) -> Step<'a> {
    Step {
        position,
        kind: EventKind::Fact,
        code,
        outcome,
        params,
        cite,
        decided,
    }
}

/// A value that the sender controls: it comes from the message or the envelope.
pub(super) const FROM_SENDER: Parties = Parties {
    caller: false,
    dns: false,
    sender: true,
};

/// A value that the signing caller gave.
pub(super) const FROM_CALLER: Parties = Parties {
    caller: true,
    dns: false,
    sender: false,
};

/// `bytes`, from the message or the envelope, as a data value.
pub(super) fn sender_data(bytes: &[u8]) -> Value {
    data(bytes, FROM_SENDER)
}

/// `bytes`, which `from` control, as a data value.
pub(super) fn data(bytes: &[u8], from: Parties) -> Value {
    Value::Data(Data {
        bytes: bytes.to_vec(),
        from,
    })
}

/// `text` as a keyword value.
pub(super) fn keyword(text: &str) -> Value {
    Value::Keyword(text.to_owned())
}

/// `value` as a count value.
pub(super) fn count(value: usize) -> Value {
    Value::Count(wide(value))
}

//! The codes of the `dkim2` area
//! ([Trace codes](https://github.com/photom/assaytrum/blob/main/docs/reference/trace-codes.md#dkim2-verification),
//! [ADR 0112](https://github.com/photom/assaytrum/blob/main/docs/adr/0112-each-context-owns-its-trace-codes-and-a-table-of-their-english-texts-and-the-english-renderer-sits-in-the-application-layer.md)).

use crate::trace::codes::{CodeEntry, ParamType};
use crate::trace::recorder::Code;
use crate::trace::wide;
use crate::trace::writer::Step;
use crate::{Data, EventKind, Parties, Value};

/// The slot of DKIM2 verification under the root
/// ([Trace codes](https://github.com/photom/assaytrum/blob/main/docs/reference/trace-codes.md#slots-under-the-root)).
pub(crate) const SLOT: u64 = 4;

/// A code of the `dkim2` area.
pub(crate) enum Dkim2Code {
    /// `dkim2.verify`: DKIM2 verification of the message (draft-09 §14).
    Verify,
    /// `dkim2.fields`: the checks of draft-09 §14.2.
    Fields,
    /// `dkim2.field`: one Message-Instance or DKIM2-Signature field.
    Field,
    /// `dkim2.tag`: one tag of a field.
    Tag,
    /// `dkim2.timestamps`: the checks of draft-09 §14.3.
    Timestamps,
    /// `dkim2.timestamp`: the `t=` of one DKIM2-Signature field.
    Timestamp,
    /// `dkim2.custody`: the chain of custody of draft-09 §14.4.
    Custody,
    /// `dkim2.envelope`: the envelope against the highest signature.
    Envelope,
    /// `dkim2.domain_match`: `d=` against `mf=` of one signature.
    DomainMatch,
    /// `dkim2.link`: one signature against the one below it.
    Link,
    /// `dkim2.signatures`: the signatures of draft-09 §14.6.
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
    /// `dkim2.from`: the From check of draft-09 §14.8.
    From,
    /// `dkim2.from_version`: the From fields of one version.
    FromVersion,
    /// `dkim2.policy`: the Domain Policy Record of a From domain.
    Policy,
    /// `dkim2.policy_record`: one TXT record of the policy question.
    PolicyRecord,
    /// `dkim2.result`: the output state of draft-09 §14.1.
    Result,
    /// `dkim2.hint.quoted_local_part`: two local parts that differ only in quoting.
    QuotedLocalPart,
    /// `dkim2.caution.not_a_field`: a line of the header section that isn't a header field.
    NotAField,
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
        params: &[("version", ParamType::Count)],
    },
    CodeEntry {
        code: "dkim2.from_version",
        params: &[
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
        code: "dkim2.caution.not_a_field",
        params: &[("raw", ParamType::Data)],
    },
    CodeEntry {
        code: "dkim2.hint.quoted_local_part",
        params: &[("recorded", ParamType::Data), ("envelope", ParamType::Data)],
    },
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
            Dkim2Code::Verify => "dkim2.verify",
            Dkim2Code::QuotedLocalPart => "dkim2.hint.quoted_local_part",
            Dkim2Code::NotAField => "dkim2.caution.not_a_field",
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

/// `bytes`, from the message or the envelope, as a data value.
pub(super) fn sender_data(bytes: &[u8]) -> Value {
    Value::Data(Data {
        bytes: bytes.to_vec(),
        from: Parties {
            caller: false,
            dns: false,
            sender: true,
        },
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

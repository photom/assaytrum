//! The codes of the `dkim2` area
//! ([Trace codes](https://github.com/photom/assaytrum/blob/main/docs/reference/trace-codes.md#dkim2-verification),
//! [ADR 0061](https://github.com/photom/assaytrum/blob/main/docs/adr/0061-each-context-owns-its-trace-codes-and-the-english-renderer-sits-in-the-application-layer.md)).

#![cfg_attr(
    not(test),
    expect(dead_code, reason = "the DKIM2 evaluation comes later")
)]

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

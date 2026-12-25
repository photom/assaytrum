//! The codes of the `dkim` area
//! ([Trace codes](https://github.com/photom/assaytrum/blob/main/docs/reference/trace-codes.md#dkim-verification),
//! [ADR 0112](https://github.com/photom/assaytrum/blob/main/docs/adr/0112-each-context-owns-its-trace-codes-and-a-table-of-their-english-texts-and-the-english-renderer-sits-in-the-application-layer.md)).

use crate::trace::codes::{CodeEntry, ParamType, Text};
use crate::trace::recorder::Code;
use crate::{Data, Parties, Value};

/// A code of the `dkim` area.
pub(crate) enum DkimCode {
    /// `dkim.verify`: DKIM verification of the signatures of a message.
    Verify,
    /// `dkim.signature`: the result of one DKIM-Signature field.
    Signature,
    /// `dkim.tags`: the tag list of a DKIM-Signature field and its values.
    Tags,
    /// `dkim.tag`: one tag of that list.
    Tag,
    /// `dkim.fields`: the field checks other than time.
    Fields,
    /// `dkim.expiration`: `x=` against the verification time.
    Expiration,
    /// `dkim.timestamp`: `t=` against the verification time.
    Timestamp,
    /// `dkim.key_record`: one key record at the selector.
    KeyRecord,
    /// `dkim.key`: the key lookup of a signature.
    Key,
    /// `dkim.caution.several_key_records`: more than one record left at the selector.
    SeveralKeyRecords,
    /// `dkim.verification`: the signature over the header hash.
    Verification,
    /// `dkim.header_changed`: the body hash matched and the signature failed.
    HeaderChanged,
    /// `dkim.hint.list_header_change`: a mailing list may have changed a signed header field.
    ListHeaderChange,
    /// `dkim.hint.simple_header_change`: a relay may have changed a signed header field that
    /// `simple` doesn't tolerate.
    SimpleHeaderChange,
    /// `dkim.caution.short_key`: the signature passed with an RSA key under 2048 bits.
    ShortKey,
    /// `dkim.header_hash`: the header hash and its canonicalization.
    HeaderHash,
    /// `dkim.h_name`: what one name in `h=` selected.
    HName,
    /// `dkim.signature_field`: the signature field as hashed.
    SignatureField,
    /// `dkim.caution.own_field`: a name in `h=` selected the signature's own field.
    OwnField,
    /// `dkim.caution.from_not_oversigned`: `h=` names From no more times than the message
    /// has From fields.
    FromNotOversigned,
    /// `dkim.body_hash`: the body hash against `bh=`.
    BodyHash,
    /// `dkim.l_exceeds`: `l=` exceeds the canonical body.
    LExceeds,
    /// `dkim.caution.l_tag`: the signature passed with `l=`.
    LTag,
    /// `dkim.hint.body_changed`: a mediator may have changed the body.
    BodyChanged,
    /// `dkim.sign`: DKIM signing, with each signature it makes as a child.
    Sign,
    /// `dkim.sign.signature`: the signature of one `DkimSigning`.
    SignSignature,
    /// `dkim.sign.h`: the names in `h=`.
    SignH,
    /// `dkim.sign.body_hash`: the body hash that `bh=` gets.
    SignBodyHash,
    /// `dkim.sign.request`: the hash that the signer gets, and whether it answered.
    SignRequest,
    /// `dkim.sign.check`: the size of the signature, and whether it verifies.
    SignCheck,
    /// `dkim.sign.field`: the DKIM-Signature field to add.
    SignField,
}

/// The entries of the `dkim` codes, in the order of the page.
pub(crate) const DKIM_CODES: &[CodeEntry] = &[
    CodeEntry {
        code: "dkim.verify",
        params: &[
            ("signatures", ParamType::Count),
            ("limit", ParamType::Keyword),
        ],
    },
    CodeEntry {
        code: "dkim.signature",
        params: &[
            ("domain", ParamType::Data),
            ("selector", ParamType::Data),
            ("algorithm", ParamType::Data),
            ("limit", ParamType::Keyword),
        ],
    },
    CodeEntry {
        code: "dkim.tags",
        params: &[
            ("rule", ParamType::Keyword),
            ("tag", ParamType::Data),
            ("offset", ParamType::Count),
        ],
    },
    CodeEntry {
        code: "dkim.tag",
        params: &[
            ("name", ParamType::Data),
            ("value", ParamType::Data),
            ("start", ParamType::Count),
            ("end", ParamType::Count),
        ],
    },
    CodeEntry {
        code: "dkim.fields",
        params: &[
            ("check", ParamType::Keyword),
            ("unrecognized", ParamType::Data),
            ("start", ParamType::Count),
            ("end", ParamType::Count),
        ],
    },
    CodeEntry {
        code: "dkim.expiration",
        params: &[
            ("x", ParamType::Number),
            ("time", ParamType::Count),
            ("would", ParamType::Keyword),
        ],
    },
    CodeEntry {
        code: "dkim.timestamp",
        params: &[
            ("t", ParamType::Number),
            ("time", ParamType::Count),
            ("would", ParamType::Keyword),
        ],
    },
    CodeEntry {
        code: "dkim.key",
        params: &[
            ("selected", ParamType::Count),
            ("limit", ParamType::Keyword),
        ],
    },
    CodeEntry {
        code: "dkim.key_record",
        params: &[
            ("record", ParamType::Data),
            ("flags", ParamType::List(&ParamType::Keyword)),
            ("form", ParamType::Keyword),
            ("bits", ParamType::Count),
            ("reason", ParamType::Keyword),
            ("limit", ParamType::Keyword),
            ("rule", ParamType::Keyword),
            ("offset", ParamType::Count),
            ("identity", ParamType::Data),
            ("domain", ParamType::Data),
        ],
    },
    CodeEntry {
        code: "dkim.header_hash",
        params: &[
            ("canonicalization", ParamType::Keyword),
            ("hash", ParamType::Hash),
        ],
    },
    CodeEntry {
        code: "dkim.h_name",
        params: &[
            ("name", ParamType::Data),
            ("instance", ParamType::Count),
            ("field", ParamType::Data),
        ],
    },
    CodeEntry {
        code: "dkim.signature_field",
        params: &[("field", ParamType::Data)],
    },
    CodeEntry {
        code: "dkim.body_hash",
        params: &[
            ("canonicalization", ParamType::Keyword),
            ("computed", ParamType::Hash),
            ("stated", ParamType::Data),
            ("octets", ParamType::Count),
            ("l", ParamType::Number),
            ("unsigned", ParamType::Count),
        ],
    },
    CodeEntry {
        code: "dkim.l_exceeds",
        params: &[
            ("l", ParamType::Number),
            ("octets", ParamType::Count),
            ("excess", ParamType::Count),
        ],
    },
    CodeEntry {
        code: "dkim.verification",
        params: &[("key", ParamType::Position)],
    },
    CodeEntry {
        code: "dkim.header_changed",
        params: &[],
    },
    CodeEntry {
        code: "dkim.caution.short_key",
        params: &[("bits", ParamType::Count)],
    },
    CodeEntry {
        code: "dkim.caution.l_tag",
        params: &[("unsigned", ParamType::Count)],
    },
    CodeEntry {
        code: "dkim.caution.from_not_oversigned",
        params: &[],
    },
    CodeEntry {
        code: "dkim.caution.several_key_records",
        params: &[("records", ParamType::Count)],
    },
    CodeEntry {
        code: "dkim.caution.own_field",
        params: &[],
    },
    CodeEntry {
        code: "dkim.sign",
        params: &[
            ("signatures", ParamType::Count),
            ("error", ParamType::Keyword),
            ("limit", ParamType::Keyword),
        ],
    },
    CodeEntry {
        code: "dkim.sign.signature",
        params: &[
            ("domain", ParamType::Data),
            ("selector", ParamType::Data),
            ("algorithm", ParamType::Keyword),
            ("error", ParamType::Keyword),
        ],
    },
    CodeEntry {
        code: "dkim.sign.h",
        params: &[
            ("names", ParamType::List(&ParamType::Data)),
            ("oversigned", ParamType::Count),
        ],
    },
    CodeEntry {
        code: "dkim.sign.body_hash",
        params: &[
            ("canonicalization", ParamType::Keyword),
            ("hash", ParamType::Hash),
            ("octets", ParamType::Count),
        ],
    },
    CodeEntry {
        code: "dkim.sign.request",
        params: &[("algorithm", ParamType::Keyword), ("hash", ParamType::Hash)],
    },
    CodeEntry {
        code: "dkim.sign.check",
        params: &[
            ("size", ParamType::Count),
            ("expected", ParamType::Count),
            ("verified", ParamType::Boolean),
        ],
    },
    CodeEntry {
        code: "dkim.sign.field",
        params: &[("field", ParamType::Data)],
    },
    CodeEntry {
        code: "dkim.hint.body_changed",
        params: &[],
    },
    CodeEntry {
        code: "dkim.hint.list_header_change",
        params: &[("fields", ParamType::List(&ParamType::Keyword))],
    },
    CodeEntry {
        code: "dkim.hint.simple_header_change",
        params: &[],
    },
];

/// The English texts of the `dkim` codes, in the order of the page.
#[rustfmt::skip]
pub(crate) const DKIM_TEXTS: &[Text] = &[
    Text("dkim.verify", &[("outcome", "checked")], "DKIM verification. DKIM-Signature fields: {signatures}."),
    Text("dkim.verify", &[], "A header limit ({limit}) stopped DKIM before any signature."),
    Text("dkim.signature", &[], "The signature by {domain} with the selector {selector}: {outcome}."),
    Text("dkim.signature", &[], "The signature: {outcome}."),
    Text("dkim.signature", &[], " It comes after the limit {limit}, so no check reads it."),
    Text("dkim.tags", &[("outcome", "parsed")], "The tag list parses, and each value decodes."),
    Text("dkim.tags", &[], "The tag {tag} breaks {rule} at byte {offset}."),
    Text("dkim.tags", &[], "The tag list breaks {rule} at byte {offset}."),
    Text("dkim.tag", &[], "{name}={value}"),
    Text("dkim.fields", &[("outcome", "passed")], "The field checks pass."),
    Text("dkim.fields", &[], "The field check {check} fails."),
    Text("dkim.expiration", &[("outcome", "skipped")], "Time checks are off. The check would have given {would}."),
    Text("dkim.expiration", &[], "The signature expires at {x}, and the verification time is {time}: {outcome}."),
    Text("dkim.timestamp", &[("outcome", "skipped")], "Time checks are off. The check would have given {would}."),
    Text("dkim.timestamp", &[], "The signature was made at {t}, and the verification time is {time}: {outcome}."),
    Text("dkim.key", &[("outcome", "tempfail")], "The key question failed."),
    Text("dkim.key", &[("limit", "key_record_count")], "The selector has more key records than the limit {limit}, without those dropped for their version."),
    Text("dkim.key", &[], "The key question reached the limit {limit}."),
    Text("dkim.key", &[], "The key lookup: {outcome}. Records left: {selected}."),
    Text("dkim.key_record", &[], "The key record {record}: {outcome}."),
    Text("dkim.key_record", &[], " The reason is {reason}."),
    Text("dkim.key_record", &[], " It breaks {rule} at byte {offset}."),
    Text("dkim.header_hash", &[], "The header hash, with {canonicalization} canonicalization: {hash}."),
    Text("dkim.h_name", &[("outcome", "selected")], "{name} selects {field}."),
    Text("dkim.h_name", &[("outcome", "none")], "{name} has no field left, so it adds nothing."),
    Text("dkim.h_name", &[], "{name} selects the signature's own field."),
    Text("dkim.signature_field", &[], "The signature field as hashed: {field}"),
    Text("dkim.body_hash", &[], "The body hash, with {canonicalization} canonicalization over {octets} octets: {outcome}."),
    Text("dkim.l_exceeds", &[], "l= goes past the end of the canonical body, which RFC 6376 §3.5 forbids signers to do."),
    Text("dkim.l_exceeds", &[], " Octets past the end: {excess}."),
    Text("dkim.verification", &[], "The signature over the header hash: {outcome}."),
    Text("dkim.header_changed", &[], "The body hash matches, but the signature over the header hash failed: a signed header field, the DKIM-Signature field or the key changed after signing. DKIM keeps nothing that tells which field changed."),
    Text("dkim.caution.short_key", &[], "The signature passed with a {bits}-bit RSA key."),
    Text("dkim.caution.l_tag", &[], "The signature passed with l=, so content added after the signed octets leaves it valid. Octets left unsigned: {unsigned}."),
    Text("dkim.caution.from_not_oversigned", &[], "h= names From no more times than the message has From fields, so a From field added later leaves the signature valid."),
    Text("dkim.caution.several_key_records", &[], "The selector has {records} key records."),
    Text("dkim.caution.own_field", &[], "The signer broke the MUST NOT of RFC 6376, unless a DKIM-Signature field below this one was removed or moved after signing."),
    Text("dkim.sign", &[], "DKIM signing: {outcome}. Signatures: {signatures}."),
    Text("dkim.sign", &[], " The error is {error}."),
    Text("dkim.sign.signature", &[], "The signature by {domain} with the selector {selector}: {outcome}."),
    Text("dkim.sign.signature", &[], " The error is {error}."),
    Text("dkim.sign.h", &[], "h= names {names}."),
    Text("dkim.sign.body_hash", &[], "The body hash, with {canonicalization} canonicalization over {octets} octets: {hash}."),
    Text("dkim.sign.request", &[], "The signer got the hash {hash}: {outcome}."),
    Text("dkim.sign.check", &[], "The signature has {size} octets, and {expected} are expected: {outcome}."),
    Text("dkim.sign.field", &[], "The field to add: {field}"),
    Text("dkim.hint.body_changed", &[], "A mediator may have changed the body after signing, such as a mailing list that added or removed lines or MIME parts, or an MTA that re-encoded 8-bit content as 7-bit."),
    Text("dkim.hint.list_header_change", &[], "A mailing list may have changed a signed header field: {fields}."),
    Text("dkim.hint.simple_header_change", &[], "A relay may have refolded, re-spaced or rewritten a signed header field, which simple header canonicalization doesn't tolerate."),
];

impl Code for DkimCode {
    fn text(&self) -> &'static str {
        match self {
            DkimCode::Verify => "dkim.verify",
            DkimCode::Signature => "dkim.signature",
            DkimCode::Tags => "dkim.tags",
            DkimCode::Tag => "dkim.tag",
            DkimCode::Fields => "dkim.fields",
            DkimCode::Expiration => "dkim.expiration",
            DkimCode::Timestamp => "dkim.timestamp",
            DkimCode::KeyRecord => "dkim.key_record",
            DkimCode::Key => "dkim.key",
            DkimCode::SeveralKeyRecords => "dkim.caution.several_key_records",
            DkimCode::Verification => "dkim.verification",
            DkimCode::HeaderChanged => "dkim.header_changed",
            DkimCode::ListHeaderChange => "dkim.hint.list_header_change",
            DkimCode::SimpleHeaderChange => "dkim.hint.simple_header_change",
            DkimCode::ShortKey => "dkim.caution.short_key",
            DkimCode::HeaderHash => "dkim.header_hash",
            DkimCode::HName => "dkim.h_name",
            DkimCode::SignatureField => "dkim.signature_field",
            DkimCode::OwnField => "dkim.caution.own_field",
            DkimCode::FromNotOversigned => "dkim.caution.from_not_oversigned",
            DkimCode::BodyHash => "dkim.body_hash",
            DkimCode::LExceeds => "dkim.l_exceeds",
            DkimCode::LTag => "dkim.caution.l_tag",
            DkimCode::BodyChanged => "dkim.hint.body_changed",
            DkimCode::Sign => "dkim.sign",
            DkimCode::SignSignature => "dkim.sign.signature",
            DkimCode::SignH => "dkim.sign.h",
            DkimCode::SignBodyHash => "dkim.sign.body_hash",
            DkimCode::SignRequest => "dkim.sign.request",
            DkimCode::SignCheck => "dkim.sign.check",
            DkimCode::SignField => "dkim.sign.field",
        }
    }
}

/// The parties of bytes from a DKIM-Signature field.
pub(super) const FROM_SENDER: Parties = Parties {
    caller: false,
    dns: false,
    sender: true,
};

/// The parties of a value that the signing caller gave.
pub(super) const FROM_CALLER: Parties = Parties {
    caller: true,
    dns: false,
    sender: false,
};

/// Bytes that the signing caller gave, such as `DkimSigning.domain`, as a data value.
pub(super) fn caller_data(bytes: &[u8]) -> Value {
    Value::Data(Data {
        bytes: bytes.to_vec(),
        from: FROM_CALLER,
    })
}

/// Bytes that the sender controls, as a data value.
pub(super) fn sender_data(bytes: &[u8]) -> Value {
    Value::Data(sender(bytes))
}

/// Bytes that the sender controls, such as a name built from `d=` and `s=`.
pub(super) fn sender(bytes: &[u8]) -> Data {
    Data {
        bytes: bytes.to_vec(),
        from: FROM_SENDER,
    }
}

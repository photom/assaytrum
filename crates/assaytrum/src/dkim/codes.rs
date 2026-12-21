//! The codes of the `dkim` area
//! ([Trace codes](https://github.com/photom/assaytrum/blob/main/docs/reference/trace-codes.md#dkim-verification),
//! [ADR 0061](https://github.com/photom/assaytrum/blob/main/docs/adr/0061-each-context-owns-its-trace-codes-and-the-english-renderer-sits-in-the-application-layer.md)).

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
    /// `dkim.caution.from_not_oversigned`: `h=` names From only as many times as the message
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

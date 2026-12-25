//! The options of DKIM2 signing. The whole module exists only with the
//! `unstable-dkim2` feature.

use crate::SignerStatement;
#[cfg(doc)]
use crate::{Check, Signing, SigningOptions};

/// The DKIM2-Signature field to add, and the Message-Instance field that a
/// Reviser needs (DK2-003, DK2-014). Available with the `unstable-dkim2`
/// feature.
///
/// The signing caller builds it with [`Dkim2Signing::new`] and sets the other
/// public fields, and [`SigningOptions::dkim2`] holds it. [`Signing::new`]
/// checks it (VAL-230 to VAL-246).
///
/// Before the signing caller signs a message that already has DKIM2 fields,
/// it runs a [`Check`] on the message as it arrived. Draft-12 §12 says that a
/// signer MUST NOT sign such a message unless it is a Fully Verified DKIM2
/// Message, or an out-of-band arrangement covers it, so a message with the
/// state LOCALPASS needs such an arrangement. Signing stops when the
/// earlier fields or the chain of custody break a rule, but it verifies
/// neither the earlier signatures nor their timestamps (DK2-015).
///
/// The guide
/// [Forward a changed message with DKIM2](https://github.com/photom/assaytrum/blob/main/docs/how-to/forward-a-changed-message.md)
/// shows the steps of a mailing list.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Dkim2Signing {
    /// `d=` (draft-12 §10.8).
    ///
    /// The first signature of a message, and that of a Reviser who changes
    /// the From field, has to make the From field Authentic (draft-12 §12.4).
    /// So has that of a Reviser who changes the body and keeps the From
    /// field, unless the body recipe is null (draft-12 §11.2). Otherwise
    /// signing stops with
    /// [`FromNotAuthentic`](crate::SignatureError::FromNotAuthentic), or in
    /// the last case with
    /// [`FromUnchanged`](crate::SignatureError::FromUnchanged).
    /// When this domain is a subdomain of the From domain, the signing caller
    /// makes sure that the Domain Policy Record of the From domain has no
    /// `strict` flag (draft-12 §3.9), because signing asks no DNS question.
    pub domain: String,
    /// `s=`: a group passes when all its signers pass, and the field passes
    /// when any group does (draft-12 §10.9, DK2-009).
    pub groups: Vec<Vec<Dkim2Signer>>,
    /// `mf=`: the reverse-path of the outgoing SMTP transaction, with its
    /// angle brackets. Its domain is [`Dkim2Signing::domain`] or a subdomain
    /// of it, unless the path is `<>`. Default `None` (draft-12 §10.5, §10.8).
    ///
    /// assaytrum leaves a source route, such as `@a.test:` in
    /// `<@a.test:b@void.test>`, out of the field, as RFC 5321 §4.1.2 has
    /// systems ignore it. The signing caller leaves it out of MAIL FROM too,
    /// or a verifier that doesn't ignore it finds no match (draft-12 §14.4).
    pub mail_from: Option<Vec<u8>>,
    /// `rt=`: the forward-paths of the outgoing SMTP transaction, each with
    /// its angle brackets. Default empty (draft-12 §10.6). A source route
    /// stays out, as in [`Dkim2Signing::mail_from`].
    pub rcpt_to: Vec<Vec<u8>>,
    /// `nd=`, which replaces `mf=` and `rt=`. Default `None` (draft-12 §10.7).
    ///
    /// A signature with `nd=` keeps the chain of custody when the outgoing
    /// MAIL FROM doesn't match the RCPT TO of the message as it arrived. It
    /// needs a private key for the domain of that RCPT TO, or for a parent of
    /// it (draft-12 §12.3). A second signing, for the domain that `nd=` names,
    /// then adds the signature with `mf=` and `rt=`.
    pub next_domain: Option<String>,
    /// `n=`. Default `None` (draft-12 §10.3).
    pub nonce: Option<String>,
    /// `f=`. Default every flag `false` (draft-12 §10.10).
    pub flags: Dkim2Flags,
    /// The changes a Reviser made. Default `None`, so the message is unchanged
    /// (DK2-014).
    pub revision: Option<Revision>,
    /// Whether assaytrum verifies each signature from the signers with the
    /// public key of its [`Dkim2Signer`] before it writes the field. Default
    /// `false`, so assaytrum checks only each signature's size (SGN-006).
    pub verify: bool,
}

impl Dkim2Signing {
    /// Makes the DKIM2 signature to add, with the other fields at their
    /// defaults.
    ///
    /// # Parameters
    ///
    /// - `domain`: `d=`, as UTF-8 text.
    /// - `groups`: `s=`: each group a list of signers. A group passes when all
    ///   its signers pass, and the field passes when any group does.
    ///
    /// Building the value checks nothing. [`Signing::new`] checks it.
    ///
    /// Requirements: DK2-003.
    pub fn new(domain: String, groups: Vec<Vec<Dkim2Signer>>) -> Dkim2Signing {
        Dkim2Signing {
            domain,
            groups,
            mail_from: None,
            rcpt_to: Vec::new(),
            next_domain: None,
            nonce: None,
            flags: Dkim2Flags::default(),
            revision: None,
            verify: false,
        }
    }
}

/// One signer of a DKIM2 group (DK2-009). Available with the
/// `unstable-dkim2` feature.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Dkim2Signer {
    /// The signer's selector (dns-04 §3).
    pub selector: Vec<u8>,
    /// The signer's algorithm and public key (SGN-003).
    pub statement: SignerStatement,
}

impl Dkim2Signer {
    /// Makes one signer of a DKIM2 group.
    ///
    /// # Parameters
    ///
    /// - `selector`: the signer's selector, as bytes.
    /// - `statement`: the signer's algorithm and public key.
    ///
    /// Requirements: DK2-009.
    pub fn new(selector: Vec<u8>, statement: SignerStatement) -> Dkim2Signer {
        Dkim2Signer {
            selector,
            statement,
        }
    }
}

/// The flags of `f=` (draft-12 §10.10). Available with the `unstable-dkim2`
/// feature.
///
/// The default has every flag `false`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[non_exhaustive]
pub struct Dkim2Flags {
    /// The `feedback` flag.
    pub feedback: bool,
    /// The `feedhere` flag.
    pub feedhere: bool,
    /// The `exploded` flag.
    pub exploded: bool,
}

/// The changes a Reviser made to the message (DK2-014). Available with the
/// `unstable-dkim2` feature.
///
/// assaytrum writes the Message-Instance and its recipes from this description
/// (draft-12 §5, §12.1). [`Signing`] compares no versions of the body, which
/// would need both in memory (STR-001). A signing caller that has the message
/// as it arrived and as it goes out can let [`Revision::between`] describe the
/// changes. The default holds no body change and no field change.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[non_exhaustive]
pub struct Revision {
    /// The change to the body, or `None` when the body is unchanged
    /// (DK2-014).
    pub body: Option<BodyRevision>,
    /// One entry for each field name whose fields the Reviser changed, added
    /// or removed (DK2-014).
    pub header_fields: Vec<FieldRevision>,
}

/// The change to the body (DK2-014). Available with the `unstable-dkim2`
/// feature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BodyRevision {
    /// The earlier body, from its first line to its last (DK2-014, draft-12
    /// §5.2). The Reviser also has to change the From field, unless it signs
    /// with a domain that matches the field, or its signature is the first one
    /// (draft-12 §11.2). DKIM2 signing stops with
    /// [`SignatureError::FromUnchanged`](crate::SignatureError) otherwise.
    Earlier(Vec<EarlierLines>),
    /// The earlier body can't be rebuilt, and assaytrum writes a null body
    /// recipe (DK2-007, draft-12 §5.2). A check of the message then gives
    /// LOCALPASS, which isn't a pass, and names `d=` as the signing domain for
    /// the change (ADR 0120).
    NullRecipe,
}

/// A run of lines of the earlier body (DK2-014). Available with the
/// `unstable-dkim2` feature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EarlierLines {
    /// Lines `first` to `last` of the new body came unchanged from the earlier
    /// body. Lines count from 1, as DK2-008 counts them.
    Unchanged {
        /// The first line of the run, in the new body.
        first: u64,
        /// The last line of the run, in the new body.
        last: u64,
    },
    /// Lines of the earlier body that the new body doesn't hold, one or more,
    /// each without its CRLF, and with no CR or LF inside (draft-12 §5.2).
    Replaced(Vec<Vec<u8>>),
}

/// The earlier values of the fields with one name (draft-12 §5.1). Available
/// with the `unstable-dkim2` feature.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct FieldRevision {
    /// The field name, of a field that DKIM2 signs (draft-12 §4, §5.1).
    pub name: String,
    /// The values of the fields with this name in the earlier header section,
    /// each without its final CRLF, from the bottom of the header section up.
    /// They have the form of [`SigningOptions::field_form`], as those that
    /// [`Signing::header_field`] takes (STR-008).
    /// Empty when the earlier header section had none.
    pub earlier_values: Vec<Vec<u8>>,
}

impl FieldRevision {
    /// Makes the entry of one field name.
    ///
    /// # Parameters
    ///
    /// - `name`: the field name, in any case.
    /// - `earlier_values`: the values of its fields in the earlier header
    ///   section, from the bottom up, or none.
    ///
    /// Building the value checks nothing. [`Signing::new`] checks it.
    ///
    /// Requirements: DK2-014.
    pub fn new(name: String, earlier_values: Vec<Vec<u8>>) -> FieldRevision {
        FieldRevision {
            name,
            earlier_values,
        }
    }
}

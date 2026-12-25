//! The options of a signing.

#[cfg(feature = "unstable-dkim2")]
use crate::dkim2::signing::options::Dkim2Signing;
use crate::header::steps::Reader;
#[cfg(doc)]
use crate::{CheckOptions, Signing};
use crate::{DkimSigning, FieldForm, Level, Limits, LimitsError, VerificationTime};

/// Everything a signing caller fixes when it creates a signing. Nothing
/// changes the options later (INV-015).
///
/// The signing caller builds options with [`SigningOptions::new`], which takes
/// the time and sets every other field to its default, and then sets the other
/// public fields, at least one of `dkim` and `dkim2`. `SigningOptions` checks
/// nothing while the signing caller builds it: [`Signing::new`] checks every
/// rule at once, VAL-249 to VAL-251 and VAL-220 to VAL-246, the rules of
/// [`Limits`] included. Verification has options of its own, [`CheckOptions`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct SigningOptions {
    /// The signing time, which gives `t=` (DKS-004, TIM-001).
    pub time: VerificationTime,
    /// Off, summary or full. Default [`Level::Summary`] (TRC-004).
    pub trace_level: Level,
    /// The signing caller's ID for the message, which every event carries,
    /// such as the MTA's queue ID. Default `None` (TRC-014).
    pub message_id: Option<String>,
    /// The limits of the signing. Default `Limits::default()` (PAR-004).
    pub limits: Limits,
    /// The form of the values that [`Signing::header_field`] takes and that
    /// the signature fields come out in. Default `FieldForm::default()`:
    /// CRLF, leading space kept (STR-008, STR-009).
    pub field_form: FieldForm,
    /// The DKIM signatures to add. Default empty (DKS-002).
    pub dkim: Vec<DkimSigning>,
    /// The DKIM2 signature to add. Default `None` (DK2-003). Available with
    /// the `unstable-dkim2` feature.
    #[cfg(feature = "unstable-dkim2")]
    pub dkim2: Option<Dkim2Signing>,
}

impl SigningOptions {
    /// Makes options with the time, and every other field at its default.
    ///
    /// # Parameters
    ///
    /// - `time`: the signing time, which gives `t=` (DKS-004).
    ///
    /// Building options checks nothing. [`Signing::new`] checks them.
    ///
    /// Requirements: CHK-006, DKS-004.
    pub fn new(time: VerificationTime) -> SigningOptions {
        SigningOptions {
            time,
            trace_level: Level::Summary,
            message_id: None,
            limits: Limits::default(),
            field_form: FieldForm::default(),
            dkim: Vec::new(),
            #[cfg(feature = "unstable-dkim2")]
            dkim2: None,
        }
    }

    /// The kinds of signing that read the header section (HDR-012). A signing has at least one
    /// kind (VAL-250).
    pub(super) fn reader(&self) -> Reader {
        #[cfg(feature = "unstable-dkim2")]
        let runs_dkim2 = self.dkim2.is_some();
        #[cfg(not(feature = "unstable-dkim2"))]
        let runs_dkim2 = false;
        match (self.dkim.is_empty(), runs_dkim2) {
            (_, false) => Reader::DkimSigning,
            (true, true) => Reader::Dkim2Signing,
            (false, true) => Reader::BothSignings,
        }
    }
}

/// Where in the options a signature sits whose value breaks a rule of
/// [`Signing::new`] (CHK-006).
///
/// [`SigningOptionsError`] carries it for a rule about one signature, such as
/// VAL-220.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SignaturePlace {
    /// An entry of [`SigningOptions::dkim`] (DKS-002).
    Dkim {
        /// The entry's place in `dkim`, from 0.
        index: usize,
    },
    /// The DKIM2 signature, [`SigningOptions::dkim2`] (DK2-003). Available
    /// with the `unstable-dkim2` feature.
    #[cfg(feature = "unstable-dkim2")]
    Dkim2,
    /// The next domain of the DKIM2 signature, its `nd=` (draft-12 §10.7).
    /// Available with the `unstable-dkim2` feature.
    #[cfg(feature = "unstable-dkim2")]
    Dkim2NextDomain,
    /// The outgoing MAIL FROM of the DKIM2 signature, its `mf=` (draft-12
    /// §10.5). Available with the `unstable-dkim2` feature.
    #[cfg(feature = "unstable-dkim2")]
    Dkim2MailFrom,
    /// An outgoing RCPT TO of the DKIM2 signature, a path of its `rt=`
    /// (draft-12 §10.6). Available with the `unstable-dkim2` feature.
    #[cfg(feature = "unstable-dkim2")]
    Dkim2RcptTo {
        /// The path's place among the outgoing RCPT TO paths, from 0.
        index: usize,
    },
    /// A signer of the DKIM2 signature (DK2-009). Available with the
    /// `unstable-dkim2` feature.
    #[cfg(feature = "unstable-dkim2")]
    Dkim2Signer {
        /// The place of the signer's group in the groups of the DKIM2
        /// signature, from 0.
        group: usize,
        /// The signer's place in its group, from 0.
        signer: usize,
    },
    /// A run of lines in the earlier body that a Reviser describes (DK2-014).
    /// Available with the `unstable-dkim2` feature.
    #[cfg(feature = "unstable-dkim2")]
    Dkim2EarlierLines {
        /// The run's place in the earlier body, from 0.
        index: usize,
    },
    /// A field name whose fields a Reviser changed (DK2-014). Available with
    /// the `unstable-dkim2` feature.
    #[cfg(feature = "unstable-dkim2")]
    Dkim2FieldRevision {
        /// The name's place among the changed ones, from 0.
        index: usize,
    },
}

impl core::fmt::Display for SignaturePlace {
    /// Writes the place as the signing caller names it in the options, such
    /// as `dkim[0]` or `dkim2.groups[0][1]`.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            SignaturePlace::Dkim { index } => write!(f, "dkim[{index}]"),
            #[cfg(feature = "unstable-dkim2")]
            SignaturePlace::Dkim2 => write!(f, "dkim2"),
            #[cfg(feature = "unstable-dkim2")]
            SignaturePlace::Dkim2NextDomain => write!(f, "dkim2.next_domain"),
            #[cfg(feature = "unstable-dkim2")]
            SignaturePlace::Dkim2MailFrom => write!(f, "dkim2.mail_from"),
            #[cfg(feature = "unstable-dkim2")]
            SignaturePlace::Dkim2RcptTo { index } => write!(f, "dkim2.rcpt_to[{index}]"),
            #[cfg(feature = "unstable-dkim2")]
            SignaturePlace::Dkim2Signer { group, signer } => {
                write!(f, "dkim2.groups[{group}][{signer}]")
            }
            #[cfg(feature = "unstable-dkim2")]
            SignaturePlace::Dkim2EarlierLines { index } => {
                write!(f, "dkim2.revision.body[{index}]")
            }
            #[cfg(feature = "unstable-dkim2")]
            SignaturePlace::Dkim2FieldRevision { index } => {
                write!(f, "dkim2.revision.header_fields[{index}]")
            }
        }
    }
}

/// The error of [`Signing::new`] (CHK-006, PAR-004).
///
/// | Code | Variant | Given by | Rules | Requirements |
/// |---|---|---|---|---|
/// | `signing_options.limits_invalid` | [`LimitsInvalid`](Self::LimitsInvalid) | [`Signing::new`] | VAL-249 | PAR-004 |
/// | `signing_options.no_signature` | [`NoSignature`](Self::NoSignature) | [`Signing::new`] | VAL-250 | CHK-006 |
/// | `signing_options.message_id_invalid` | [`MessageIdInvalid`](Self::MessageIdInvalid) | [`Signing::new`] | VAL-251 | TRC-014 |
/// | `signing_options.signing_domain_invalid` | [`SigningDomainInvalid`](Self::SigningDomainInvalid) | [`Signing::new`] | VAL-220, VAL-230, VAL-240 | ADS-002 |
/// | `signing_options.selector_invalid` | [`SelectorInvalid`](Self::SelectorInvalid) | [`Signing::new`] | VAL-221, VAL-232 | DNS-008 |
/// | `signing_options.selector_repeated` | `SelectorRepeated`, with `unstable-dkim2` | [`Signing::new`] | VAL-233 | DK2-009 |
/// | `signing_options.algorithm_not_allowed` | `AlgorithmNotAllowed`, with `unstable-dkim2` | [`Signing::new`] | VAL-222 | DKS-001 |
/// | `signing_options.public_key_invalid` | [`PublicKeyInvalid`](Self::PublicKeyInvalid) | [`Signing::new`] | VAL-223, VAL-234 | SGN-003 |
/// | `signing_options.rsa_key_too_small` | [`RsaKeyTooSmall`](Self::RsaKeyTooSmall) | [`Signing::new`] | VAL-224, VAL-235 | SGN-003 |
/// | `signing_options.rsa_key_too_large` | [`RsaKeyTooLarge`](Self::RsaKeyTooLarge) | [`Signing::new`] | VAL-225, VAL-235 | SAF-002 |
/// | `signing_options.rsa_exponent_not_65537` | `RsaExponentNot65537`, with `unstable-dkim2` | [`Signing::new`] | VAL-236 | SGN-003 |
/// | `signing_options.header_name_invalid` | [`HeaderNameInvalid`](Self::HeaderNameInvalid) | [`Signing::new`] | VAL-226 | DKS-003 |
/// | `signing_options.from_not_signed` | [`FromNotSigned`](Self::FromNotSigned) | [`Signing::new`] | VAL-227 | DKS-003 |
/// | `signing_options.expiration_invalid` | [`ExpirationInvalid`](Self::ExpirationInvalid) | [`Signing::new`] | VAL-228 | DKS-004 |
/// | `signing_options.oversign_invalid` | [`OversignInvalid`](Self::OversignInvalid) | [`Signing::new`] | VAL-229 | DKS-003, DKS-006 |
/// | `signing_options.no_signer` | `NoSigner`, with `unstable-dkim2` | [`Signing::new`] | VAL-231 | DK2-009 |
/// | `signing_options.dkim2_envelope_invalid` | `Dkim2EnvelopeInvalid`, with `unstable-dkim2` | [`Signing::new`] | VAL-237 | DK2-003 |
/// | `signing_options.path_invalid` | `PathInvalid`, with `unstable-dkim2` | [`Signing::new`] | VAL-238 | ADS-020, ADS-021 |
/// | `signing_options.mail_from_mismatch` | `MailFromMismatch`, with `unstable-dkim2` | [`Signing::new`] | VAL-246 | DK2-003 |
/// | `signing_options.rcpt_to_limit` | `RcptToLimit`, with `unstable-dkim2` | [`Signing::new`] | VAL-239 | SAF-004, DK2-016 |
/// | `signing_options.nonce_invalid` | `NonceInvalid`, with `unstable-dkim2` | [`Signing::new`] | VAL-241 | DK2-003 |
/// | `signing_options.revision_invalid` | `RevisionInvalid`, with `unstable-dkim2` | [`Signing::new`] | VAL-242 to VAL-245 | DK2-014 |
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum SigningOptionsError {
    /// `signing_options.limits_invalid`: limits that break a rule of their
    /// `validate` method. Carries that error (PAR-004).
    LimitsInvalid(LimitsError),
    /// `signing_options.no_signature`: neither a DKIM nor a DKIM2 signature
    /// to add (CHK-006).
    NoSignature,
    /// `signing_options.message_id_invalid`: a message ID of 0 octets or over
    /// 256 (TRC-014).
    MessageIdInvalid,
    /// `signing_options.signing_domain_invalid`: a `d=` or `nd=` domain that
    /// isn't a domain name, or has no lookup form (ADS-002).
    SigningDomainInvalid {
        /// The signature whose domain breaks the rule.
        place: SignaturePlace,
    },
    /// `signing_options.selector_invalid`: a selector that breaks RFC 6376
    /// §3.1 or makes a key name too long (DNS-008).
    SelectorInvalid {
        /// The signature whose selector breaks the rule.
        place: SignaturePlace,
    },
    /// `signing_options.selector_repeated`: one selector twice in a DKIM2
    /// signature (DK2-009). Available with the `unstable-dkim2` feature.
    #[cfg(feature = "unstable-dkim2")]
    SelectorRepeated {
        /// The place of the group of the second signer with the selector, from
        /// 0.
        group: usize,
        /// That signer's place in its group, from 0.
        signer: usize,
    },
    /// `signing_options.algorithm_not_allowed`: `Nistp384Sha384` or `Mldsa44`
    /// for DKIM (DKS-001). Available with the `unstable-dkim2` feature.
    #[cfg(feature = "unstable-dkim2")]
    AlgorithmNotAllowed {
        /// The entry of [`SigningOptions::dkim`] that breaks the rule, from 0.
        index: usize,
    },
    /// `signing_options.public_key_invalid`: a stated public key that doesn't
    /// decode for its algorithm (SGN-003).
    PublicKeyInvalid {
        /// The signature whose stated key breaks the rule.
        place: SignaturePlace,
    },
    /// `signing_options.rsa_key_too_small`: a stated RSA key under 1,024 bits
    /// (SGN-003).
    RsaKeyTooSmall {
        /// The signature whose stated key breaks the rule.
        place: SignaturePlace,
        /// The bits of the stated modulus.
        bits: u64,
    },
    /// `signing_options.rsa_key_too_large`: a stated RSA key over
    /// `rsa_key_bits` (SAF-002).
    RsaKeyTooLarge {
        /// The signature whose stated key breaks the rule.
        place: SignaturePlace,
        /// The bits of the stated modulus.
        bits: u64,
    },
    /// `signing_options.rsa_exponent_not_65537`: a stated DKIM2 RSA key whose
    /// exponent isn't 65537 (SGN-003). Available with the `unstable-dkim2`
    /// feature.
    #[cfg(feature = "unstable-dkim2")]
    RsaExponentNot65537 {
        /// The place of the group of the signer whose stated key breaks the
        /// rule, from 0.
        group: usize,
        /// That signer's place in its group, from 0.
        signer: usize,
    },
    /// `signing_options.header_name_invalid`: a name to sign that isn't a
    /// field name, that holds `;`, which `h=` can't hold (DKS-003,
    /// RFC 6376 §3.2), or that has more than 994 octets, which would give a
    /// line of `h=` over 998 octets (RFC 5322 §2.1.1).
    HeaderNameInvalid {
        /// The entry of [`SigningOptions::dkim`] that breaks the rule, from 0.
        index: usize,
        /// The first name in the entry's list that breaks the rule.
        name: String,
    },
    /// `signing_options.from_not_signed`: a list of fields to sign without
    /// From (DKS-003).
    FromNotSigned {
        /// The entry of [`SigningOptions::dkim`] that breaks the rule, from 0.
        index: usize,
    },
    /// `signing_options.expiration_invalid`: an expiration of 0, or one that
    /// makes `x=` longer than twelve digits (DKS-004).
    ExpirationInvalid {
        /// The entry of [`SigningOptions::dkim`] that breaks the rule, from 0.
        index: usize,
    },
    /// `signing_options.oversign_invalid`: a name to oversign that the list
    /// of fields to sign doesn't hold, or DKIM-Signature, whose extra name
    /// would select the new signature's own field (DKS-003, DKS-006).
    OversignInvalid {
        /// The entry of [`SigningOptions::dkim`] that breaks the rule, from 0.
        index: usize,
        /// The first name in the entry's list to oversign that breaks the
        /// rule.
        name: String,
    },
    /// `signing_options.no_signer`: DKIM2 signing with no group, or an empty
    /// group (DK2-009). Available with the `unstable-dkim2` feature.
    #[cfg(feature = "unstable-dkim2")]
    NoSigner {
        /// The place of the first empty group, from 0, or `None` when the
        /// DKIM2 signature has no group.
        group: Option<usize>,
    },
    /// `signing_options.dkim2_envelope_invalid`: `nd=` together with `mf=` or
    /// `rt=`, or neither (DK2-003). Available with the `unstable-dkim2`
    /// feature.
    #[cfg(feature = "unstable-dkim2")]
    Dkim2EnvelopeInvalid,
    /// `signing_options.path_invalid`: an outgoing path that isn't a
    /// Reverse-path or a Forward-path (ADS-020, ADS-021), that is longer than
    /// `address_size`, or whose domain has no lookup form (draft-12 §18).
    /// Available with the `unstable-dkim2` feature.
    #[cfg(feature = "unstable-dkim2")]
    PathInvalid {
        /// The outgoing path that breaks the rule.
        place: SignaturePlace,
    },
    /// `signing_options.mail_from_mismatch`: an outgoing MAIL FROM whose
    /// domain is neither `d=` nor a subdomain of it, or is an address literal
    /// (DK2-003, draft-12 §7.2, §10.8). Available with the `unstable-dkim2`
    /// feature.
    #[cfg(feature = "unstable-dkim2")]
    MailFromMismatch,
    /// `signing_options.rcpt_to_limit`: more outgoing RCPT TO paths than
    /// `rcpt_to_count` (SAF-004) or `rt_entry_count` (DK2-016). Available
    /// with the `unstable-dkim2` feature.
    #[cfg(feature = "unstable-dkim2")]
    RcptToLimit,
    /// `signing_options.nonce_invalid`: an `n=` over 64 characters, or with a
    /// character outside printable ASCII or a `;` (DK2-003). Available with
    /// the `unstable-dkim2` feature.
    #[cfg(feature = "unstable-dkim2")]
    NonceInvalid,
    /// `signing_options.revision_invalid`: a revision that no recipe can hold
    /// (DK2-014, draft-12 §5.1, §5.2). Its unchanged lines overlap or don't
    /// ascend, a run of earlier lines is empty, a line or a value holds a line
    /// break, or it names a field twice or one that DKIM2 doesn't sign.
    /// Available with the `unstable-dkim2` feature.
    #[cfg(feature = "unstable-dkim2")]
    RevisionInvalid {
        /// The run of lines or the changed field that breaks the rule.
        place: SignaturePlace,
    },
}

impl SigningOptionsError {
    /// The error's code, such as `signing_options.no_signature` (STB-001).
    pub fn code(&self) -> &'static str {
        match self {
            SigningOptionsError::LimitsInvalid(_) => "signing_options.limits_invalid",
            SigningOptionsError::NoSignature => "signing_options.no_signature",
            SigningOptionsError::MessageIdInvalid => "signing_options.message_id_invalid",
            SigningOptionsError::SigningDomainInvalid { .. } => {
                "signing_options.signing_domain_invalid"
            }
            SigningOptionsError::SelectorInvalid { .. } => "signing_options.selector_invalid",
            #[cfg(feature = "unstable-dkim2")]
            SigningOptionsError::AlgorithmNotAllowed { .. } => {
                "signing_options.algorithm_not_allowed"
            }
            #[cfg(feature = "unstable-dkim2")]
            SigningOptionsError::SelectorRepeated { .. } => "signing_options.selector_repeated",
            #[cfg(feature = "unstable-dkim2")]
            SigningOptionsError::RsaExponentNot65537 { .. } => {
                "signing_options.rsa_exponent_not_65537"
            }
            #[cfg(feature = "unstable-dkim2")]
            SigningOptionsError::NoSigner { .. } => "signing_options.no_signer",
            #[cfg(feature = "unstable-dkim2")]
            SigningOptionsError::Dkim2EnvelopeInvalid => "signing_options.dkim2_envelope_invalid",
            #[cfg(feature = "unstable-dkim2")]
            SigningOptionsError::PathInvalid { .. } => "signing_options.path_invalid",
            #[cfg(feature = "unstable-dkim2")]
            SigningOptionsError::MailFromMismatch => "signing_options.mail_from_mismatch",
            #[cfg(feature = "unstable-dkim2")]
            SigningOptionsError::RcptToLimit => "signing_options.rcpt_to_limit",
            #[cfg(feature = "unstable-dkim2")]
            SigningOptionsError::NonceInvalid => "signing_options.nonce_invalid",
            #[cfg(feature = "unstable-dkim2")]
            SigningOptionsError::RevisionInvalid { .. } => "signing_options.revision_invalid",
            SigningOptionsError::PublicKeyInvalid { .. } => "signing_options.public_key_invalid",
            SigningOptionsError::RsaKeyTooSmall { .. } => "signing_options.rsa_key_too_small",
            SigningOptionsError::RsaKeyTooLarge { .. } => "signing_options.rsa_key_too_large",
            SigningOptionsError::HeaderNameInvalid { .. } => "signing_options.header_name_invalid",
            SigningOptionsError::FromNotSigned { .. } => "signing_options.from_not_signed",
            SigningOptionsError::ExpirationInvalid { .. } => "signing_options.expiration_invalid",
            SigningOptionsError::OversignInvalid { .. } => "signing_options.oversign_invalid",
        }
    }
}

impl core::fmt::Display for SigningOptionsError {
    #[expect(
        clippy::too_many_lines,
        reason = "one arm for each error, and the match shows that none lacks a text"
    )]
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let code = self.code();
        match self {
            SigningOptionsError::LimitsInvalid(error) => write!(f, "{code}: {error}"),
            SigningOptionsError::NoSignature => {
                write!(f, "{code}: no DKIM or DKIM2 signature to add")
            }
            SigningOptionsError::MessageIdInvalid => {
                write!(f, "{code}: a message ID of 0 octets or over 256")
            }
            SigningOptionsError::SigningDomainInvalid { place } => {
                let text = "has a domain that isn't a domain name with a lookup form";
                write!(f, "{code}: {place} {text}")
            }
            SigningOptionsError::SelectorInvalid { place } => {
                let text = "or makes a key name with no lookup form";
                write!(
                    f,
                    "{code}: {place} has a selector that breaks RFC 6376 §3.1 {text}"
                )
            }
            #[cfg(feature = "unstable-dkim2")]
            SigningOptionsError::AlgorithmNotAllowed { index } => {
                let text = "states an algorithm that assaytrum uses for DKIM2 alone";
                write!(f, "{code}: dkim[{index}] {text}")
            }
            #[cfg(feature = "unstable-dkim2")]
            SigningOptionsError::SelectorRepeated { group, signer } => {
                let text = "has the selector of an earlier signer";
                write!(f, "{code}: dkim2.groups[{group}][{signer}] {text}")
            }
            #[cfg(feature = "unstable-dkim2")]
            SigningOptionsError::RsaExponentNot65537 { group, signer } => {
                let text = "states an RSA key whose public exponent isn't 65537";
                write!(f, "{code}: dkim2.groups[{group}][{signer}] {text}")
            }
            #[cfg(feature = "unstable-dkim2")]
            SigningOptionsError::NoSigner { group: Some(group) } => {
                write!(f, "{code}: dkim2.groups[{group}] has no signer")
            }
            #[cfg(feature = "unstable-dkim2")]
            SigningOptionsError::NoSigner { group: None } => {
                write!(f, "{code}: dkim2 has no group of signers")
            }
            #[cfg(feature = "unstable-dkim2")]
            SigningOptionsError::Dkim2EnvelopeInvalid => {
                let text = "mail_from with rcpt_to or next_domain alone";
                write!(f, "{code}: dkim2 needs either {text}")
            }
            #[cfg(feature = "unstable-dkim2")]
            SigningOptionsError::PathInvalid { place } => {
                let text = "isn't an SMTP path whose domain has a lookup form";
                write!(f, "{code}: {place} {text}")
            }
            #[cfg(feature = "unstable-dkim2")]
            SigningOptionsError::MailFromMismatch => {
                let text = "is neither the signing domain nor a subdomain of it";
                write!(f, "{code}: the domain of dkim2.mail_from {text}")
            }
            #[cfg(feature = "unstable-dkim2")]
            SigningOptionsError::RcptToLimit => {
                let text = "more outgoing RCPT TO paths than rcpt_to_count or rt_entry_count";
                write!(f, "{code}: {text}")
            }
            #[cfg(feature = "unstable-dkim2")]
            SigningOptionsError::NonceInvalid => {
                let text = "a character other than printable ASCII without ;";
                write!(
                    f,
                    "{code}: dkim2 has a nonce over 64 characters or with {text}"
                )
            }
            #[cfg(feature = "unstable-dkim2")]
            SigningOptionsError::RevisionInvalid { place } => {
                write!(f, "{code}: {place} breaks a rule of draft-12 §5.1 or §5.2")
            }
            SigningOptionsError::PublicKeyInvalid { place } => {
                let text = "states a public key that doesn't decode for its algorithm";
                write!(f, "{code}: {place} {text}")
            }
            SigningOptionsError::RsaKeyTooSmall { place, bits } => {
                write!(
                    f,
                    "{code}: {place} states an RSA key of {bits} bits, under 1024"
                )
            }
            SigningOptionsError::RsaKeyTooLarge { place, bits } => {
                let text = "bits, over rsa_key_bits";
                write!(f, "{code}: {place} states an RSA key of {bits} {text}")
            }
            SigningOptionsError::HeaderNameInvalid { index, name } => {
                let text = "to sign, which isn't a field name that h= can hold";
                write!(f, "{code}: dkim[{index}] names {name:?} {text}")
            }
            SigningOptionsError::FromNotSigned { index } => {
                write!(f, "{code}: dkim[{index}] doesn't sign From")
            }
            SigningOptionsError::ExpirationInvalid { index } => {
                let text = "has an expiration of 0, or one that makes x= longer than 12 digits";
                write!(f, "{code}: dkim[{index}] {text}")
            }
            SigningOptionsError::OversignInvalid { index, name } => {
                let text = "which isn't a name to sign, or is DKIM-Signature";
                write!(f, "{code}: dkim[{index}] oversigns {name:?}, {text}")
            }
        }
    }
}

impl std::error::Error for SigningOptionsError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            SigningOptionsError::LimitsInvalid(error) => Some(error),
            SigningOptionsError::NoSignature
            | SigningOptionsError::MessageIdInvalid
            | SigningOptionsError::SigningDomainInvalid { .. }
            | SigningOptionsError::SelectorInvalid { .. }
            | SigningOptionsError::PublicKeyInvalid { .. }
            | SigningOptionsError::RsaKeyTooSmall { .. }
            | SigningOptionsError::RsaKeyTooLarge { .. }
            | SigningOptionsError::HeaderNameInvalid { .. }
            | SigningOptionsError::FromNotSigned { .. }
            | SigningOptionsError::ExpirationInvalid { .. }
            | SigningOptionsError::OversignInvalid { .. } => None,
            #[cfg(feature = "unstable-dkim2")]
            SigningOptionsError::AlgorithmNotAllowed { .. }
            | SigningOptionsError::SelectorRepeated { .. }
            | SigningOptionsError::RsaExponentNot65537 { .. }
            | SigningOptionsError::NoSigner { .. }
            | SigningOptionsError::Dkim2EnvelopeInvalid
            | SigningOptionsError::PathInvalid { .. }
            | SigningOptionsError::MailFromMismatch
            | SigningOptionsError::RcptToLimit
            | SigningOptionsError::NonceInvalid
            | SigningOptionsError::RevisionInvalid { .. } => None,
        }
    }
}

//! The options of DKIM signing.

use crate::SignerStatement;
#[cfg(doc)]
use crate::{Signing, SigningOptions};

/// The names of the fields to sign by default: the common examples of
/// RFC 6376 §5.4.1, From first (DKS-003).
const DEFAULT_HEADERS: [&str; 19] = [
    "From",
    "Reply-To",
    "Subject",
    "Date",
    "To",
    "Cc",
    "Resent-Date",
    "Resent-From",
    "Resent-To",
    "Resent-Cc",
    "In-Reply-To",
    "References",
    "List-Id",
    "List-Help",
    "List-Unsubscribe",
    "List-Subscribe",
    "List-Post",
    "List-Owner",
    "List-Archive",
];

/// The names of the fields to oversign by default: those whose addition
/// changes who the message claims to come from, whom it addresses, or what
/// it says (RFC 6376 §8.15, ADR 0105).
const DEFAULT_OVERSIGN: [&str; 5] = ["From", "Reply-To", "Subject", "To", "Cc"];

/// One DKIM-Signature field to add (DKS-002).
///
/// The signing caller builds it with [`DkimSigning::new`] and sets the other
/// public fields, and [`SigningOptions::dkim`] holds it. [`Signing::new`]
/// checks it (VAL-220 to VAL-229). `t=` comes from [`SigningOptions::time`]
/// (DKS-004), and assaytrum never writes `l=`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct DkimSigning {
    /// `d=`, as UTF-8 text: A-labels, or U-labels that RFC 8616 §5 allows
    /// (RFC 6376 §3.5). The field carries it as given when the header section
    /// holds an octet outside ASCII, and in A-labels otherwise
    /// ([ADR 0104](https://github.com/photom/assaytrum/blob/main/docs/adr/0104-dkim-signing-writes-d-and-s-in-u-labels-only-when-the-header-section-already-holds-utf-8.md)).
    pub domain: String,
    /// `s=`, as A-labels or U-labels, in the form that `domain` takes in the
    /// field (RFC 6376 §3.1, RFC 8616 §5).
    pub selector: Vec<u8>,
    /// The signer's algorithm and public key (SGN-003).
    pub statement: SignerStatement,
    /// The names of the fields to sign, from RFC 6376 §5.4.1 (DKS-003).
    /// Default From, Reply-To, Subject, Date, To, Cc, Resent-Date,
    /// Resent-From, Resent-To, Resent-Cc, In-Reply-To, References, List-Id,
    /// List-Help, List-Unsubscribe, List-Subscribe, List-Post, List-Owner and
    /// List-Archive. A list that leaves out a name of `oversign` makes
    /// [`Signing::new`] refuse the entry (VAL-229), so a signing caller who
    /// narrows this list sets `oversign` with it.
    pub headers: Vec<String>,
    /// The names of the fields to oversign: `h=` names each such field once
    /// more than the message has it, even when the message has none, so a
    /// field of that name added later breaks the signature (RFC 6376 §8.15).
    /// Each is a name of `headers` other than DKIM-Signature (VAL-229).
    /// Default From, Reply-To, Subject, To and Cc (DKS-003,
    /// [ADR 0105](https://github.com/photom/assaytrum/blob/main/docs/adr/0105-dkim-signing-oversigns-the-names-the-signing-caller-lists-and-signs-only-a-message-with-one-from-field.md)).
    pub oversign: Vec<String>,
    /// `c=`. Default `relaxed/relaxed` (DKS-003).
    pub canonicalization: DkimCanonicalization,
    /// Seconds after `t=`: `x=` is `t=` plus this. Default `None`, so no `x=`
    /// (DKS-004).
    pub expiration: Option<u64>,
    /// Whether assaytrum verifies the signature from the signer with the
    /// public key of `statement` before it writes the field. Default `false`,
    /// so assaytrum checks only the signature's size (SGN-006).
    pub verify: bool,
}

impl DkimSigning {
    /// Makes one DKIM signature to add, with the other fields at their
    /// defaults.
    ///
    /// # Parameters
    ///
    /// - `domain`: `d=`, as UTF-8 text: A-labels, or U-labels that RFC 8616 §5
    ///   allows.
    /// - `selector`: `s=`, as bytes.
    /// - `statement`: the signer's algorithm and public key.
    ///
    /// Building the value checks nothing. [`Signing::new`] checks it.
    ///
    /// Requirements: DKS-002.
    pub fn new(domain: String, selector: Vec<u8>, statement: SignerStatement) -> DkimSigning {
        let mut headers = Vec::with_capacity(DEFAULT_HEADERS.len());
        for name in DEFAULT_HEADERS {
            headers.push(name.to_owned());
        }
        let mut oversign = Vec::with_capacity(DEFAULT_OVERSIGN.len());
        for name in DEFAULT_OVERSIGN {
            oversign.push(name.to_owned());
        }
        let canonicalization = DkimCanonicalization {
            header: CanonAlgorithm::Relaxed,
            body: CanonAlgorithm::Relaxed,
        };
        DkimSigning {
            domain,
            selector,
            statement,
            headers,
            oversign,
            canonicalization,
            expiration: None,
            verify: false,
        }
    }
}

/// The `c=` of a DKIM signature: the header and body canonicalizations
/// (RFC 6376 §3.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DkimCanonicalization {
    /// The header canonicalization.
    pub header: CanonAlgorithm,
    /// The body canonicalization.
    pub body: CanonAlgorithm,
}

/// A DKIM canonicalization algorithm (RFC 6376 §3.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CanonAlgorithm {
    /// `simple`.
    Simple,
    /// `relaxed`.
    Relaxed,
}

//! The rules of the signing options that [`Signing::new`] checks.

#[cfg(feature = "unstable-dkim2")]
mod dkim2;
#[cfg(feature = "unstable-dkim2")]
pub(super) mod revision;

#[cfg(doc)]
use crate::Signing;
use crate::address::dkim::{selector, signing_domain};
use crate::address::envelope::Octets;
use crate::address::parts::DomainName;
use crate::crypto::ed25519;
use crate::crypto::rsa::KeyData;
use crate::dkim::field::{SigningAlgorithm, key_name};
use crate::dkim::key_check::RSA_FEWEST_BITS;
use crate::dkim::signing::field::{EntryTags, KeyNames};
use crate::header::is_field_name;
use crate::idna::lookup::lookup_form;
use crate::tags::canon::Algorithm as Canon;
use crate::time::LARGEST_SECONDS;
use crate::trace::recorder::MESSAGE_ID_SIZE;
use crate::{
    Algorithm, CanonAlgorithm, DkimSigning, SignaturePlace, SignerStatement, SigningOptions,
    SigningOptionsError, VerificationTime,
};
use std::collections::BTreeSet;

/// What the options fix for each kind of signing, as the rules checked it.
#[derive(Debug)]
pub(super) struct Checked {
    /// The tag values of each entry of `dkim`, in order.
    pub(super) dkim: Vec<EntryTags>,
    /// What `dkim2` fixes, when the signing caller asked for it.
    #[cfg(feature = "unstable-dkim2")]
    pub(super) dkim2: Option<crate::dkim2::signing::Checked>,
}

/// Checks the rules of `options` in the order of the validation table of
/// [`Signing::new`], and gives what they checked, or the error of the first
/// rule broken.
pub(super) fn validate(options: &SigningOptions) -> Result<Checked, SigningOptionsError> {
    if let Err(error) = options.limits.validate() {
        return Err(SigningOptionsError::LimitsInvalid(error));
    }
    if no_signature(options) {
        return Err(SigningOptionsError::NoSignature);
    }
    if let Some(message_id) = &options.message_id
        && !(1..=MESSAGE_ID_SIZE).contains(&message_id.len())
    {
        return Err(SigningOptionsError::MessageIdInvalid);
    }
    let domains = signing_domains(&options.dkim)?;
    let names = check_selectors(&options.dkim, domains)?;
    #[cfg(feature = "unstable-dkim2")]
    check_algorithms(&options.dkim)?;
    let mut keys = Vec::with_capacity(options.dkim.len());
    let mut all_bits = Vec::with_capacity(options.dkim.len());
    for (index, signing) in options.dkim.iter().enumerate() {
        let key = stated_key(&signing.statement, index)?;
        all_bits.push(key.bits);
        keys.push(key);
    }
    check_rsa_key_sizes(&all_bits, options.limits.rsa_key_bits)?;
    check_headers(&options.dkim)?;
    let expirations = check_expirations(&options.dkim, options.time)?;
    check_oversign(&options.dkim)?;
    #[cfg(feature = "unstable-dkim2")]
    let dkim2 = match &options.dkim2 {
        Some(signing) => Some(dkim2::validate(signing, options)?),
        None => None,
    };
    let checked = (keys, names, expirations);
    Ok(Checked {
        dkim: entry_tags(&options.dkim, options.time, checked),
        #[cfg(feature = "unstable-dkim2")]
        dkim2,
    })
}

/// Whether `options` ask for neither a DKIM nor a DKIM2 signature (VAL-250).
fn no_signature(options: &SigningOptions) -> bool {
    #[cfg(feature = "unstable-dkim2")]
    if options.dkim2.is_some() {
        return false;
    }
    options.dkim.is_empty()
}

/// What the rules learn from the public key that an entry states.
#[derive(Debug)]
struct StatedKey {
    /// The `a=` that the entry signs with.
    algorithm: SigningAlgorithm,
    /// The bits of the RSA modulus, or `None` for an Ed25519 key.
    bits: Option<u64>,
    /// The size of each signature that the key gives, in octets.
    signature_size: usize,
}

/// The tag values of each entry of `dkim`, in order, with the `a=` and the signature size of
/// `keys`, the `d=` and `s=` of `names` and the `x=` of `expirations` that the rules gave, the
/// signing time `time` as `t=`, from which the rules computed `x=`, and the entry's `verify`.
fn entry_tags(
    dkim: &[DkimSigning],
    time: VerificationTime,
    (keys, names, expirations): (Vec<StatedKey>, Vec<KeyNames>, Vec<Option<u64>>),
) -> Vec<EntryTags> {
    let mut all = Vec::with_capacity(dkim.len());
    let checked = dkim.iter().zip(keys).zip(names).zip(expirations);
    for (((signing, key), names), expiration) in checked {
        let canonicalization = &signing.canonicalization;
        all.push(EntryTags {
            algorithm: key.algorithm,
            canonicalization: (canon(canonicalization.header), canon(canonicalization.body)),
            names,
            timestamp: time.unix_seconds(),
            expiration,
            signature_size: key.signature_size,
            verify: signing.verify,
        });
    }
    all
}

/// The canonicalization of `c=` that `algorithm` names.
fn canon(algorithm: CanonAlgorithm) -> Canon {
    match algorithm {
        CanonAlgorithm::Simple => Canon::Simple,
        CanonAlgorithm::Relaxed => Canon::Relaxed,
    }
}

/// The `domain-name` of each entry of `dkim`, in order, with its lookup form,
/// or the error with the place of the first entry whose domain isn't one or
/// has no lookup form (VAL-220, RFC 6376 §3.5).
fn signing_domains(dkim: &[DkimSigning]) -> Result<Vec<(DomainName, String)>, SigningOptionsError> {
    let mut domains = Vec::with_capacity(dkim.len());
    for (index, signing) in dkim.iter().enumerate() {
        let place = SignaturePlace::Dkim { index };
        let Ok(domain) = signing_domain(signing.domain.as_bytes(), Octets::Utf8) else {
            return Err(SigningOptionsError::SigningDomainInvalid { place });
        };
        let Ok(lookup) = lookup_form(&signing.domain) else {
            return Err(SigningOptionsError::SigningDomainInvalid { place });
        };
        domains.push((domain, lookup));
    }
    Ok(domains)
}

/// Checks that the selector of each entry of `dkim` matches `selector` of
/// RFC 6376 §3.1 and makes a key name with a lookup form with the entry's
/// domain in `domains`, and gives `d=` and `s=` of each entry as given and in
/// lookup form, or the error with the place of the first entry that breaks
/// the rule (VAL-221, ADS-004).
fn check_selectors(
    dkim: &[DkimSigning],
    domains: Vec<(DomainName, String)>,
) -> Result<Vec<KeyNames>, SigningOptionsError> {
    let mut all = Vec::with_capacity(dkim.len());
    for (index, (signing, (domain, lookup))) in dkim.iter().zip(domains).enumerate() {
        let place = SignaturePlace::Dkim { index };
        let Ok(parsed) = selector(&signing.selector, Octets::Utf8) else {
            return Err(SigningOptionsError::SelectorInvalid { place });
        };
        if key_name(&parsed, &domain).is_none() {
            return Err(SigningOptionsError::SelectorInvalid { place });
        }
        // The selector parsed as UTF-8, and the key name that holds it has a lookup form, so
        // these give the rule's error for no input.
        let Ok(given) = std::str::from_utf8(&signing.selector) else {
            return Err(SigningOptionsError::SelectorInvalid { place });
        };
        let Ok(selector_lookup) = lookup_form(given) else {
            return Err(SigningOptionsError::SelectorInvalid { place });
        };
        all.push(KeyNames {
            given: (signing.domain.clone(), given.to_owned()),
            lookup: (lookup, selector_lookup),
        });
    }
    Ok(all)
}

/// Checks that no entry of `dkim` states `nistp384-sha384` or `mldsa44`, with
/// which only DKIM2 signs, and gives the error with the place of the first
/// that does (VAL-222, DKS-001, ADR 0121).
#[cfg(feature = "unstable-dkim2")]
fn check_algorithms(dkim: &[DkimSigning]) -> Result<(), SigningOptionsError> {
    for (index, signing) in dkim.iter().enumerate() {
        match signing.statement.algorithm {
            Algorithm::RsaSha256 | Algorithm::Ed25519Sha256 => {}
            Algorithm::Nistp384Sha384 | Algorithm::Mldsa44 => {
                return Err(SigningOptionsError::AlgorithmNotAllowed { index });
            }
        }
    }
    Ok(())
}

/// What the rules learn from the public key that `statement`, of the entry
/// at `index`, states, or the error when it doesn't decode for its algorithm
/// (VAL-223, RFC 8463 §4.2, ADR 0026). An RSA signature has the octets of
/// the modulus (RFC 8017 §8.2.1), and an Ed25519 signature 64 octets
/// (RFC 8032 §5.1.6).
fn stated_key(statement: &SignerStatement, index: usize) -> Result<StatedKey, SigningOptionsError> {
    let place = SignaturePlace::Dkim { index };
    match statement.algorithm {
        Algorithm::RsaSha256 => match KeyData::decode(&statement.public_key) {
            Ok(data) => Ok(StatedKey {
                algorithm: SigningAlgorithm::RsaSha256,
                bits: Some(data.modulus_bits()),
                signature_size: data.modulus_octets(),
            }),
            Err(_) => Err(SigningOptionsError::PublicKeyInvalid { place }),
        },
        Algorithm::Ed25519Sha256 => match ed25519::PublicKey::from_bytes(&statement.public_key) {
            Ok(_) => Ok(StatedKey {
                algorithm: SigningAlgorithm::Ed25519Sha256,
                bits: None,
                signature_size: ed25519::SIGNATURE_LEN,
            }),
            Err(_) => Err(SigningOptionsError::PublicKeyInvalid { place }),
        },
        // VAL-222 has refused it already.
        #[cfg(feature = "unstable-dkim2")]
        Algorithm::Nistp384Sha384 | Algorithm::Mldsa44 => {
            Err(SigningOptionsError::AlgorithmNotAllowed { index })
        }
    }
}

/// Checks the RSA modulus of each entry, with its bits in `all_bits`: first
/// that none has fewer than 1,024 bits (VAL-224, RFC 8301 §3.2), then that
/// none has more than `rsa_key_bits` (VAL-225, SAF-002). The error carries
/// the place of the first entry that breaks the rule and its bits.
fn check_rsa_key_sizes(
    all_bits: &[Option<u64>],
    rsa_key_bits: u32,
) -> Result<(), SigningOptionsError> {
    for (index, bits) in all_bits.iter().enumerate() {
        if let Some(bits) = *bits
            && bits < RSA_FEWEST_BITS
        {
            let place = SignaturePlace::Dkim { index };
            return Err(SigningOptionsError::RsaKeyTooSmall { place, bits });
        }
    }
    for (index, bits) in all_bits.iter().enumerate() {
        if let Some(bits) = *bits
            && bits > u64::from(rsa_key_bits)
        {
            let place = SignaturePlace::Dkim { index };
            return Err(SigningOptionsError::RsaKeyTooLarge { place, bits });
        }
    }
    Ok(())
}

/// The most octets of a name to sign: the fold's tab, `h=`, the name and `:`
/// or `;` then make a line of 998 octets (RFC 5322 §2.1.1, ADR 0106).
const NAME_OCTETS: usize = 994;

/// Checks the names to sign of each entry of `dkim`: first that each is a
/// `field-name` of RFC 5322 §3.6.8 with no `;` and at most [`NAME_OCTETS`]
/// octets (VAL-226), then that each entry names From, in any case (VAL-227,
/// RFC 6376 §5.4).
fn check_headers(dkim: &[DkimSigning]) -> Result<(), SigningOptionsError> {
    for (index, signing) in dkim.iter().enumerate() {
        for name in &signing.headers {
            // RFC 6376 §3.2: `ftext` allows `;`, but a tag value such as `h=`
            // can't hold it. A name never breaks across lines (ADR 0106).
            if !is_field_name(name) || name.contains(';') || name.len() > NAME_OCTETS {
                let name = name.clone();
                return Err(SigningOptionsError::HeaderNameInvalid { index, name });
            }
        }
    }
    for (index, signing) in dkim.iter().enumerate() {
        if !names_from(&signing.headers) {
            return Err(SigningOptionsError::FromNotSigned { index });
        }
    }
    Ok(())
}

/// Whether `headers` holds From, in any case.
fn names_from(headers: &[String]) -> bool {
    for name in headers {
        if name.eq_ignore_ascii_case("From") {
            return true;
        }
    }
    false
}

/// Checks that each expiration of `dkim` is at least 1 and that `time` plus
/// it, the `x=` of the signature, has at most twelve digits, and gives the
/// `x=` of each entry, in order (VAL-228, RFC 6376 §3.5).
fn check_expirations(
    dkim: &[DkimSigning],
    time: VerificationTime,
) -> Result<Vec<Option<u64>>, SigningOptionsError> {
    let mut all = Vec::with_capacity(dkim.len());
    for (index, signing) in dkim.iter().enumerate() {
        let Some(expiration) = signing.expiration else {
            all.push(None);
            continue;
        };
        let x = match time.unix_seconds().checked_add(expiration) {
            Some(seconds) if expiration > 0 && seconds <= LARGEST_SECONDS => seconds,
            _ => return Err(SigningOptionsError::ExpirationInvalid { index }),
        };
        all.push(Some(x));
    }
    Ok(all)
}

/// Checks that each name to oversign of each entry of `dkim` is one of its
/// names to sign, in any case, and isn't DKIM-Signature, whose extra name
/// would select the new signature's own field (VAL-229, DKS-006).
fn check_oversign(dkim: &[DkimSigning]) -> Result<(), SigningOptionsError> {
    for (index, signing) in dkim.iter().enumerate() {
        let mut listed = BTreeSet::new();
        for name in &signing.headers {
            listed.insert(name.to_ascii_lowercase());
        }
        for name in &signing.oversign {
            let lowercase = name.to_ascii_lowercase();
            if !listed.contains(&lowercase) || lowercase == "dkim-signature" {
                let name = name.clone();
                return Err(SigningOptionsError::OversignInvalid { index, name });
            }
        }
    }
    Ok(())
}

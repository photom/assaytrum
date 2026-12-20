//! The rules of the signing options that [`Signing::new`] checks.

#[cfg(doc)]
use crate::Signing;
use crate::address::dkim::{selector, signing_domain};
use crate::address::envelope::Octets;
use crate::address::parts::DomainName;
use crate::crypto::ed25519;
use crate::crypto::rsa::KeyData;
use crate::dkim::field::key_name;
use crate::dkim::key_check::RSA_FEWEST_BITS;
use crate::header::is_field_name;
use crate::idna::lookup::lookup_form;
use crate::time::LARGEST_SECONDS;
use crate::trace::recorder::MESSAGE_ID_SIZE;
use crate::{
    Algorithm, DkimSigning, SignaturePlace, SignerStatement, SigningOptions, SigningOptionsError,
    VerificationTime,
};
use std::collections::BTreeSet;

/// Checks the rules of `options` in the order of the validation table of
/// [`Signing::new`], and gives the error of the first one broken.
pub(super) fn validate(options: &SigningOptions) -> Result<(), SigningOptionsError> {
    if let Err(error) = options.limits.validate() {
        return Err(SigningOptionsError::LimitsInvalid(error));
    }
    if options.dkim.is_empty() {
        return Err(SigningOptionsError::NoSignature);
    }
    if let Some(message_id) = &options.message_id
        && !(1..=MESSAGE_ID_SIZE).contains(&message_id.len())
    {
        return Err(SigningOptionsError::MessageIdInvalid);
    }
    let domains = signing_domains(&options.dkim)?;
    check_selectors(&options.dkim, &domains)?;
    #[cfg(feature = "unstable-dkim2")]
    check_algorithms(&options.dkim)?;
    let mut all_bits = Vec::with_capacity(options.dkim.len());
    for (index, signing) in options.dkim.iter().enumerate() {
        all_bits.push(modulus_bits(&signing.statement, index)?);
    }
    check_rsa_key_sizes(&all_bits, options.limits.rsa_key_bits)?;
    check_headers(&options.dkim)?;
    check_expirations(&options.dkim, options.time)?;
    check_oversign(&options.dkim)
}

/// The `domain-name` of each entry of `dkim`, in order, or the error with the
/// place of the first entry whose domain isn't one or has no lookup form
/// (VAL-220, RFC 6376 §3.5).
fn signing_domains(dkim: &[DkimSigning]) -> Result<Vec<DomainName>, SigningOptionsError> {
    let mut domains = Vec::with_capacity(dkim.len());
    for (index, signing) in dkim.iter().enumerate() {
        let place = SignaturePlace::Dkim { index };
        let Ok(domain) = signing_domain(signing.domain.as_bytes(), Octets::Utf8) else {
            return Err(SigningOptionsError::SigningDomainInvalid { place });
        };
        if lookup_form(&signing.domain).is_err() {
            return Err(SigningOptionsError::SigningDomainInvalid { place });
        }
        domains.push(domain);
    }
    Ok(domains)
}

/// Checks that the selector of each entry of `dkim` matches `selector` of
/// RFC 6376 §3.1 and makes a key name with a lookup form with the entry's
/// domain in `domains`, and gives the error with the place of the first entry
/// that doesn't (VAL-221, ADS-004).
fn check_selectors(
    dkim: &[DkimSigning],
    domains: &[DomainName],
) -> Result<(), SigningOptionsError> {
    for (index, (signing, domain)) in dkim.iter().zip(domains).enumerate() {
        let place = SignaturePlace::Dkim { index };
        let Ok(selector) = selector(&signing.selector, Octets::Utf8) else {
            return Err(SigningOptionsError::SelectorInvalid { place });
        };
        if key_name(&selector, domain).is_none() {
            return Err(SigningOptionsError::SelectorInvalid { place });
        }
    }
    Ok(())
}

/// Checks that no entry of `dkim` states ML-DSA-44, which DKIM doesn't
/// define, and gives the error with the place of the first that does
/// (VAL-222, DKS-001).
#[cfg(feature = "unstable-dkim2")]
fn check_algorithms(dkim: &[DkimSigning]) -> Result<(), SigningOptionsError> {
    for (index, signing) in dkim.iter().enumerate() {
        if signing.statement.algorithm == Algorithm::Mldsa44 {
            return Err(SigningOptionsError::AlgorithmNotAllowed { index });
        }
    }
    Ok(())
}

/// The bits of the RSA modulus that `statement`, of the entry at `index`,
/// states, or `None` for an Ed25519 key, or the error when its public key
/// doesn't decode for its algorithm (VAL-223, RFC 8463 §4.2, ADR 0026).
fn modulus_bits(
    statement: &SignerStatement,
    index: usize,
) -> Result<Option<u64>, SigningOptionsError> {
    let place = SignaturePlace::Dkim { index };
    match statement.algorithm {
        Algorithm::RsaSha256 => match KeyData::decode(&statement.public_key) {
            Ok(data) => Ok(Some(data.modulus_bits())),
            Err(_) => Err(SigningOptionsError::PublicKeyInvalid { place }),
        },
        Algorithm::Ed25519Sha256 => match ed25519::PublicKey::from_bytes(&statement.public_key) {
            Ok(_) => Ok(None),
            Err(_) => Err(SigningOptionsError::PublicKeyInvalid { place }),
        },
        // VAL-222 has refused it already.
        #[cfg(feature = "unstable-dkim2")]
        Algorithm::Mldsa44 => Err(SigningOptionsError::AlgorithmNotAllowed { index }),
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
/// it, the `x=` of the signature, has at most twelve digits (VAL-228,
/// RFC 6376 §3.5).
fn check_expirations(
    dkim: &[DkimSigning],
    time: VerificationTime,
) -> Result<(), SigningOptionsError> {
    for (index, signing) in dkim.iter().enumerate() {
        let Some(expiration) = signing.expiration else {
            continue;
        };
        let fits = match time.unix_seconds().checked_add(expiration) {
            Some(seconds) => seconds <= LARGEST_SECONDS,
            None => false,
        };
        if expiration == 0 || !fits {
            return Err(SigningOptionsError::ExpirationInvalid { index });
        }
    }
    Ok(())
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

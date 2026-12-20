//! The rules of the signing options that [`Signing::new`] checks.

#[cfg(doc)]
use crate::Signing;
use crate::address::dkim::{selector, signing_domain};
use crate::address::envelope::Octets;
use crate::address::parts::DomainName;
use crate::dkim::field::key_name;
use crate::idna::lookup::lookup_form;
use crate::trace::recorder::MESSAGE_ID_SIZE;
use crate::{DkimSigning, SignaturePlace, SigningOptions, SigningOptionsError};

/// Checks the rules of `options` in the order of the validation table of
/// [`Signing::new`], and gives the error of the first one broken.
#[cfg_attr(not(test), expect(dead_code, reason = "public once VAL-228 is in"))]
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
    check_selectors(&options.dkim, &domains)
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

//! The rules of [`Dkim2Signing`], the options of DKIM2 signing (VAL-230 to VAL-236). The rules of
//! its revision are in [`revision`].

use super::revision;
use crate::address::dkim::{dkim2_domain, selector};
use crate::address::envelope::Octets;
use crate::crypto::rsa::KeyData;
use crate::crypto::{ed25519, mldsa};
use crate::dkim::key_check::RSA_FEWEST_BITS;
use crate::dkim2::keys::key_name;
use crate::idna::lookup::lookup_form;
use crate::sign::dkim2_signing::{Dkim2Signer, Dkim2Signing};
use crate::{Algorithm, Limits, LineBreak, SignaturePlace, SigningOptionsError};
use std::collections::BTreeSet;

/// A signer of the DKIM2 signature, with its place.
struct Placed<'a> {
    /// The place of its group, from 0.
    group: usize,
    /// Its place in the group, from 0.
    signer: usize,
    /// What the signing caller gave for it.
    options: &'a Dkim2Signer,
}

impl Placed<'_> {
    /// The signer's place in the options.
    fn place(&self) -> SignaturePlace {
        SignaturePlace::Dkim2Signer {
            group: self.group,
            signer: self.signer,
        }
    }
}

/// What the rules learn from the RSA key that a signer states.
struct RsaKey {
    /// The bits of the modulus.
    bits: u64,
    /// Whether the public exponent is 65537.
    exponent_is_65537: bool,
}

/// Checks the rules of `signing`, with the limits `limits` and field values that fold with
/// `folds`, in the order of the validation table of [`Signing::new`](crate::Signing::new), and
/// gives the error of the first rule broken.
pub(super) fn validate(
    signing: &Dkim2Signing,
    limits: &Limits,
    folds: LineBreak,
) -> Result<(), SigningOptionsError> {
    check_domain(&signing.domain)?;
    let signers = placed(&signing.groups)?;
    let names = key_names(&signers, &signing.domain)?;
    check_repeats(&signers, names)?;
    let mut keys = Vec::new();
    for signer in &signers {
        if let Some(key) = rsa_key(signer)? {
            keys.push((signer, key));
        }
    }
    check_rsa_keys(&keys, limits.rsa_key_bits)?;
    if let Some(revision) = &signing.revision {
        revision::validate(revision, folds)?;
    }
    Ok(())
}

/// Checks that `domain` is an RFC 5321 Domain, in A-labels or U-labels, with a lookup form
/// (VAL-230, draft-09 §10.8).
fn check_domain(domain: &str) -> Result<(), SigningOptionsError> {
    let place = SignaturePlace::Dkim2;
    if dkim2_domain(domain.as_bytes(), Octets::Utf8).is_err() || lookup_form(domain).is_err() {
        return Err(SigningOptionsError::SigningDomainInvalid { place });
    }
    Ok(())
}

/// Every signer of `groups` with its place, in order, or the error when there is no group or a
/// group has no signer (VAL-231, draft-09 §10.9).
fn placed(groups: &[Vec<Dkim2Signer>]) -> Result<Vec<Placed<'_>>, SigningOptionsError> {
    if groups.is_empty() {
        return Err(SigningOptionsError::NoSigner { group: None });
    }
    let mut all = Vec::new();
    for (group, signers) in groups.iter().enumerate() {
        if signers.is_empty() {
            return Err(SigningOptionsError::NoSigner { group: Some(group) });
        }
        for (signer, options) in signers.iter().enumerate() {
            all.push(Placed {
                group,
                signer,
                options,
            });
        }
    }
    Ok(all)
}

/// The lookup form of the key name of each of `signers` at `domain`, in ASCII lowercase and in
/// order, or the error with the place of the first signer whose selector isn't one, in A-labels
/// or U-labels, or makes a key name with no lookup form (VAL-232, dns-03 §3, ADS-004).
fn key_names(signers: &[Placed<'_>], domain: &str) -> Result<Vec<String>, SigningOptionsError> {
    let mut names = Vec::with_capacity(signers.len());
    for signer in signers {
        let given = &signer.options.selector;
        let name = match selector(given, Octets::Utf8) {
            Ok(_) => key_name(given, domain.as_bytes()),
            Err(_) => None,
        };
        let Some(name) = name else {
            let place = signer.place();
            return Err(SigningOptionsError::SelectorInvalid { place });
        };
        names.push(name.to_ascii_lowercase());
    }
    Ok(names)
}

/// Checks that no two of `signers` have the same selector, so the same key name in `names`, and
/// gives the error with the place of the first signer whose selector an earlier one has (VAL-233,
/// draft-09 §10.9, ADS-003).
fn check_repeats(signers: &[Placed<'_>], names: Vec<String>) -> Result<(), SigningOptionsError> {
    let mut earlier = BTreeSet::new();
    for (signer, name) in signers.iter().zip(names) {
        if !earlier.insert(name) {
            return Err(SigningOptionsError::SelectorRepeated {
                group: signer.group,
                signer: signer.signer,
            });
        }
    }
    Ok(())
}

/// What the rules learn from the RSA key that `signer` states, `None` for a key of another type,
/// or the error when the key doesn't decode for its algorithm (VAL-234, dns-03 §4, ADR 0026).
fn rsa_key(signer: &Placed<'_>) -> Result<Option<RsaKey>, SigningOptionsError> {
    let statement = &signer.options.statement;
    let key = &statement.public_key;
    let decodes = match statement.algorithm {
        Algorithm::RsaSha256 => match KeyData::decode(key) {
            Ok(data) => {
                return Ok(Some(RsaKey {
                    bits: data.modulus_bits(),
                    exponent_is_65537: data.exponent_is_65537(),
                }));
            }
            Err(_) => false,
        },
        Algorithm::Ed25519Sha256 => ed25519::PublicKey::from_bytes(key).is_ok(),
        Algorithm::Mldsa44 => mldsa::PublicKey::from_bytes(key).is_ok(),
    };
    if !decodes {
        let place = signer.place();
        return Err(SigningOptionsError::PublicKeyInvalid { place });
    }
    Ok(None)
}

/// Checks each RSA key of `keys`, with the signer that states it: first that its modulus has
/// 1,024 to `rsa_key_bits` bits (VAL-235, draft-09 §3.2, SAF-002), then that its public exponent
/// is 65537 (VAL-236, draft-09 §3.2). The error carries the place of the first signer that breaks
/// the rule.
fn check_rsa_keys(
    keys: &[(&Placed<'_>, RsaKey)],
    rsa_key_bits: u32,
) -> Result<(), SigningOptionsError> {
    for (signer, key) in keys {
        let bits = key.bits;
        let place = signer.place();
        if bits < RSA_FEWEST_BITS {
            return Err(SigningOptionsError::RsaKeyTooSmall { place, bits });
        }
        if bits > u64::from(rsa_key_bits) {
            return Err(SigningOptionsError::RsaKeyTooLarge { place, bits });
        }
    }
    for (signer, key) in keys {
        if !key.exponent_is_65537 {
            return Err(SigningOptionsError::RsaExponentNot65537 {
                group: signer.group,
                signer: signer.signer,
            });
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use crate::crypto::rsa::tests::key;
    use crate::sign::dkim2_signing::{Dkim2Flags, Dkim2Signer, Dkim2Signing};
    use crate::{
        Algorithm, SignaturePlace, SignerStatement, Signing, SigningOptions, SigningOptionsError,
        VerificationTime,
    };

    /// The statement of an RSA key whose modulus is `octets` octets 0xff, with `exponent`.
    fn rsa(octets: usize, exponent: &[u8]) -> SignerStatement {
        let public_key = key(&vec![0xff; octets], exponent);
        SignerStatement::new(Algorithm::RsaSha256, public_key)
    }

    /// A signer with `selector` and `statement`.
    fn signer(selector: &str, statement: SignerStatement) -> Dkim2Signer {
        Dkim2Signer::new(selector.as_bytes().to_vec(), statement)
    }

    /// The first signer of each test: `sel` with an RSA key of 2,048 bits.
    fn first() -> Dkim2Signer {
        signer("sel", rsa(256, &[1, 0, 1]))
    }

    /// What `Signing::new` gives for DKIM2 signing for `domain` with `groups`, alone.
    fn created(
        domain: &str,
        groups: Vec<Vec<Dkim2Signer>>,
    ) -> Result<Signing, SigningOptionsError> {
        let time = VerificationTime::from_unix_seconds(0).unwrap();
        let mut options = SigningOptions::new(time);
        options.dkim2 = Some(Dkim2Signing::new(domain.to_owned(), groups));
        Signing::new(options)
    }

    /// The error for `second` as the second signer of the only group.
    fn refused(second: Dkim2Signer) -> SigningOptionsError {
        created("void.test", vec![vec![first(), second]]).unwrap_err()
    }

    /// The place of the second signer of the first group.
    const SECOND: SignaturePlace = SignaturePlace::Dkim2Signer {
        group: 0,
        signer: 1,
    };

    /// SIGN-073, DK2-003 and SGN-006: the defaults of the DKIM2 signature.
    #[test]
    fn sign_073_the_defaults_of_dkim2_signing() {
        let signing = Dkim2Signing::new("void.test".to_owned(), vec![vec![first()]]);
        assert_eq!(signing.domain, "void.test");
        let [group] = signing.groups.as_slice() else {
            panic!("one group");
        };
        assert_eq!(group[0].selector, b"sel");
        assert_eq!(group[0].statement, rsa(256, &[1, 0, 1]));
        assert_eq!(signing.mail_from, None);
        assert!(signing.rcpt_to.is_empty());
        assert_eq!(signing.next_domain, None);
        assert_eq!(signing.nonce, None);
        assert_eq!(signing.flags, Dkim2Flags::default());
        assert!(!signing.flags.feedback && !signing.flags.feedhere && !signing.flags.exploded);
        assert_eq!(signing.revision, None);
        assert!(!signing.verify);
    }

    /// API-230, VAL-230, VAL-250, ADS-008 and draft-09 §10.8: `d=` is an RFC 5321 Domain with a
    /// lookup form, and a DKIM2 signature alone is a signature to add.
    #[test]
    fn api_230_a_domain_is_a_domain_with_a_lookup_form() {
        let long = format!("{}.void.test", "a".repeat(64));
        for domain in [long.as_str(), "[192.0.2.1]"] {
            let error = created(domain, vec![vec![first()]]).unwrap_err();
            let place = SignaturePlace::Dkim2;
            assert_eq!(error, SigningOptionsError::SigningDomainInvalid { place });
            let message = "signing_options.signing_domain_invalid: dkim2 has a domain ";
            assert!(error.to_string().starts_with(message));
        }
        for domain in ["test", "ü.void.test"] {
            assert!(created(domain, vec![vec![first()]]).is_ok());
        }
    }

    /// API-231, VAL-231 and draft-09 §10.9: a DKIM2 signature has a group, and each group a
    /// signer.
    #[test]
    fn api_231_a_dkim2_signature_has_a_signer_in_each_group() {
        let error = created("void.test", Vec::new()).unwrap_err();
        assert_eq!(error, SigningOptionsError::NoSigner { group: None });
        assert_eq!(error.code(), "signing_options.no_signer");
        let message = "signing_options.no_signer: dkim2 has no group of signers";
        assert_eq!(error.to_string(), message);
        let error = created("void.test", vec![vec![first()], Vec::new()]).unwrap_err();
        assert_eq!(error, SigningOptionsError::NoSigner { group: Some(1) });
        let message = "signing_options.no_signer: dkim2.groups[1] has no signer";
        assert_eq!(error.to_string(), message);
    }

    /// API-232, VAL-232, DNS-008 and dns-03 §3: a selector matches `selector`, in A-labels or
    /// U-labels, and its key name has a lookup form.
    #[test]
    fn api_232_a_selector_makes_a_key_name() {
        for selector in ["a b", "a".repeat(64).as_str()] {
            let error = refused(signer(selector, rsa(256, &[1, 0, 1])));
            let place = SECOND;
            assert_eq!(error, SigningOptionsError::SelectorInvalid { place });
            let message = "signing_options.selector_invalid: dkim2.groups[0][1] ";
            assert!(error.to_string().starts_with(message));
        }
        let group = vec![first(), signer("ü", rsa(256, &[1, 0, 1]))];
        assert!(created("void.test", vec![group]).is_ok());
    }

    /// API-233, VAL-233, ADS-003 and draft-09 §10.9: no selector appears twice, whatever its
    /// case, in one group or in two.
    #[test]
    fn api_233_a_selector_appears_once() {
        let ed25519 = SignerStatement::new(Algorithm::Ed25519Sha256, vec![0; 32]);
        let error = refused(signer("sel", ed25519.clone()));
        let (group, second) = (0, 1);
        let repeated = SigningOptionsError::SelectorRepeated {
            group,
            signer: second,
        };
        assert_eq!(error, repeated);
        assert_eq!(error.code(), "signing_options.selector_repeated");
        let message = "signing_options.selector_repeated: dkim2.groups[0][1] ";
        assert!(error.to_string().starts_with(message));
        let groups = vec![vec![first()], vec![signer("SEL", ed25519)]];
        let error = created("void.test", groups).unwrap_err();
        let repeated = SigningOptionsError::SelectorRepeated {
            group: 1,
            signer: 0,
        };
        assert_eq!(error, repeated);
    }

    /// API-234, VAL-234, DK2-011 and dns-03 §4: a stated key decodes for its algorithm.
    #[test]
    fn api_234_a_stated_key_decodes_for_its_algorithm() {
        let sizes = [
            (Algorithm::Mldsa44, 1311),
            (Algorithm::Ed25519Sha256, 31),
            (Algorithm::RsaSha256, 32),
        ];
        for (algorithm, size) in sizes {
            let error = refused(signer(
                "two",
                SignerStatement::new(algorithm, vec![0; size]),
            ));
            let place = SECOND;
            assert_eq!(error, SigningOptionsError::PublicKeyInvalid { place });
            let message = "signing_options.public_key_invalid: dkim2.groups[0][1] ";
            assert!(error.to_string().starts_with(message));
        }
        let mldsa = SignerStatement::new(Algorithm::Mldsa44, vec![0; 1312]);
        let ed25519 = SignerStatement::new(Algorithm::Ed25519Sha256, vec![0; 32]);
        let groups = vec![
            vec![first(), signer("two", mldsa)],
            vec![signer("three", ed25519)],
        ];
        assert!(created("void.test", groups).is_ok());
    }

    /// API-235, VAL-235, SAF-002 and draft-09 §3.2: a stated RSA modulus has 1,024 to
    /// `rsa_key_bits` bits.
    #[test]
    fn api_235_the_bits_of_a_stated_rsa_key() {
        let place = SECOND;
        let error = refused(signer("two", rsa(64, &[1, 0, 1])));
        let too_small = SigningOptionsError::RsaKeyTooSmall { place, bits: 512 };
        assert_eq!(error, too_small);
        let error = refused(signer("two", rsa(1024, &[1, 0, 1])));
        let too_large = SigningOptionsError::RsaKeyTooLarge { place, bits: 8192 };
        assert_eq!(error, too_large);
        let group = vec![first(), signer("two", rsa(128, &[1, 0, 1]))];
        assert!(created("void.test", vec![group]).is_ok());
    }

    /// SIGN-005, VAL-236 and draft-09 §3.2: DKIM2 takes no RSA key with an exponent other than
    /// 65537.
    #[test]
    fn sign_005_dkim2_refuses_the_exponent_3() {
        let error = refused(signer("two", rsa(256, &[3])));
        let not_65537 = SigningOptionsError::RsaExponentNot65537 {
            group: 0,
            signer: 1,
        };
        assert_eq!(error, not_65537);
        assert_eq!(error.code(), "signing_options.rsa_exponent_not_65537");
        let message = "signing_options.rsa_exponent_not_65537: dkim2.groups[0][1] states an RSA \
                       key whose public exponent isn't 65537";
        assert_eq!(error.to_string(), message);
    }
}

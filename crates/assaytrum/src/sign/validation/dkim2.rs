//! The rules of [`Dkim2Signing`], the options of DKIM2 signing (VAL-230 to VAL-241, VAL-246). The
//! rules of its revision are in [`revision`].

use super::revision;
use crate::address::dkim::{dkim2_domain, selector};
use crate::address::envelope::{
    ForwardPath, Mailbox, Octets, ReversePath, forward_path, reverse_path,
};
use crate::address::parts::Host;
use crate::crypto::rsa::KeyData;
use crate::crypto::{ed25519, mldsa, nistp384};
use crate::dkim::key_check::RSA_FEWEST_BITS;
use crate::dkim2::custody::{form, host_name, relaxed_match};
use crate::dkim2::fields::signature::nonce_fault;
use crate::dkim2::key;
use crate::dkim2::keys::key_name;
use crate::dkim2::recipe_writing::described;
use crate::dkim2::signing::fields::{CustodyTags, OptionTags};
use crate::dkim2::signing::options::{Dkim2Signer, Dkim2Signing};
use crate::dkim2::signing::{Checked, SignerTags};
use crate::idna::lookup::lookup_form;
use crate::limits::as_size;
use crate::{Algorithm, Limits, SignaturePlace, SigningOptions, SigningOptionsError};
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

/// What the rules learn from the key that a signer states.
struct StatedKey {
    /// The algorithm.
    algorithm: key::Algorithm,
    /// The size of each signature that the key gives, in octets.
    signature_size: usize,
    /// What the rules on RSA keys read, or `None` for a key of another type.
    rsa: Option<RsaKey>,
}

/// What the rules learn from an RSA key.
struct RsaKey {
    /// The bits of the modulus.
    bits: u64,
    /// Whether the public exponent is 65537.
    exponent_is_65537: bool,
}

/// Checks the rules of `signing`, of `options`, in the order of the validation table of
/// [`Signing::new`](crate::Signing::new), and gives what the options fix for DKIM2 signing, or the
/// error of the first rule broken.
pub(super) fn validate(
    signing: &Dkim2Signing,
    options: &SigningOptions,
) -> Result<Checked, SigningOptionsError> {
    let domain = domain_form(&signing.domain, SignaturePlace::Dkim2)?;
    let signers = placed(&signing.groups)?;
    let (selectors, names) = selectors(&signers, &signing.domain)?;
    check_repeats(&signers, names)?;
    let mut keys = Vec::with_capacity(signers.len());
    for signer in &signers {
        keys.push((signer, stated_key(signer)?));
    }
    check_rsa_keys(&keys, options.limits.rsa_key_bits)?;
    let custody = custody(signing, &domain, &options.limits)?;
    if let Some(nonce) = &signing.nonce
        && nonce_fault(nonce.as_bytes()).is_some()
    {
        return Err(SigningOptionsError::NonceInvalid);
    }
    let recipes = match &signing.revision {
        Some(revision) => {
            revision::validate(revision, options.field_form.folds)?;
            described(revision, options.field_form)
        }
        None => None,
    };
    let mut groups = vec![Vec::new(); signing.groups.len()];
    for ((signer, key), selector) in keys.into_iter().zip(selectors) {
        if let Some(group) = groups.get_mut(signer.group) {
            group.push(SignerTags {
                selector,
                algorithm: key.algorithm,
                signature_size: key.signature_size,
            });
        }
    }
    let tags = OptionTags {
        timestamp: options.time.unix_seconds(),
        domain,
        custody,
        nonce: signing.nonce.clone(),
        flags: signing.flags,
    };
    Ok(Checked {
        tags,
        groups,
        recipes,
        verify: signing.verify,
    })
}

/// The lookup form of `domain`, the `d=` or `nd=` at `place`, or the error when it isn't an
/// RFC 5321 Domain, in A-labels or U-labels, with a lookup form (VAL-230, VAL-240, draft-12
/// §10.7, §10.8).
fn domain_form(domain: &str, place: SignaturePlace) -> Result<String, SigningOptionsError> {
    if dkim2_domain(domain.as_bytes(), Octets::Utf8).is_ok()
        && let Ok(form) = lookup_form(domain)
    {
        return Ok(form);
    }
    Err(SigningOptionsError::SigningDomainInvalid { place })
}

/// Every signer of `groups` with its place, in order, or the error when there is no group or a
/// group has no signer (VAL-231, draft-12 §10.9).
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

/// The lookup form of the selector of each of `signers`, and that of its key name at `domain` in
/// ASCII lowercase, each in order, or the error with the place of the first signer whose selector
/// isn't one, in A-labels or U-labels, or makes a key name with no lookup form (VAL-232, dns-04
/// §3, ADS-004).
fn selectors(
    signers: &[Placed<'_>],
    domain: &str,
) -> Result<(Vec<String>, Vec<String>), SigningOptionsError> {
    let mut forms = Vec::with_capacity(signers.len());
    let mut names = Vec::with_capacity(signers.len());
    for signer in signers {
        let given = &signer.options.selector;
        let parsed = selector(given, Octets::Utf8);
        // A selector that parses is UTF-8, and has a lookup form when the key name that holds it
        // has one.
        if let (Ok(_), Ok(text)) = (parsed, core::str::from_utf8(given))
            && let Some(name) = key_name(given, domain.as_bytes())
            && let Ok(form) = lookup_form(text)
        {
            forms.push(form);
            names.push(name.to_ascii_lowercase());
        } else {
            let place = signer.place();
            return Err(SigningOptionsError::SelectorInvalid { place });
        }
    }
    Ok((forms, names))
}

/// Checks that no two of `signers` have the same selector, so the same key name in `names`, and
/// gives the error with the place of the first signer whose selector an earlier one has (VAL-233,
/// draft-12 §10.9, ADS-003).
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

/// What the rules learn from the key that `signer` states, or the error when the key doesn't
/// decode for its algorithm (VAL-234, dns-04 §4, ADR 0026).
fn stated_key(signer: &Placed<'_>) -> Result<StatedKey, SigningOptionsError> {
    let statement = &signer.options.statement;
    let key = &statement.public_key;
    let mut rsa = None;
    let decoded = match statement.algorithm {
        Algorithm::RsaSha256 => match KeyData::decode(key) {
            Ok(data) => {
                rsa = Some(RsaKey {
                    bits: data.modulus_bits(),
                    exponent_is_65537: data.exponent_is_65537(),
                });
                Some((key::Algorithm::RsaSha256, data.modulus_octets()))
            }
            Err(_) => None,
        },
        Algorithm::Ed25519Sha256 => match ed25519::PublicKey::from_bytes(key) {
            Ok(_) => Some((key::Algorithm::Ed25519Sha256, ed25519::SIGNATURE_LEN)),
            Err(_) => None,
        },
        Algorithm::Nistp384Sha384 => match nistp384::PublicKey::from_bytes(key) {
            Ok(_) => Some((key::Algorithm::NistP384Sha384, nistp384::SIGNATURE_LEN)),
            Err(_) => None,
        },
        Algorithm::Mldsa44 => match mldsa::PublicKey::from_bytes(key) {
            Ok(_) => Some((key::Algorithm::MlDsa44, mldsa::SIGNATURE_LEN)),
            Err(_) => None,
        },
    };
    let Some((algorithm, signature_size)) = decoded else {
        let place = signer.place();
        return Err(SigningOptionsError::PublicKeyInvalid { place });
    };
    Ok(StatedKey {
        algorithm,
        signature_size,
        rsa,
    })
}

/// Checks each RSA key of `keys`, with the signer that states it: first that its modulus has
/// 1,024 to `rsa_key_bits` bits (VAL-235, draft-12 §3.2, SAF-002), then that its public exponent
/// is 65537 (VAL-236, draft-12 §3.2). The error carries the place of the first signer that breaks
/// the rule.
fn check_rsa_keys(
    keys: &[(&Placed<'_>, StatedKey)],
    rsa_key_bits: u32,
) -> Result<(), SigningOptionsError> {
    for (signer, key) in keys {
        let Some(RsaKey { bits, .. }) = key.rsa else {
            continue;
        };
        let place = signer.place();
        if bits < RSA_FEWEST_BITS {
            return Err(SigningOptionsError::RsaKeyTooSmall { place, bits });
        }
        if bits > u64::from(rsa_key_bits) {
            return Err(SigningOptionsError::RsaKeyTooLarge { place, bits });
        }
    }
    for (signer, key) in keys {
        if let Some(rsa) = &key.rsa
            && !rsa.exponent_is_65537
        {
            return Err(SigningOptionsError::RsaExponentNot65537 {
                group: signer.group,
                signer: signer.signer,
            });
        }
    }
    Ok(())
}

/// `nd=` when `signing` has `next_domain` alone, or `mf=` and `rt=` when it has `mail_from` and at
/// least one `rcpt_to` (VAL-237, draft-12 §10, §10.7), under the rules of its domain or its paths
/// (VAL-238 to VAL-240, VAL-246). `domain` is `d=`, and `limits` gives `rcpt_to_count`,
/// `rt_entry_count` and `address_size`.
fn custody(
    signing: &Dkim2Signing,
    domain: &str,
    limits: &Limits,
) -> Result<CustodyTags, SigningOptionsError> {
    let rcpt_to = signing.rcpt_to.as_slice();
    let mail_from = match (&signing.next_domain, &signing.mail_from, rcpt_to) {
        (Some(next), None, []) => {
            let next = domain_form(next, SignaturePlace::Dkim2NextDomain)?;
            return Ok(CustodyTags::Next(next));
        }
        (None, Some(mail_from), [_, ..]) => mail_from,
        _ => return Err(SigningOptionsError::Dkim2EnvelopeInvalid),
    };
    // The count comes first, so it bounds the paths that the next rule parses (SAF-004).
    let most = limits.rcpt_to_count.min(limits.rt_entry_count);
    if rcpt_to.len() > as_size(most) {
        return Err(SigningOptionsError::RcptToLimit);
    }
    let limit = as_size(limits.address_size);
    let Some((mail_from, sender)) = recorded_mail_from(mail_from, limit) else {
        let place = SignaturePlace::Dkim2MailFrom;
        return Err(SigningOptionsError::PathInvalid { place });
    };
    let mut recipients = Vec::with_capacity(rcpt_to.len());
    for (index, path) in rcpt_to.iter().enumerate() {
        let Some(recipient) = recorded_rcpt_to(path, limit) else {
            let place = SignaturePlace::Dkim2RcptTo { index };
            return Err(SigningOptionsError::PathInvalid { place });
        };
        recipients.push(recipient);
    }
    if let Some(sender) = sender {
        check_mail_from(&sender, domain)?;
    }
    Ok(CustodyTags::Envelope {
        mail_from,
        recipients,
    })
}

/// The octets that `mf=` records for the outgoing MAIL FROM `path`, and its mailbox, or `None` for
/// `<>`. Gives `None` when `path` isn't a Reverse-path of at most `limit` octets, as given and as
/// recorded (VAL-238, draft-12 §10.5).
fn recorded_mail_from(path: &[u8], limit: usize) -> Option<(Vec<u8>, Option<Mailbox>)> {
    match reverse_path(path, limit).ok()? {
        ReversePath::Null => Some((path.to_vec(), None)),
        ReversePath::Mailbox(mailbox) => Some((recorded(path, &mailbox, limit)?, Some(mailbox))),
    }
}

/// The octets that `rt=` records for the outgoing RCPT TO `path`, or `None` when it isn't a
/// Forward-path of at most `limit` octets, as given and as recorded (VAL-238, draft-12 §10.6).
fn recorded_rcpt_to(path: &[u8], limit: usize) -> Option<Vec<u8>> {
    match forward_path(path, limit).ok()? {
        ForwardPath::Postmaster => Some(path.to_vec()),
        ForwardPath::Mailbox(mailbox) => recorded(path, &mailbox, limit),
    }
}

/// Checks that the domain of `sender`, the mailbox of MAIL FROM, is `domain`, the `d=` in lookup
/// form, or a subdomain of it, as a verifier compares them (VAL-246, draft-12 §7.1 item 2,
/// §10.8). An address literal never matches (§7.2 step 2).
fn check_mail_from(sender: &Mailbox, domain: &str) -> Result<(), SigningOptionsError> {
    let sender = form(host_name(&sender.host));
    match relaxed_match(sender.as_deref(), Some(domain)) {
        true => Ok(()),
        false => Err(SigningOptionsError::MailFromMismatch),
    }
}

/// The octets that `mf=` or `rt=` records for `path`, which parsed as `mailbox`: the local part
/// as given and the domain in lookup form (draft-12 §18), or the address literal as given, in
/// angle brackets. A source route stays out, since RFC 5321 §4.1.2 has systems ignore it and
/// §4.1.1.3 strip it. `None` when the domain has no lookup form, or for more than `limit` octets.
fn recorded(path: &[u8], mailbox: &Mailbox, limit: usize) -> Option<Vec<u8>> {
    let mut octets = b"<".to_vec();
    octets.extend_from_slice(path.get(mailbox.local_part.written.clone())?);
    octets.push(b'@');
    match &mailbox.host {
        Host::Domain(domain) => octets.extend_from_slice(domain.lookup()?.as_bytes()),
        Host::Literal(written, _) => octets.extend_from_slice(path.get(written.clone())?),
    }
    octets.push(b'>');
    (octets.len() <= limit).then_some(octets)
}

#[cfg(test)]
mod tests {
    use crate::crypto::nistp384::tests::public_key;
    use crate::crypto::rsa::tests::key as rsa_key;
    use crate::dkim2::key;
    use crate::dkim2::signing::fields::{CustodyTags, OptionTags};
    use crate::dkim2::signing::options::{Dkim2Flags, Dkim2Signer, Dkim2Signing};
    use crate::{
        Algorithm, SignaturePlace, SignerStatement, Signing, SigningOptions, SigningOptionsError,
        VerificationTime,
    };

    /// The statement of an RSA key whose modulus is `octets` octets 0xff, with `exponent`.
    fn rsa(octets: usize, exponent: &[u8]) -> SignerStatement {
        let public_key = rsa_key(&vec![0xff; octets], exponent);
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

    /// DKIM2 signing for `domain` with `groups`, with an outgoing envelope from `domain`.
    fn signing(domain: &str, groups: Vec<Vec<Dkim2Signer>>) -> Dkim2Signing {
        let mut signing = Dkim2Signing::new(domain.to_owned(), groups);
        signing.mail_from = Some(format!("<a@{domain}>").into_bytes());
        signing.rcpt_to = vec![b"<b@void.test>".to_vec()];
        signing
    }

    /// Options with the time 0 and `signing` alone.
    fn options(signing: Dkim2Signing) -> SigningOptions {
        let time = VerificationTime::from_unix_seconds(0).unwrap();
        let mut options = SigningOptions::new(time);
        options.dkim2 = Some(signing);
        options
    }

    /// What `Signing::new` gives for DKIM2 signing for `domain` with `groups`, alone.
    fn created(
        domain: &str,
        groups: Vec<Vec<Dkim2Signer>>,
    ) -> Result<Signing, SigningOptionsError> {
        Signing::new(options(signing(domain, groups)))
    }

    /// What `Signing::new` gives for DKIM2 signing with the outgoing MAIL FROM and RCPT TO paths.
    fn sent(mail_from: Option<&str>, rcpt_to: &[&str]) -> Result<Signing, SigningOptionsError> {
        let mut signing = signing("void.test", vec![vec![first()]]);
        signing.mail_from = match mail_from {
            Some(path) => Some(path.as_bytes().to_vec()),
            None => None,
        };
        signing.rcpt_to = Vec::new();
        for path in rcpt_to {
            signing.rcpt_to.push(path.as_bytes().to_vec());
        }
        Signing::new(options(signing))
    }

    /// DKIM2 signing with `next_domain` alone.
    fn next(next_domain: &str) -> Dkim2Signing {
        let mut signing = Dkim2Signing::new("void.test".to_owned(), vec![vec![first()]]);
        signing.next_domain = Some(next_domain.to_owned());
        signing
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

    /// API-230, VAL-230, VAL-250, ADS-008 and draft-12 §10.8: `d=` is an RFC 5321 Domain with a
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

    /// API-231, VAL-231 and draft-12 §10.9: a DKIM2 signature has a group, and each group a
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

    /// SIGN-092, DK2-003, ADS-002 and draft-12 §18: DKIM2 signing keeps the tag values that the
    /// rules checked, with domains in lookup form.
    #[test]
    fn sign_092_signing_keeps_the_checked_dkim2_values() {
        let groups = vec![vec![first()]];
        let mut signing = Dkim2Signing::new("ü.void.test".to_owned(), groups);
        signing.mail_from = Some("<@a.test:a@m.ü.void.test>".as_bytes().to_vec());
        for path in ["<b@ü.test>", "<Postmaster>", "<c@[192.0.2.1]>"] {
            signing.rcpt_to.push(path.as_bytes().to_vec());
        }
        signing.nonce = Some("id42".to_owned());
        signing.flags.feedback = true;
        let mut recipients = Vec::new();
        for path in ["<b@xn--tda.test>", "<Postmaster>", "<c@[192.0.2.1]>"] {
            recipients.push(path.as_bytes().to_vec());
        }
        let tags = OptionTags {
            timestamp: 1_700_000_000,
            domain: "xn--tda.void.test".to_owned(),
            custody: CustodyTags::Envelope {
                mail_from: b"<a@m.xn--tda.void.test>".to_vec(),
                recipients,
            },
            nonce: Some("id42".to_owned()),
            flags: signing.flags,
        };
        let mut options = options(signing);
        options.time = VerificationTime::from_unix_seconds(1_700_000_000).unwrap();
        let signing = Signing::new(options.clone()).unwrap();
        assert_eq!(signing.signings.dkim2().unwrap().checked().tags, tags);
        options.dkim2 = Some(next("ü.test"));
        let signing = Signing::new(options).unwrap();
        let tags = &signing.signings.dkim2().unwrap().checked().tags;
        assert_eq!(tags.domain, "void.test");
        assert_eq!(tags.custody, CustodyTags::Next("xn--tda.test".to_owned()));
        assert_eq!((&tags.nonce, tags.flags), (&None, Dkim2Flags::default()));
    }

    /// SIGN-093, DK2-009 and draft-12 §10.9: DKIM2 signing keeps the signers of each group.
    #[test]
    fn sign_093_signing_keeps_the_signers_of_each_group() {
        let ed25519 = SignerStatement::new(Algorithm::Ed25519Sha256, vec![0; 32]);
        let mldsa = SignerStatement::new(Algorithm::Mldsa44, vec![0; 1312]);
        let one = vec![signer("ü", rsa(256, &[1, 0, 1])), signer("two", ed25519)];
        let p384 = SignerStatement::new(Algorithm::Nistp384Sha384, public_key());
        let two = vec![signer("three", mldsa), signer("four", p384)];
        let signing = created("void.test", vec![one, two]).unwrap();
        let mut kept = Vec::new();
        for group in &signing.signings.dkim2().unwrap().checked().groups {
            let mut signers = Vec::new();
            for signer in group {
                let selector = signer.selector.as_str();
                signers.push((selector, signer.algorithm, signer.signature_size));
            }
            kept.push(signers);
        }
        let first = ("xn--tda", key::Algorithm::RsaSha256, 256);
        let second = ("two", key::Algorithm::Ed25519Sha256, 64);
        let third = ("three", key::Algorithm::MlDsa44, 2_420);
        let fourth = ("four", key::Algorithm::NistP384Sha384, 96);
        assert_eq!(kept, [vec![first, second], vec![third, fourth]]);
    }

    /// API-232, VAL-232, DNS-008 and dns-04 §3: a selector matches `selector`, in A-labels or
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

    /// API-233, VAL-233, ADS-003 and draft-12 §10.9: no selector appears twice, whatever its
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

    /// API-234, VAL-234, DK2-011 and dns-04 §4: a stated key decodes for its algorithm.
    #[test]
    fn api_234_a_stated_key_decodes_for_its_algorithm() {
        let mut compressed = public_key()[..49].to_vec();
        compressed[0] = 2;
        for (algorithm, public_key) in [
            (Algorithm::Mldsa44, vec![0; 1311]),
            (Algorithm::Nistp384Sha384, compressed),
            (Algorithm::Ed25519Sha256, vec![0; 31]),
            (Algorithm::RsaSha256, vec![0; 32]),
        ] {
            let error = refused(signer("two", SignerStatement::new(algorithm, public_key)));
            let place = SECOND;
            assert_eq!(error, SigningOptionsError::PublicKeyInvalid { place });
            let message = "signing_options.public_key_invalid: dkim2.groups[0][1] ";
            assert!(error.to_string().starts_with(message));
        }
        let mldsa = SignerStatement::new(Algorithm::Mldsa44, vec![0; 1312]);
        let ed25519 = SignerStatement::new(Algorithm::Ed25519Sha256, vec![0; 32]);
        let p384 = SignerStatement::new(Algorithm::Nistp384Sha384, public_key());
        let groups = vec![
            vec![first(), signer("two", mldsa)],
            vec![signer("three", ed25519), signer("four", p384)],
        ];
        assert!(created("void.test", groups).is_ok());
    }

    /// API-235, VAL-235, SAF-002 and draft-12 §3.2: a stated RSA modulus has 1,024 to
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

    /// SIGN-005, VAL-236 and draft-12 §3.2: DKIM2 takes no RSA key with an exponent other than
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

    /// API-237, VAL-237 and draft-12 §10.7: a DKIM2 signature has `nd=` alone, or both `mf=` and
    /// `rt=`.
    #[test]
    fn api_237_the_next_domain_or_the_envelope() {
        let mut with_from = next("next.void.test");
        with_from.mail_from = Some(b"<a@void.test>".to_vec());
        let mut with_to = next("next.void.test");
        with_to.rcpt_to = vec![b"<b@void.test>".to_vec()];
        let refused = [
            Signing::new(options(with_from)),
            Signing::new(options(with_to)),
            sent(Some("<a@void.test>"), &[]),
            sent(None, &["<b@void.test>"]),
            sent(None, &[]),
        ];
        for result in refused {
            let error = result.unwrap_err();
            assert_eq!(error, SigningOptionsError::Dkim2EnvelopeInvalid);
            assert_eq!(error.code(), "signing_options.dkim2_envelope_invalid");
            let message = "signing_options.dkim2_envelope_invalid: dkim2 needs either mail_from \
                           with rcpt_to or next_domain alone";
            assert_eq!(error.to_string(), message);
        }
        assert!(Signing::new(options(next("next.void.test"))).is_ok());
        assert!(sent(Some("<a@void.test>"), &["<b@void.test>"]).is_ok());
    }

    /// API-238, VAL-238, ADS-020, ADS-021 and draft-12 §10.5, §10.6, §18: each outgoing path is
    /// one of RFC 5321 §4.1.2, and a domain in it has a lookup form.
    #[test]
    fn api_238_the_outgoing_paths() {
        for path in ["a@void.test", "<a@xn--a.test>"] {
            let error = sent(Some(path), &["<b@void.test>"]).unwrap_err();
            let place = SignaturePlace::Dkim2MailFrom;
            assert_eq!(error, SigningOptionsError::PathInvalid { place });
            assert_eq!(error.code(), "signing_options.path_invalid");
            let message = "signing_options.path_invalid: dkim2.mail_from isn't an SMTP path whose \
                           domain has a lookup form";
            assert_eq!(error.to_string(), message);
            let error = sent(Some("<>"), &["<b@void.test>", path]).unwrap_err();
            let place = SignaturePlace::Dkim2RcptTo { index: 1 };
            assert_eq!(error, SigningOptionsError::PathInvalid { place });
            let message = "signing_options.path_invalid: dkim2.rcpt_to[1] ";
            assert!(error.to_string().starts_with(message));
        }
        let rcpt_to = ["<Postmaster>", "<b@ü.test>", "<c@[192.0.2.1]>"];
        for path in ["<>", "<@xn--a.test:a@void.test>"] {
            assert!(sent(Some(path), &rcpt_to).is_ok());
        }
    }

    /// API-238, VAL-238, ADS-007 and draft-12 §18: an outgoing path has at most `address_size`
    /// octets, as given and with its domain in lookup form.
    #[test]
    fn api_238_the_size_of_an_outgoing_path() {
        let mut options = options(signing("void.test", vec![vec![first()]]));
        options.limits.address_size = 13;
        assert!(Signing::new(options.clone()).is_ok());
        options.limits.address_size = 12;
        let error = Signing::new(options.clone()).unwrap_err();
        let place = SignaturePlace::Dkim2MailFrom;
        assert_eq!(error, SigningOptionsError::PathInvalid { place });
        let mut signing = signing("void.test", vec![vec![first()]]);
        signing.rcpt_to = vec!["<b@ü.test>".as_bytes().to_vec()];
        options.dkim2 = Some(signing);
        // The path has 11 octets as given and 16 as `<b@xn--tda.test>`.
        options.limits.address_size = 16;
        assert!(Signing::new(options.clone()).is_ok());
        options.limits.address_size = 15;
        let error = Signing::new(options).unwrap_err();
        let place = SignaturePlace::Dkim2RcptTo { index: 0 };
        assert_eq!(error, SigningOptionsError::PathInvalid { place });
    }

    /// API-247, VAL-246 and draft-12 §7.2, §10.8: the domain of the outgoing MAIL FROM is `d=` or
    /// a subdomain of it, unless the path is `<>`.
    #[test]
    fn api_247_the_signing_domain_covers_mail_from() {
        let refused = [
            ("void.test", "<a@other.test>"),
            ("void.test", "<a@evoid.test>"),
            ("void.test", "<a@[192.0.2.1]>"),
            ("mail.void.test", "<a@void.test>"),
        ];
        for (domain, path) in refused {
            let mut signing = signing(domain, vec![vec![first()]]);
            signing.mail_from = Some(path.as_bytes().to_vec());
            let error = Signing::new(options(signing)).unwrap_err();
            assert_eq!(error, SigningOptionsError::MailFromMismatch, "{path}");
            assert_eq!(error.code(), "signing_options.mail_from_mismatch");
            let message = "signing_options.mail_from_mismatch: the domain of dkim2.mail_from is \
                           neither the signing domain nor a subdomain of it";
            assert_eq!(error.to_string(), message);
        }
        let covered = [
            ("void.test", "<a@VOID.test>"),
            ("void.test", "<a@b.void.test>"),
            ("void.test", "<>"),
            ("ü.test", "<a@b.xn--tda.test>"),
        ];
        for (domain, path) in covered {
            let mut signing = signing(domain, vec![vec![first()]]);
            signing.mail_from = Some(path.as_bytes().to_vec());
            assert!(Signing::new(options(signing)).is_ok(), "{path}");
        }
        let error = sent(Some("<a@other.test>"), &["<b@void.test>", "b"]).unwrap_err();
        let place = SignaturePlace::Dkim2RcptTo { index: 1 };
        assert_eq!(error, SigningOptionsError::PathInvalid { place });
    }

    /// API-239, VAL-239, SAF-004 and DK2-016: at most `rcpt_to_count` and `rt_entry_count`
    /// outgoing RCPT TO paths, counted before any path is read.
    #[test]
    fn api_239_the_count_of_outgoing_recipients() {
        let mut signing = signing("void.test", vec![vec![first()]]);
        signing.rcpt_to = vec![b"b".to_vec(); 3];
        let mut envelope = options(signing.clone());
        envelope.limits.rcpt_to_count = 2;
        let mut field = options(signing);
        field.limits.rt_entry_count = 2;
        for mut options in [envelope, field] {
            let error = Signing::new(options.clone()).unwrap_err();
            assert_eq!(error, SigningOptionsError::RcptToLimit);
            assert_eq!(error.code(), "signing_options.rcpt_to_limit");
            let message = "signing_options.rcpt_to_limit: more outgoing RCPT TO paths than ";
            assert!(error.to_string().starts_with(message));
            let signing = options.dkim2.as_mut().unwrap();
            signing.rcpt_to = vec![b"<b@void.test>".to_vec(); 2];
            assert!(Signing::new(options).is_ok());
        }
    }

    /// API-240, VAL-240 and draft-12 §10.7: `nd=` is a Domain with a lookup form.
    #[test]
    fn api_240_the_next_domain_has_a_lookup_form() {
        let long = format!("{}.void.test", "a".repeat(64));
        let error = Signing::new(options(next(&long))).unwrap_err();
        let place = SignaturePlace::Dkim2NextDomain;
        assert_eq!(error, SigningOptionsError::SigningDomainInvalid { place });
        let message = "signing_options.signing_domain_invalid: dkim2.next_domain ";
        assert!(error.to_string().starts_with(message));
    }

    /// API-241, VAL-241 and draft-12 §10.3: a nonce has at most 64 characters of printable ASCII
    /// other than `;`.
    #[test]
    fn api_241_the_nonce() {
        let mut signing = signing("void.test", vec![vec![first()]]);
        for nonce in ["a;b".to_owned(), "n".repeat(65)] {
            signing.nonce = Some(nonce);
            let error = Signing::new(options(signing.clone())).unwrap_err();
            assert_eq!(error, SigningOptionsError::NonceInvalid);
            assert_eq!(error.code(), "signing_options.nonce_invalid");
            let message = "signing_options.nonce_invalid: dkim2 has a nonce over 64 characters ";
            assert!(error.to_string().starts_with(message));
        }
        signing.nonce = Some("n".repeat(64));
        assert!(Signing::new(options(signing)).is_ok());
    }
}

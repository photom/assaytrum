//! The field checks of a DKIM-Signature field whose values decoded (RFC 6376 §6.1.1): the
//! required tags, the version, the algorithm, the canonicalization, the domain check, From in
//! `h=`, the order of `t=` and `x=`, and the DNS-name check, in that order. The first that fails
//! decides. `time` checks the field against the verification time.

use core::ops::Range;

use super::values::{Canon, Decimal, Encoded, Values};
use crate::DkimFieldCheck;
use crate::address::dkim::Identity;
use crate::address::parts::DomainName;
use crate::idna::lookup::lookup_form;
use crate::tags::canon::Canonicalization;

/// A signing algorithm that assaytrum verifies (DKV-002).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SigningAlgorithm {
    /// `rsa-sha256`.
    RsaSha256,
    /// `ed25519-sha256` (RFC 8463).
    Ed25519Sha256,
}

impl SigningAlgorithm {
    /// The algorithm's name in `a=`, such as `rsa-sha256` (RFC 6376 §3.5).
    pub(crate) fn name(self) -> &'static str {
        match self {
            SigningAlgorithm::RsaSha256 => "rsa-sha256",
            SigningAlgorithm::Ed25519Sha256 => "ed25519-sha256",
        }
    }
}

/// A DKIM-Signature field that passed the field checks, with the values the later steps read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Field {
    /// `a=`.
    pub(crate) algorithm: SigningAlgorithm,
    /// `b=`.
    pub(crate) signature: Vec<u8>,
    /// `bh=`.
    pub(crate) body_hash: Encoded,
    /// `c=`.
    pub(crate) canonicalization: Canonicalization,
    /// `d=`, whose ranges count from the start of its value.
    pub(crate) domain: DomainName,
    /// `s=`, whose ranges count from the start of its value.
    pub(crate) selector: DomainName,
    /// The lookup form of the key name `s._domainkey.d` (RFC 6376 §3.6.2.1, DNS-008).
    pub(crate) key_name: String,
    /// `h=`, the field names as ranges of the field.
    pub(crate) headers: Vec<Range<usize>>,
    /// The lookup form of `d=`, which the DNS-name check found.
    pub(crate) domain_lookup: String,
    /// `i=`, when the field has one.
    pub(crate) identity: Option<Auid>,
    /// `l=`.
    pub(crate) length: Option<Decimal>,
    /// `t=`.
    pub(crate) timestamp: Option<Decimal>,
    /// `x=`.
    pub(crate) expiration: Option<Decimal>,
}

/// The AUID of `i=` (RFC 6376 §3.5): the decoded octets, the address read from them, and the
/// lookup form of its domain, which the domain check found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Auid {
    /// The octets after dkim-quoted-printable decoding.
    pub(crate) octets: Vec<u8>,
    /// The address, whose ranges count from the start of `octets`.
    pub(crate) address: Identity,
    /// The lookup form of the address's domain.
    pub(crate) lookup: String,
}

/// The field check that failed: one of those `check_field` runs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum FieldFailure {
    /// `v`, `a`, `b`, `bh`, `d`, `h` or `s` is missing.
    MissingTag,
    /// `v=` isn't `1`.
    Version,
    /// `a=` names an algorithm assaytrum doesn't verify.
    Algorithm,
    /// `c=` names an algorithm assaytrum doesn't know, as its range in the field (RFC 6376 §3.4,
    /// ADR 0068).
    Canonicalization(Range<usize>),
    /// The domain check.
    DomainMismatch,
    /// `h=` doesn't name From.
    FromNotSigned,
    /// `x=` isn't later than `t=`.
    TimeOrder,
    /// The DNS-name check.
    Name,
}

impl FieldFailure {
    /// The check as the results name it.
    pub(crate) fn check(&self) -> DkimFieldCheck {
        match self {
            FieldFailure::MissingTag => DkimFieldCheck::MissingTag,
            FieldFailure::Version => DkimFieldCheck::Version,
            FieldFailure::Algorithm => DkimFieldCheck::Algorithm,
            FieldFailure::Canonicalization(_) => DkimFieldCheck::Canonicalization,
            FieldFailure::DomainMismatch => DkimFieldCheck::DomainMismatch,
            FieldFailure::FromNotSigned => DkimFieldCheck::FromNotSigned,
            FieldFailure::TimeOrder => DkimFieldCheck::TimeOrder,
            FieldFailure::Name => DkimFieldCheck::Name,
        }
    }
}

/// Runs the field checks on `values`, the decoded values of `field`.
pub(crate) fn check_field(field: &[u8], values: Values) -> Result<Field, FieldFailure> {
    let (
        Some(version),
        Some(algorithm),
        Some(signature),
        Some(body_hash),
        Some(domain),
        Some(headers),
        Some(selector),
    ) = (
        values.version,
        values.algorithm,
        values.signature,
        values.body_hash,
        values.domain,
        values.headers,
        values.selector,
    )
    else {
        return Err(FieldFailure::MissingTag);
    };
    if field.get(version) != Some(b"1") {
        return Err(FieldFailure::Version);
    }
    // RFC 8301 §3.1: rsa-sha1 never verifies. Keywords match as written (ADR 0067).
    let algorithm = match field.get(algorithm) {
        Some(b"rsa-sha256") => SigningAlgorithm::RsaSha256,
        Some(b"ed25519-sha256") => SigningAlgorithm::Ed25519Sha256,
        _ => return Err(FieldFailure::Algorithm),
    };
    let canonicalization = match values.canonicalization {
        Canon::Known(known) => known,
        Canon::Unrecognized(name) => return Err(FieldFailure::Canonicalization(name)),
    };
    // The domain check compares lookup forms. A d= with none passes it, and the DNS-name check
    // fails it below, so a Field never holds an i= without its lookup form.
    let domain_lookup = lookup(&domain);
    let identity = match (values.identity, &domain_lookup) {
        (Some((octets, address)), Some(domain_lookup)) => match lookup(&address.domain) {
            Some(found) if within(&found, domain_lookup) => Some(Auid {
                octets,
                address,
                lookup: found,
            }),
            _ => return Err(FieldFailure::DomainMismatch),
        },
        _ => None,
    };
    if !names_from(field, &headers) {
        return Err(FieldFailure::FromNotSigned);
    }
    // RFC 6376 §3.5: x= must be greater than t=. Two infinite values are equal (HDR-013).
    if let (Some(timestamp), Some(expiration)) = (&values.timestamp, &values.expiration)
        && expiration.value <= timestamp.value
    {
        return Err(FieldFailure::TimeOrder);
    }
    let (Some(key_name), Some(domain_lookup)) = (key_name(&selector, &domain), domain_lookup)
    else {
        return Err(FieldFailure::Name);
    };
    Ok(Field {
        algorithm,
        signature,
        body_hash,
        canonicalization,
        domain,
        selector,
        key_name,
        headers,
        domain_lookup,
        identity,
        length: values.length,
        timestamp: values.timestamp,
        expiration: values.expiration,
    })
}

/// The domain check: whether `identity`, the lookup form of the domain of `i=`, is `domain` or a
/// subdomain of it, without regard to ASCII case (ADS-002, ADS-003).
fn within(identity: &str, domain: &str) -> bool {
    let Some(cut) = identity.len().checked_sub(domain.len()) else {
        return false;
    };
    let (Some(head), Some(tail)) = (identity.get(..cut), identity.get(cut..)) else {
        return false;
    };
    tail.eq_ignore_ascii_case(domain) && (head.is_empty() || head.ends_with('.'))
}

/// The lookup form of `name`, if it has one.
fn lookup(name: &DomainName) -> Option<String> {
    let text = std::str::from_utf8(&name.value).ok()?;
    lookup_form(text).ok()
}

/// Whether one of `headers`, ranges of `field`, names From without regard to case (RFC 6376
/// §3.5, HDR-002).
fn names_from(field: &[u8], headers: &[Range<usize>]) -> bool {
    for name in headers {
        if let Some(written) = field.get(name.clone())
            && written.eq_ignore_ascii_case(b"from")
        {
            return true;
        }
    }
    false
}

/// The lookup form of the key name `s._domainkey.d`, if it has one within RFC 1035 §2.3.4
/// (RFC 6376 §3.6.2.1, ADS-004, DNS-008).
pub(crate) fn key_name(selector: &DomainName, domain: &DomainName) -> Option<String> {
    let selector = std::str::from_utf8(&selector.value).ok()?;
    let domain = std::str::from_utf8(&domain.value).ok()?;
    lookup_form(&format!("{selector}._domainkey.{domain}")).ok()
}

#[cfg(test)]
mod tests {
    use super::{Field, FieldFailure, SigningAlgorithm, check_field};
    use crate::DkimFieldCheck;
    use crate::dkim::values::decode_values;
    use crate::tags::canon::Algorithm;
    use crate::tags::{Grammar, TagList};

    /// The tags of a field that passes every check.
    const BASE: &str = "v=1; a=rsa-sha256; d=void.test; s=sel; h=from; bh=YWJj; b=YWJj";

    /// The field checks of `field` under `grammar`.
    fn check_in(field: &str, grammar: Grammar) -> Result<Field, FieldFailure> {
        let list = TagList::parse(field.as_bytes(), grammar).unwrap();
        let values = decode_values(field.as_bytes(), &list, grammar).unwrap();
        check_field(field.as_bytes(), values)
    }

    /// The field checks of `field`, read with ASCII values.
    fn check(field: &str) -> Result<Field, FieldFailure> {
        check_in(field, Grammar::Dkim)
    }

    /// The check that `field` fails.
    fn fails(field: &str) -> DkimFieldCheck {
        match check(field) {
            Err(failure) => failure.check(),
            other => panic!("{field}: {other:?}"),
        }
    }

    /// `BASE` without the tag `name`.
    fn without(name: &str) -> String {
        let mut kept = Vec::new();
        for spec in BASE.split("; ") {
            if !spec.starts_with(&format!("{name}=")) {
                kept.push(spec);
            }
        }
        kept.join("; ")
    }

    /// `BASE` with the tag `name` replaced by `tag`.
    fn with(name: &str, tag: &str) -> String {
        let mut kept = Vec::new();
        for spec in BASE.split("; ") {
            match spec.starts_with(&format!("{name}=")) {
                true => kept.push(tag),
                false => kept.push(spec),
            }
        }
        kept.join("; ")
    }

    /// RFC 6376 §6.1.1, DKV-002, RFC 8463: a field that passes every check gives the values the
    /// later steps read, with the key name in lookup form, for `rsa-sha256` and for the
    /// `ed25519-sha256` of STEP-100 (KEY-001).
    #[test]
    fn a_field_that_passes() {
        let checked = check(BASE).unwrap();
        assert_eq!(checked.algorithm, SigningAlgorithm::RsaSha256);
        assert_eq!(checked.key_name, "sel._domainkey.void.test");
        assert_eq!(checked.canonicalization.header, Algorithm::Simple);
        assert_eq!(checked.signature, b"abc");
        let field = with("a", "a=ed25519-sha256");
        assert_eq!(
            check(&field).unwrap().algorithm,
            SigningAlgorithm::Ed25519Sha256
        );
    }

    /// HDR-006, RFC 6376 §3.2: a tag that DKIM doesn't define changes nothing.
    #[test]
    fn tag_004_an_unknown_tag() {
        assert_eq!(check(&format!("{BASE}; zz=9")), check(BASE));
    }

    /// DNS-008, RFC 6376 §3.6.2.1: a selector of two labels goes in front of `_domainkey`.
    #[test]
    fn res_010_the_key_name_of_a_selector_with_a_dot() {
        let checked = check(&with("s", "s=foo.bar")).unwrap();
        assert_eq!(checked.key_name, "foo.bar._domainkey.void.test");
    }

    /// ADS-013, RFC 6376 §2.11, §3.5: the address of `i=` is read after dkim-quoted-printable
    /// decoding.
    #[test]
    fn addr_043_an_encoded_local_part() {
        let checked = check(&format!("{BASE}; i=a=3Db@void.test")).unwrap();
        let address = checked.identity.unwrap().address;
        assert_eq!(address.local_part.unwrap().value, b"a=b");
        assert_eq!(address.domain.value, b"void.test");
    }

    /// RFC 6376 §6.1.1, §3.2: each required tag is checked, and `V=1` is no `v=` (STEP-105,
    /// TAG-006, ARH-018).
    #[test]
    fn step_105_tag_006_missing_tags() {
        for name in ["v", "a", "b", "bh", "d", "h", "s"] {
            let field = without(name);
            assert_eq!(fails(&field), DkimFieldCheck::MissingTag, "{field}");
        }
        assert_eq!(fails(&with("v", "V=1")), DkimFieldCheck::MissingTag);
    }

    /// RFC 6376 §6.1.1, RFC 8301 §3.1, ADR 0067: `v=` must be `1` as written, and `a=` must
    /// name `rsa-sha256` or `ed25519-sha256` as written (VER-001, VER-002, VER-010).
    #[test]
    fn ver_001_002_010_version_and_algorithm() {
        for version in ["v=2", "v=01"] {
            assert_eq!(fails(&with("v", version)), DkimFieldCheck::Version);
        }
        for algorithm in ["a=rsa-sha1", "a=Rsa-sha256", "a=rsa-sha512"] {
            let field = with("a", algorithm);
            assert_eq!(fails(&field), DkimFieldCheck::Algorithm, "{field}");
        }
    }

    /// RFC 6376 §3.4, ADR 0068: an unrecognized `c=` name gives its range in the field
    /// (VER-007).
    #[test]
    fn ver_007_canonicalization() {
        for (tag, name) in [("c=Relaxed/simple", "Relaxed"), ("c=simple/x-new", "x-new")] {
            let field = format!("{BASE}; {tag}");
            let Err(FieldFailure::Canonicalization(range)) = check(&field) else {
                panic!("{field}");
            };
            assert_eq!(field.get(range), Some(name));
        }
    }

    /// RFC 6376 §6.1.1, ADS-003, ADS-013: the domain of `i=` is `d=` or a subdomain of it,
    /// without regard to case, and a subdomain adds whole labels (ADDR-040, ADDR-041, ADDR-042,
    /// ADDR-044, ADDR-049).
    #[test]
    fn addr_040_041_042_044_049_domain_check() {
        for identity in ["i=@void.test", "i=user@sub.void.test", "i=@VOID.test"] {
            let field = format!("{BASE}; {identity}");
            assert!(check(&field).is_ok(), "{field}");
        }
        for identity in ["i=user@other.test", "i=@xvoid.test"] {
            let field = format!("{BASE}; {identity}");
            assert_eq!(fails(&field), DkimFieldCheck::DomainMismatch, "{field}");
        }
        let field = format!("{}; i=@void.test", with("d", "d=mail.void.test"));
        assert_eq!(fails(&field), DkimFieldCheck::DomainMismatch);
    }

    /// RFC 6376 §6.1.1, §3.5, HDR-002, TIM-003: `h=` names From without regard to case, and
    /// `x=` must be later than `t=` (VER-003 to VER-006).
    #[test]
    fn ver_003_to_006_from_and_time_order() {
        assert_eq!(
            fails(&with("h", "h=subject:date")),
            DkimFieldCheck::FromNotSigned
        );
        assert!(check(&with("h", "h=FROM:subject")).is_ok());
        for times in ["t=1700000000; x=1699999999", "t=1700000000; x=1700000000"] {
            let field = format!("{BASE}; {times}");
            assert_eq!(fails(&field), DkimFieldCheck::TimeOrder, "{field}");
        }
        assert!(check(&format!("{BASE}; t=1700000000; x=1700000001")).is_ok());
    }

    /// RFC 6376 §3.6.2.1, ADS-004, DNS-008: the key name needs a lookup form within RFC 1035
    /// (VER-013).
    #[test]
    fn ver_013_dns_name_check() {
        let long = "a".repeat(64);
        assert_eq!(
            fails(&with("s", &format!("s={long}"))),
            DkimFieldCheck::Name
        );
        let label = "a".repeat(63);
        let domain = format!("d={label}.{label}.{label}.test");
        let selector = format!("s={label}");
        let field = with("d", &domain);
        let field = field.replace("s=sel", &selector);
        assert_eq!(fails(&field), DkimFieldCheck::Name);
    }

    /// ADS-002, RFC 8616 §5, RFC 6376 §6.1.1: the domain check compares lookup forms. A `d=`
    /// with no lookup form passes it and fails the DNS-name check, and an `i=` domain with none
    /// fails it (VER-014).
    #[test]
    fn ver_014_domain_check_in_lookup_form() {
        let field = format!("{}; i=user@例え.test", with("d", "d=xn--r8jz45g.test"));
        assert!(check_in(&field, Grammar::DkimUtf8).is_ok());
        let long = "a".repeat(64);
        let field = format!(
            "{}; i=@void.test",
            with("d", &format!("d={long}.void.test"))
        );
        assert_eq!(fails(&field), DkimFieldCheck::Name);
        let field = format!("{BASE}; i=user@{long}.void.test");
        assert_eq!(fails(&field), DkimFieldCheck::DomainMismatch);
    }
}

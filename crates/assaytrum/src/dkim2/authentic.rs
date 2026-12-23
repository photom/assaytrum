//! The From check of draft-09 §11 and §14.8: the versions whose From fields the check reads, the
//! DKIM2-Signature that each version is checked against, the check of one version's From fields
//! against the `d=` of that signature, and the combination of the checks (ADR 0092).

use super::State;
use super::custody::digits;
use super::domain_match::{Relaxed, relaxed_forms};
use super::fields::set::Fields;
use super::policy::PolicyFailure;
use crate::address::header::{AddressError, ListLimits, address_list};
use crate::address::parts::{DomainName, Host};
use crate::tags::groups::OneOrMore;
use crate::tags::number::Number;
use crate::trace::wide;
use crate::{Limit, Limits};

/// A version whose From fields the From check reads, with the signature it's checked against
/// (draft-09 §11).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Relevant {
    /// The version, from 1: version `k` is the message that Message-Instance `m=k` describes.
    pub(crate) version: usize,
    /// The signature, a place in [`Fields::signatures`].
    pub(crate) at: usize,
}

/// The versions whose From fields the From check reads, in ascending order, each with the
/// signature that it's checked against (draft-09 §11, §14.8, ADR 0092). `from` holds the From
/// fields of each version, version `k` at place `k-1`: each field in the form of §6.2, from the
/// bottom up.
///
/// The version that the `m=` of `i=1` names is checked against `i=1`. A later version `k` whose
/// From fields differ from those of version `k-1`, in number, in order or in form, is checked
/// against the lowest `i=` whose `m=` is `k` or more.
///
/// Gives `None` when `from` doesn't hold one version for each Message-Instance field, when the
/// `m=` of `i=1` names none of them, or when a changed version finds no signature. The fields
/// check keeps each `m=` from 1 to the count of Message-Instance fields and puts the highest at
/// the count (draft-09 §10.2, §12.1), so for fields that passed it, only a `from` of another
/// length gives `None`.
pub(crate) fn relevant(fields: &Fields, from: &[Vec<Vec<u8>>]) -> Option<OneOrMore<Relevant>> {
    if from.len() != fields.instances.len() {
        return None;
    }
    // The signatures in ascending order of `i=`, each with its `m=`.
    let mut signed = Vec::with_capacity(fields.signature_order.len());
    for &at in &fields.signature_order {
        let placed = fields.signatures.get(at)?;
        signed.push((at, placed.field.instance.value));
    }
    let &(first, instance) = signed.first()?;
    let first_version = named(instance, from.len())?;
    let mut relevant = OneOrMore {
        first: Relevant {
            version: first_version,
            at: first,
        },
        rest: Vec::new(),
    };
    // draft-09 §11: a version whose From fields differ from those before had them changed by
    // the system that added its Message-Instance. Version `k` stands at place `k-1`, and
    // `version` is 2 or more here.
    for version in first_version + 1..=from.len() {
        if from.get(version - 2) == from.get(version - 1) {
            continue;
        }
        let at = lowest(&signed, version)?;
        relevant.rest.push(Relevant { version, at });
    }
    Some(relevant)
}

/// The version that the `m=` `instance` names, when it is one of the `count` versions from 1.
fn named(instance: Number, count: usize) -> Option<usize> {
    let Number::Finite(instance) = instance else {
        return None;
    };
    let version = usize::try_from(instance).ok()?;
    (1..=count).contains(&version).then_some(version)
}

/// The place of the lowest `i=` among `signed`, in ascending order of `i=` with each `m=`, whose
/// `m=` is `version` or more.
fn lowest(signed: &[(usize, Number)], version: usize) -> Option<usize> {
    let version = Number::Finite(wide(version));
    for &(at, instance) in signed {
        if instance >= version {
            return Some(at);
        }
    }
    None
}

/// A match of the From domain with `d=` (draft-09 §7.1 item 3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Matched {
    /// The From domain, as Parameter1, matches `d=` once its `removed` leftmost labels are gone,
    /// 0 for an exact match: the From field is Authentic.
    Authentic {
        /// The labels removed from the From domain.
        removed: usize,
        /// The From domain in lookup form, as [`Matched::Subdomain`] gives it.
        domain: String,
    },
    /// Only `d=`, as Parameter1, matches the From domain, once its `removed` leftmost labels are
    /// gone: `d=` is a subdomain of `domain`, whose Domain Policy Record decides (§3.8, §11.1).
    Subdomain {
        /// The labels removed from `d=`.
        removed: usize,
        /// The From domain in lookup form, whose ASCII letters keep the case the field wrote. It
        /// has no final dot, since a From domain can't end in one (RFC 5322 §3.4.1, ADDR-099).
        domain: String,
    },
}

/// Why the From fields of a version aren't Authentic (draft-09 §11, §14.8, ADR 0092), in the
/// order in which the faults decide.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum NotAuthentic {
    /// The version has `count` From fields, more than one.
    SeveralFields {
        /// The From fields.
        count: usize,
    },
    /// The version has no From field.
    NoField,
    /// The From field doesn't parse as an address list, or goes over a limit (SAF-002).
    Unparsable(AddressError),
    /// The From field holds only empty groups (RFC 6854 §2.1).
    NoAddress,
    /// The From field holds `count` addresses, more than one.
    SeveralAddresses {
        /// The addresses.
        count: usize,
    },
    /// The address has a domain literal (§7.2 step 2).
    DomainLiteral,
    /// The From domain has no lookup form (ADS-003).
    NoLookupForm,
    /// `d=` has no lookup form (ADS-003), so no From domain matches it.
    SigningNoLookupForm {
        /// The From domain in lookup form, as [`Matched::Subdomain`] gives it.
        domain: String,
    },
    /// The From domain and `d=` match in neither direction (§7.1 item 3).
    NoMatch {
        /// The From domain in lookup form, as [`Matched::Subdomain`] gives it.
        domain: String,
    },
}

/// Checks `values`, the From fields of one version as written, against `signing`, the `d=` of
/// the signature that the version is checked against, reading the address list under `limits`
/// (draft-09 §7.1 item 3, §11, §14.8, ADR 0092).
pub(crate) fn check(
    values: &[&[u8]],
    signing: &DomainName,
    limits: &ListLimits,
) -> Result<Matched, NotAuthentic> {
    let value = match values {
        [] => return Err(NotAuthentic::NoField),
        [value] => *value,
        _ => {
            let count = values.len();
            return Err(NotAuthentic::SeveralFields { count });
        }
    };
    let list = match address_list(value, limits) {
        Ok(list) => list,
        Err(error) => return Err(NotAuthentic::Unparsable(error)),
    };
    let mailbox = match list.mailboxes.as_slice() {
        [] => return Err(NotAuthentic::NoAddress),
        [mailbox] => mailbox,
        _ => {
            let count = list.mailboxes.len();
            return Err(NotAuthentic::SeveralAddresses { count });
        }
    };
    let Host::Domain(name) = &mailbox.addr_spec.host else {
        return Err(NotAuthentic::DomainLiteral);
    };
    let Some(from) = name.lookup() else {
        return Err(NotAuthentic::NoLookupForm);
    };
    let Some(signed) = signing.lookup() else {
        return Err(NotAuthentic::SigningNoLookupForm { domain: from });
    };
    // §7.1 item 3: the From domain is Parameter1, and with no match, `d=` is. Both forms are
    // given, so neither match finds a domain with no lookup form.
    if let Relaxed::Match { removed } = relaxed_forms(Some(&from), Some(&signed)) {
        return Ok(Matched::Authentic {
            removed,
            domain: from,
        });
    }
    match relaxed_forms(Some(&signed), Some(&from)) {
        Relaxed::Match { removed } => Ok(Matched::Subdomain {
            removed,
            domain: from,
        }),
        Relaxed::NoMatch | Relaxed::NoLookupForm => Err(NotAuthentic::NoMatch { domain: from }),
    }
}

impl NotAuthentic {
    /// The string of draft-09 §14.8 for the signature at `at` of `fields`, with the `i=` digits
    /// as the header section `raw` writes them (ADR 0080), or `None` when `raw` doesn't hold
    /// them.
    pub(crate) fn draft_text(&self, raw: &[u8], fields: &Fields, at: usize) -> Option<String> {
        let digits = digits(raw, fields, at)?;
        let text = match self {
            NotAuthentic::SeveralFields { .. } | NotAuthentic::SeveralAddresses { .. } => {
                "From has more than one address"
            }
            NotAuthentic::DomainLiteral => "From uses a domain literal",
            NotAuthentic::NoField
            | NotAuthentic::Unparsable(_)
            | NotAuthentic::NoAddress
            | NotAuthentic::NoLookupForm
            | NotAuthentic::SigningNoLookupForm { .. }
            | NotAuthentic::NoMatch { .. } => "matching From is not authentic",
        };
        Some(format!("FAIL: DKIM2-Signature i={digits} {text}"))
    }
}

/// Why the From fields of one version aren't Authentic against its signature (draft-09 §11,
/// §14.8).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Unauthentic {
    /// The From fields don't match `d=`: FAIL.
    Fields(NotAuthentic),
    /// Only `d=` matches the From domain, and the answer for the Domain Policy Record of
    /// `domain` doesn't authorize it (§3.8, §11.1).
    Policy {
        /// The labels removed from `d=`, as [`Matched::Subdomain`] gives them.
        removed: usize,
        /// The From domain, as [`Matched::Subdomain`] gives it.
        domain: String,
        /// Why the answer doesn't authorize the subdomain.
        failure: PolicyFailure,
    },
}

/// The From check of one version, for the combination and the trace.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct FromCheck {
    /// The version, and the signature it's checked against.
    pub(crate) relevant: Relevant,
    /// The match that makes the version's From fields Authentic, a [`Matched::Subdomain`] once
    /// the Domain Policy Record authorized it, or why they aren't Authentic.
    pub(crate) result: Result<Matched, Unauthentic>,
}

/// Why the From fields of the versions aren't all Authentic: the check that decides (ADR 0092).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct FromFailed {
    /// The deciding version, and the signature it's checked against.
    pub(crate) relevant: Relevant,
    /// Why that version's From fields aren't Authentic.
    pub(crate) why: Unauthentic,
}

/// Combines `checks`, the From checks of the versions, as `sig-all` in draft-09 §14.6 step 6
/// (ADR 0092): FAIL when a check fails, TEMPERROR when every check that isn't Authentic is
/// TEMPERROR, and PERMERROR otherwise. The check of the lowest version whose state is the
/// combined one decides, in whatever order `checks` holds them, also when the draft has no
/// string for it.
pub(crate) fn combine(checks: &OneOrMore<FromCheck>) -> Result<(), FromFailed> {
    // The lowest version of each state, with why its From fields aren't Authentic.
    let mut failed: Option<(Relevant, &Unauthentic)> = None;
    let (mut temporary, mut permanent) = (None, None);
    for check in checks {
        let Err(why) = &check.result else {
            continue;
        };
        let lowest = match why.state() {
            State::Fail => &mut failed,
            State::Temporary => &mut temporary,
            State::Permanent => &mut permanent,
        };
        let relevant = check.relevant;
        if !matches!(lowest, Some((kept, _)) if kept.version <= relevant.version) {
            *lowest = Some((relevant, why));
        }
    }
    let Some((relevant, why)) = failed.or(permanent).or(temporary) else {
        return Ok(());
    };
    let why = why.clone();
    Err(FromFailed { relevant, why })
}

impl Unauthentic {
    /// The limit that decided the PERMERROR of the policy question (ADR 0098). A From field
    /// over a limit doesn't parse, which is a FAIL that keeps the reason of its step.
    pub(crate) fn limit(&self) -> Option<Limit> {
        match self {
            Unauthentic::Policy { failure, .. } => failure.limit(),
            Unauthentic::Fields(_) => None,
        }
    }

    /// The state that the failure gives the version's check (draft-09 §14.8). `Strict` is the
    /// one policy failure that is FAIL.
    pub(crate) fn state(&self) -> State {
        match self {
            Unauthentic::Fields(_)
            | Unauthentic::Policy {
                failure: PolicyFailure::Strict,
                ..
            } => State::Fail,
            Unauthentic::Policy { failure, .. } if failure.temporary() => State::Temporary,
            Unauthentic::Policy { .. } => State::Permanent,
        }
    }

    /// The string of draft-09 §14.8 for the version checked against the signature at `at` of
    /// `fields`, with its `i=` digits as the header section `raw` writes them (ADR 0080). `None`
    /// where the draft has no string, or when `raw` doesn't hold the digits.
    pub(crate) fn draft_text(&self, raw: &[u8], fields: &Fields, at: usize) -> Option<String> {
        match self {
            Unauthentic::Fields(reason) => reason.draft_text(raw, fields, at),
            Unauthentic::Policy {
                domain, failure, ..
            } => failure.draft_text(raw, fields, at, domain),
        }
    }

    /// The text for the version checked against the signature at `at` of `fields` (ADR 0117):
    /// the draft string, or the policy's own text with the values that `limits` sets.
    pub(crate) fn text(
        &self,
        raw: &[u8],
        fields: &Fields,
        at: usize,
        limits: &Limits,
    ) -> Option<String> {
        match self {
            Unauthentic::Fields(reason) => reason.draft_text(raw, fields, at),
            Unauthentic::Policy {
                domain, failure, ..
            } => failure.text(raw, fields, (at, domain), limits),
        }
    }
}

impl FromFailed {
    /// The state of the check that decides, which is the combined state.
    pub(crate) fn state(&self) -> State {
        self.why.state()
    }

    /// The string of draft-09 §14.8 for the check that decides, with the `i=` digits of its
    /// signature as the header section `raw` writes them (ADR 0080). `None` where the draft has
    /// no string, or when `raw` doesn't hold the digits.
    pub(crate) fn draft_text(&self, raw: &[u8], fields: &Fields) -> Option<String> {
        self.why.draft_text(raw, fields, self.relevant.at)
    }

    /// The text for the check that decides (ADR 0117), with the values that `limits` sets.
    pub(crate) fn text(&self, raw: &[u8], fields: &Fields, limits: &Limits) -> Option<String> {
        self.why.text(raw, fields, self.relevant.at, limits)
    }
}

#[cfg(test)]
mod tests {
    use super::{
        FromCheck, FromFailed, Matched, NotAuthentic, Relevant, State, Unauthentic, check, combine,
        relevant,
    };
    use crate::address::header::{AddressError, ListLimits, Rule};
    use crate::address::parts::DomainName;
    use crate::dkim2::fields::set::{Fields, read};
    use crate::dkim2::header_sets::HeaderSet;
    use crate::dkim2::policy::{
        Authorized, PolicyFailure, PolicyQuestion, PolicyRule, authorized, policy_question,
    };
    use crate::dkim2::recipe::tests::data;
    use crate::dkim2::recipe::{self, Step};
    use crate::dns::codes::Lookup;
    use crate::dns::{Answer, Record};
    use crate::header::section::split;
    use crate::idna::lookup::NoLookupForm;
    use crate::limits::as_size;
    use crate::tags::groups::OneOrMore;
    use crate::tags::number::Number;
    use crate::{Limit, Limits};

    /// A `d` step with `values`.
    fn given(values: &[&str]) -> Vec<Step> {
        vec![data(values)]
    }

    /// A `c` step from `start` to `end`.
    fn copy(start: u64, end: u64) -> Vec<Step> {
        vec![recipe::tests::copy(start, end)]
    }

    /// A header section with a From field for each value of `from`, from the top, the
    /// Message-Instance fields `m=1` to `m=<instances>`, and a DKIM2-Signature field for each
    /// `i=` and `m=` of `signatures`.
    fn header(from: &[&str], instances: usize, signatures: &[(u64, u64)]) -> String {
        let mut raw = String::new();
        for value in from {
            raw.push_str(&format!("From:{value}\r\n"));
        }
        for number in (1..=instances).rev() {
            raw.push_str(&format!(
                "Message-Instance: m={number}; h=sha256:AAAA:BBBB\r\n"
            ));
        }
        for (sequence, instance) in signatures.iter().rev() {
            raw.push_str(&format!(
                "DKIM2-Signature: i={sequence}; m={instance}; t=1700000000; \
                 s=one:rsa-sha256:AAAA; d=void.test; mf=PD4=; rt=PGJAdm9pZC50ZXN0Pg==\r\n"
            ));
        }
        raw
    }

    /// The From fields of each version, from version 1, and the DKIM2 fields of a header section
    /// with `from` and `signatures`. `recipes` holds the recipe for `from` of each
    /// Message-Instance from `m=2`, or `None` for none.
    fn versions(
        from: &[&str],
        signatures: &[(u64, u64)],
        recipes: &[Option<Vec<Step>>],
    ) -> (Vec<Vec<Vec<u8>>>, Fields) {
        let raw = header(from, recipes.len() + 1, signatures);
        let bytes = raw.as_bytes();
        let section = split(bytes);
        let fields = read(bytes, &section, &Limits::default()).unwrap().unwrap();
        let mut built = Vec::new();
        for recipe in recipes {
            match recipe {
                Some(steps) => built.push(vec![(String::from("from"), steps.clone())]),
                None => built.push(Vec::new()),
            }
        }
        // The current header section is the highest version, and the recipes of `m=k` rebuild
        // version `k-1`, from `m=2` down to version 1.
        let mut set = HeaderSet::current(bytes, section.lines()).unwrap();
        let mut versions = vec![set.relaxed(b"from", bytes, section.lines()).unwrap()];
        for recipe in built.iter().rev() {
            set = set.earlier(recipe).unwrap();
            versions.push(set.relaxed(b"from", bytes, section.lines()).unwrap());
        }
        versions.reverse();
        (versions, fields)
    }

    /// The versions that the From check reads, each with the `i=` of its signature, for the
    /// header section and recipes of [`versions`].
    fn picked(
        from: &[&str],
        signatures: &[(u64, u64)],
        recipes: &[Option<Vec<Step>>],
    ) -> Vec<(usize, u64)> {
        let (versions, fields) = versions(from, signatures, recipes);
        let mut picked = Vec::new();
        for found in &relevant(&fields, &versions).unwrap() {
            let signature = &fields.signatures[found.at].field.sequence.value;
            let Number::Finite(sequence) = *signature else {
                panic!("i= is finite");
            };
            picked.push((found.version, sequence));
        }
        picked
    }

    /// The signatures `i=1` with `m=1` and `i=2` with `m=2`.
    const TWO: &[(u64, u64)] = &[(1, 1), (2, 2)];

    /// DV2-031, DK2-012, draft-09 §11, §14.8: the version `i=1` signed, and a later change.
    #[test]
    fn dv2_031_a_change_of_the_from_field() {
        let unchanged = picked(&[" a@news.void.test"], TWO, &[None]);
        assert_eq!(unchanged, [(1, 1)]);
        let munged = given(&[" a@news.void.test"]);
        let changed = picked(&[" list@lists.void.test"], TWO, &[Some(munged)]);
        assert_eq!(changed, [(1, 1), (2, 2)]);
    }

    /// DV2-032, draft-09 §5.1, §6.2, §11: a recipe that rebuilds the same field changes nothing.
    #[test]
    fn dv2_032_a_recipe_without_a_change() {
        let folded = &["\r\n a@news.void.test "];
        let same = given(&[" a@news.void.test"]);
        assert_eq!(picked(folded, TWO, &[Some(same)]), [(1, 1)]);
        assert_eq!(picked(folded, TWO, &[Some(copy(1, 1))]), [(1, 1)]);
    }

    /// DV2-033, draft-09 §6.2, §11: a change of the display name alone.
    #[test]
    fn dv2_033_the_display_name_alone() {
        let renamed = &[" Alice via List <a@news.void.test>"];
        let before = given(&[" Alice <a@news.void.test>"]);
        assert_eq!(picked(renamed, TWO, &[Some(before)]), [(1, 1), (2, 2)]);
    }

    /// DV2-034, draft-09 §5.1, §6.2: a field that one version lacks, and fields in another order.
    #[test]
    fn dv2_034_presence_and_order() {
        let added = picked(&[" a@news.void.test"], TWO, &[Some(Vec::new())]);
        assert_eq!(added, [(1, 1), (2, 2)]);
        let both = &[" a@news.void.test", " b@news.void.test"];
        let swapped = given(&[" a@news.void.test", " b@news.void.test"]);
        assert_eq!(picked(both, TWO, &[Some(swapped)]), [(1, 1), (2, 2)]);
    }

    /// DV2-035, draft-09 §11, §12.1: the lowest `i=` whose `m=` is the version or more.
    #[test]
    fn dv2_035_the_signature_of_each_version() {
        let three = &[(1, 1), (2, 1), (3, 3)];
        let recipes = [
            Some(given(&[" a@news.void.test"])),
            Some(given(&[" b@news.void.test"])),
        ];
        let picked_three = picked(&[" c@news.void.test"], three, &recipes);
        assert_eq!(picked_three, [(1, 1), (2, 3), (3, 3)]);
        let before = [Some(given(&[" a@news.void.test"]))];
        let first_later = picked(&[" b@news.void.test"], &[(1, 2), (2, 2)], &before);
        assert_eq!(first_later, [(2, 1)]);
        let (versions, fields) = versions(&[" c@news.void.test"], three, &recipes);
        assert_eq!(relevant(&fields, versions.get(1..).unwrap()), None);
    }

    /// The limits of the address list under `Limits::default()`, each converted by `as_size`.
    fn limits() -> ListLimits {
        let limits = Limits::default();
        ListLimits {
            comment_depth: as_size(limits.comment_depth),
            mailbox_count: as_size(limits.mailbox_count),
            address_size: as_size(limits.address_size),
        }
    }

    /// The domain `name`, as a `d=` writes it.
    fn domain(name: &str) -> DomainName {
        let value = name.as_bytes().to_vec();
        DomainName {
            written: 0..value.len(),
            value,
        }
    }

    /// The From check of the From field values `from` against `d=<signing>`.
    fn checked(from: &[&str], signing: &str) -> Result<Matched, NotAuthentic> {
        let mut values = Vec::new();
        for value in from {
            values.push(value.as_bytes());
        }
        check(&values, &domain(signing), &limits())
    }

    /// A header section with the signature `i=1`, and its DKIM2 fields.
    fn signed() -> (String, Fields) {
        let raw = header(&[], 1, &[(1, 1)]);
        let bytes = raw.as_bytes();
        let fields = read(bytes, &split(bytes), &Limits::default());
        let fields = fields.unwrap().unwrap();
        (raw, fields)
    }

    /// The string of draft-09 §14.8 that `failed` gives for the signature `i=1`.
    fn text(failed: &NotAuthentic) -> String {
        let (raw, fields) = signed();
        failed.draft_text(raw.as_bytes(), &fields, 0).unwrap()
    }

    /// DV2-036, draft-09 §7.1, §7.2, §11, §11.1, ADS-003: the relaxed match in both directions.
    #[test]
    fn dv2_036_the_match_with_d() {
        let from = &[" a@news.void.test"];
        let exact = Matched::Authentic {
            removed: 0,
            domain: String::from("news.void.test"),
        };
        assert_eq!(checked(from, "news.void.test"), Ok(exact.clone()));
        let parent = Matched::Authentic {
            removed: 1,
            domain: String::from("news.void.test"),
        };
        assert_eq!(checked(from, "void.test"), Ok(parent));
        let subdomain = Matched::Subdomain {
            removed: 1,
            domain: String::from("news.void.test"),
        };
        assert_eq!(checked(from, "mail.news.void.test"), Ok(subdomain));
        let other = checked(from, "other.void.test").unwrap_err();
        let unmatched = String::from("news.void.test");
        assert_eq!(other, NotAuthentic::NoMatch { domain: unmatched });
        let expected = "FAIL: DKIM2-Signature i=1 matching From is not authentic";
        assert_eq!(text(&other), expected);
        let named = &[" Alice <A@NEWS.Void.Test> (author)"];
        // The From domain keeps the ASCII case that the field writes.
        let as_written = Matched::Authentic {
            removed: 0,
            domain: String::from("NEWS.Void.Test"),
        };
        assert_eq!(checked(named, "news.void.test"), Ok(as_written));
        // The From field of version 1, which a `d` step of `m=2` gives, and the current one.
        let raw = header(&[" list@lists.void.test"], 2, TWO);
        let bytes = raw.as_bytes();
        let section = split(bytes);
        let current = HeaderSet::current(bytes, section.lines()).unwrap();
        let now = current.values(b"From", bytes, section.lines()).unwrap();
        let recipe = vec![(String::from("from"), given(&[" a@news.void.test"]))];
        // The values of version 2 outlive its set, which builds version 1.
        let earlier = current.earlier(&recipe).unwrap();
        let before = earlier.values(b"from", bytes, section.lines()).unwrap();
        assert_eq!(now, [b" list@lists.void.test".as_slice()]);
        let signing = domain("news.void.test");
        assert_eq!(check(&before, &signing, &limits()), Ok(exact));
    }

    /// DV2-037, draft-09 §11, §14.1, §14.8, ADR 0092: From fields that give no domain.
    #[test]
    fn dv2_037_no_domain() {
        let long = format!("{}.void.test", "x".repeat(64));
        let no_form = format!(" a@{long}");
        let bracket = AddressError::Syntax(Rule::AngleAddr, 18);
        let cases = [
            (checked(&[], "news.void.test"), NotAuthentic::NoField),
            (
                checked(&[" undisclosed-recipients:;"], "news.void.test"),
                NotAuthentic::NoAddress,
            ),
            (
                checked(&[" <a@news.void.test"], "news.void.test"),
                NotAuthentic::Unparsable(bracket),
            ),
            (
                checked(&[&no_form], "news.void.test"),
                NotAuthentic::NoLookupForm,
            ),
            (
                checked(&[" a@news.void.test"], &long),
                NotAuthentic::SigningNoLookupForm {
                    domain: String::from("news.void.test"),
                },
            ),
        ];
        let expected = "FAIL: DKIM2-Signature i=1 matching From is not authentic";
        for (result, reason) in cases {
            assert_eq!(text(&reason), expected);
            assert_eq!(result, Err(reason));
        }
        // A display name in Latin-1, whose octet E9 isn't UTF-8 (RFC 6532 §3.2).
        let latin: &[&[u8]] = &[b" \xE9ric <a@news.void.test>"];
        let signing = domain("news.void.test");
        let octet = check(latin, &signing, &limits()).unwrap_err();
        let utf8 = AddressError::Syntax(Rule::Utf8, 1);
        assert_eq!(octet, NotAuthentic::Unparsable(utf8));
        assert_eq!(text(&octet), expected);
        let one = ListLimits {
            mailbox_count: 1,
            ..limits()
        };
        let two: &[&[u8]] = &[b" a@news.void.test, b@news.void.test"];
        let over = check(two, &domain("news.void.test"), &one).unwrap_err();
        assert!(matches!(
            over,
            NotAuthentic::Unparsable(AddressError::MailboxCount(_))
        ));
        assert_eq!(text(&over), expected);
    }

    /// DK2-012, ADS-002, ADS-003, draft-09 §11, §14.8: a From field that doesn't parse, and a
    /// domain whose U-label has an uppercase letter, which the match can't drop.
    #[test]
    fn addr_101_from_fields_with_no_domain_to_match() {
        let expected = "FAIL: DKIM2-Signature i=1 matching From is not authentic";
        for from in [" <a@void.test", " a@Bücher.void.test"] {
            let reason = checked(&[from], "void.test").unwrap_err();
            assert_eq!(text(&reason), expected, "{from}");
        }
    }

    /// DV2-038, draft-09 §11, §14.8, RFC 6854 §2.1, ADR 0092: more than one address.
    #[test]
    fn dv2_038_more_than_one_address() {
        let same = &[" a@news.void.test", " a@news.void.test"];
        let broken = &[" a@news.void.test", " <b@news.void.test"];
        let cases = [
            (
                checked(same, "news.void.test"),
                NotAuthentic::SeveralFields { count: 2 },
            ),
            (
                checked(&[" a@news.void.test, b@news.void.test"], "news.void.test"),
                NotAuthentic::SeveralAddresses { count: 2 },
            ),
            (
                checked(
                    &[" team: a@news.void.test, b@news.void.test;"],
                    "news.void.test",
                ),
                NotAuthentic::SeveralAddresses { count: 2 },
            ),
            (
                checked(broken, "news.void.test"),
                NotAuthentic::SeveralFields { count: 2 },
            ),
            (
                checked(&[" team:;", " a@news.void.test"], "news.void.test"),
                NotAuthentic::SeveralFields { count: 2 },
            ),
        ];
        let expected = "FAIL: DKIM2-Signature i=1 From has more than one address";
        for (result, reason) in cases {
            assert_eq!(text(&reason), expected);
            assert_eq!(result, Err(reason));
        }
        let exact = Ok(Matched::Authentic {
            removed: 0,
            domain: String::from("news.void.test"),
        });
        let group = checked(&[" team: a@news.void.test;"], "news.void.test");
        assert_eq!(group, exact);
        let empty = checked(&[" a@news.void.test, team:;"], "news.void.test");
        assert_eq!(empty, exact);
    }

    /// DV2-039, draft-09 §7.2, §11, §14.8, ADR 0092: a domain literal, after the count.
    #[test]
    fn dv2_039_a_domain_literal() {
        let literal = "FAIL: DKIM2-Signature i=1 From uses a domain literal";
        for from in [" a@[192.0.2.1]", " a@[IPv6:2001:db8::1]"] {
            let failed = checked(&[from], "news.void.test").unwrap_err();
            assert_eq!(failed, NotAuthentic::DomainLiteral);
            assert_eq!(text(&failed), literal);
        }
        let mixed = checked(&[" a@[192.0.2.1], b@news.void.test"], "news.void.test");
        let failed = mixed.unwrap_err();
        assert_eq!(failed, NotAuthentic::SeveralAddresses { count: 2 });
        let several = "FAIL: DKIM2-Signature i=1 From has more than one address";
        assert_eq!(text(&failed), several);
    }

    /// The From domain of `from`, which matches `d=<signing>` only because `d=` is a subdomain
    /// of it.
    fn subdomain(from: &str, signing: &str) -> String {
        match checked(&[from], signing) {
            Ok(Matched::Subdomain { domain, .. }) => domain,
            other => panic!("{from}: {other:?}"),
        }
    }

    /// The answer of TXT records `records`, one string each.
    fn txt(records: &[&str]) -> Answer {
        let mut answer = Vec::new();
        for record in records {
            answer.push(Record::Txt(vec![record.as_bytes().to_vec()]));
        }
        Answer::Records(answer)
    }

    /// What the policy step of the From field `from` checked against `d=<signing>` gives, with
    /// `lookup` as the answer to its question: why the subdomains are authorized, or the failure
    /// with its string for the signature `i=1`.
    fn policy_of(
        from: &str,
        signing: &str,
        lookup: &Lookup<'_>,
    ) -> Result<Authorized, (PolicyFailure, Option<String>)> {
        let domain = subdomain(from, signing);
        let failure = match authorized(lookup) {
            Ok(why) => return Ok(why),
            Err(failure) => failure,
        };
        let (raw, fields) = signed();
        let text = failure.draft_text(raw.as_bytes(), &fields, 0, &domain);
        Err((failure, text))
    }

    /// The policy step of the From field `a@void.test` checked against `d=mail.void.test`.
    fn policy(lookup: &Lookup<'_>) -> Result<Authorized, (PolicyFailure, Option<String>)> {
        policy_of(" a@void.test", "mail.void.test", lookup)
    }

    /// KEY-070 to KEY-078, REC-054, ADR 0027, dns-03 §5, §5.2, draft-09 §14.8: the Domain
    /// Policy Record of `void.test`, for `d=mail.void.test`.
    #[test]
    fn key_070_to_078_domain_policy_records() {
        let strict = "FAIL: DKIM2-Signature i=1 From void.test forbids subdomain signing";
        let forbids = Err((PolicyFailure::Strict, Some(String::from(strict))));
        let multiple = "PERMERROR: DKIM2-Signature i=1 multiple records for void.test policy";
        let unavailable = "TEMPERROR: DKIM2-Signature i=1 policy for void.test unavailable";
        let repeated = PolicyFailure::Malformed(PolicyRule::Duplicate, 19);
        let flag = PolicyFailure::Malformed(PolicyRule::Flags, 11);
        let cases = [
            (Answer::NoRecords, Ok(Authorized::Absent)),
            (txt(&["v=DKIM1; f=strict"]), forbids.clone()),
            (txt(&["v=DKIM1; f="]), Ok(Authorized::NotStrict)),
            (txt(&["v=DKIM1; f=strict:future-flag"]), forbids),
            (txt(&["v=DKIM1; f=strict; f=strict"]), Err((repeated, None))),
            (txt(&["v=DKIM1; f=1x"]), Err((flag, None))),
            (
                txt(&["v=DKIM1", "v=DKIM1; f=strict"]),
                Err((PolicyFailure::Multiple, Some(String::from(multiple)))),
            ),
            (
                Answer::TemporaryFailure(None),
                Err((PolicyFailure::Failed(None), Some(String::from(unavailable)))),
            ),
            (txt(&["f=strict"]), Ok(Authorized::Absent)),
        ];
        for (answer, expected) in cases {
            assert_eq!(policy(&Lookup::Answer(&answer)), expected, "{answer:?}");
        }
        assert!(PolicyFailure::Failed(None).temporary());
        let multiple = PolicyFailure::Multiple;
        let malformed = PolicyFailure::Malformed(PolicyRule::Flags, 11);
        for failure in [PolicyFailure::Strict, multiple, malformed] {
            assert!(!failure.temporary(), "{failure:?}");
        }
    }

    /// KEY-079, REC-054, dns-03 §5: the record of the From domain, not of its parent.
    #[test]
    fn key_079_only_the_from_domain() {
        let (from, signing) = (" a@sub.void.test", "mail.sub.void.test");
        let question = policy_question(&subdomain(from, signing));
        let name = String::from("_domainkey.sub.void.test");
        assert_eq!(question, PolicyQuestion::Ask(name));
        let none = Lookup::Answer(&Answer::NoRecords);
        assert_eq!(policy_of(from, signing, &none), Ok(Authorized::Absent));
    }

    /// DNS-008, dns-03 §5: the question of a From check that needs the Domain Policy Record.
    #[test]
    fn res_011_the_policy_question() {
        let question = policy_question(&subdomain(" a@void.test", "mail.void.test"));
        let name = "_domainkey.void.test".to_owned();
        assert_eq!(question, PolicyQuestion::Ask(name));
    }

    /// KEY-092, DNS-008, ADS-002, REC-054, draft-09 §14.8: the From domain in lookup form, its
    /// ASCII letters as the field wrote them.
    #[test]
    fn key_092_the_policy_name_and_value() {
        let strict = txt(&["v=DKIM1; f=strict"]);
        let cases = [
            (" a@Void.Test", "mail.void.test", "Void.Test"),
            (
                " a@bücher.test",
                "mail.xn--bcher-kva.test",
                "xn--bcher-kva.test",
            ),
        ];
        for (from, signing, value) in cases {
            let question = policy_question(&subdomain(from, signing));
            assert_eq!(question, PolicyQuestion::Ask(format!("_domainkey.{value}")));
            let text = format!("FAIL: DKIM2-Signature i=1 From {value} forbids subdomain signing");
            let expected = Err((PolicyFailure::Strict, Some(text)));
            assert_eq!(policy_of(from, signing, &Lookup::Answer(&strict)), expected);
        }
    }

    /// KEY-093, ADS-004, DNS-008, ADR 0094, dns-03 §5: a policy name with no lookup form, which
    /// asks no question and finds no policy.
    #[test]
    fn key_093_a_policy_name_with_no_lookup_form() {
        let label = "a".repeat(60);
        let long = format!("{label}.{label}.{label}.{}.void.test", "a".repeat(50));
        assert_eq!(long.len(), 243);
        let domain = subdomain(&format!(" a@{long}"), &format!("mail.{long}"));
        assert_eq!(domain, long);
        // No question goes out, and the domain has no Domain Policy Record.
        let no_policy = PolicyQuestion::NoPolicy(NoLookupForm::NameLength);
        assert_eq!(policy_question(&domain), no_policy);
        let shorter = long.get(1..).unwrap();
        let ask = PolicyQuestion::Ask(format!("_domainkey.{shorter}"));
        assert_eq!(policy_question(shorter), ask);
    }

    /// KEY-094, SAF-002, GEN-005, REC-054, dns-03 §5, draft-09 §14.8: a refused question, an
    /// answer over a limit, and a name that doesn't exist.
    #[test]
    fn key_094_questions_without_records() {
        let refused = policy(&Lookup::Limited(Limit::DnsQuestionCount));
        assert_eq!(refused, Err((PolicyFailure::Refused, None)));
        let unavailable = "TEMPERROR: DKIM2-Signature i=1 policy for void.test unavailable";
        let over = PolicyFailure::Limited(Limit::AnswerSize);
        let limited = policy(&Lookup::Limited(Limit::AnswerSize));
        assert_eq!(limited, Err((over, Some(String::from(unavailable)))));
        let absent = policy(&Lookup::Answer(&Answer::NameNotFound));
        assert_eq!(absent, Ok(Authorized::Absent));
        assert!(!PolicyFailure::Refused.temporary());
        assert!(PolicyFailure::Limited(Limit::AnswerSize).temporary());
    }

    /// The combination of the From checks of versions 1 and 2, checked against `i=1` and `i=2`,
    /// whose results are `first` and `second`, with the string of the check that decides. With
    /// `reversed`, the check of version 2 comes first.
    fn combined_in(
        first: Result<(), Unauthentic>,
        second: Result<(), Unauthentic>,
        reversed: bool,
    ) -> Result<(), (FromFailed, Option<String>)> {
        let raw = header(&[], 2, TWO);
        let bytes = raw.as_bytes();
        let fields = read(bytes, &split(bytes), &Limits::default());
        let fields = fields.unwrap().unwrap();
        let (one, two) = (fields.signature_order[0], fields.signature_order[1]);
        let one = FromCheck {
            relevant: Relevant {
                version: 1,
                at: one,
            },
            result: matched(first),
        };
        let two = FromCheck {
            relevant: Relevant {
                version: 2,
                at: two,
            },
            result: matched(second),
        };
        let (head, tail) = if reversed { (two, one) } else { (one, two) };
        let checks = OneOrMore {
            first: head,
            rest: vec![tail],
        };
        let Err(failed) = combine(&checks) else {
            return Ok(());
        };
        let text = failed.draft_text(bytes, &fields);
        Err((failed, text))
    }

    /// `result`, with the exact match of `void.test` for `Ok`.
    fn matched(result: Result<(), Unauthentic>) -> Result<Matched, Unauthentic> {
        match result {
            Ok(()) => Ok(Matched::Authentic {
                removed: 0,
                domain: String::from("void.test"),
            }),
            Err(why) => Err(why),
        }
    }

    /// [`combined_in`] with the check of version 1 first.
    fn combined(
        first: Result<(), Unauthentic>,
        second: Result<(), Unauthentic>,
    ) -> Result<(), (FromFailed, Option<String>)> {
        combined_in(first, second, false)
    }

    /// The string of the check that decides `combined`, which doesn't pass.
    fn decided(combined: Result<(), (FromFailed, Option<String>)>) -> Option<String> {
        combined.unwrap_err().1
    }

    /// The failure of the From fields `reason`.
    fn field_fault(reason: NotAuthentic) -> Result<(), Unauthentic> {
        Err(Unauthentic::Fields(reason))
    }

    /// The failure `failure` of the Domain Policy Record of `void.test`.
    fn record(failure: PolicyFailure) -> Result<(), Unauthentic> {
        let domain = String::from("void.test");
        Err(Unauthentic::Policy {
            removed: 1,
            domain,
            failure,
        })
    }

    /// DV2-040, DK2-012, draft-09 §11, §14.6, §14.8, ADR 0092: a check that fails decides.
    #[test]
    fn dv2_040_a_check_that_fails() {
        assert_eq!(combined(Ok(()), Ok(())), Ok(()));
        let domain = String::from("void.test");
        let no_match = field_fault(NotAuthentic::NoMatch { domain });
        let expected = "FAIL: DKIM2-Signature i=2 matching From is not authentic";
        assert_eq!(
            decided(combined(Ok(()), no_match.clone())).as_deref(),
            Some(expected)
        );
        let literal = field_fault(NotAuthentic::DomainLiteral);
        let several = field_fault(NotAuthentic::SeveralAddresses { count: 2 });
        let first = "FAIL: DKIM2-Signature i=1 From uses a domain literal";
        let in_order = combined(literal.clone(), several.clone());
        assert_eq!(decided(in_order).as_deref(), Some(first));
        let reversed = combined_in(literal, several, true);
        let (failed, text) = reversed.unwrap_err();
        assert_eq!(
            (failed.state(), text.as_deref()),
            (State::Fail, Some(first))
        );
        assert_eq!(failed.relevant.version, 1);
        let failed = record(PolicyFailure::Failed(None));
        let strict = record(PolicyFailure::Strict);
        let forbids = "FAIL: DKIM2-Signature i=2 From void.test forbids subdomain signing";
        assert_eq!(decided(combined(failed, strict)).as_deref(), Some(forbids));
        let multiple = record(PolicyFailure::Multiple);
        assert_eq!(
            decided(combined(multiple, no_match)).as_deref(),
            Some(expected)
        );
    }

    /// DV2-041, DK2-012, ADR 0027, SAF-002, draft-09 §14.6, §14.8, ADR 0092: TEMPERROR only when
    /// every check that isn't Authentic is TEMPERROR, and the first PERMERROR otherwise.
    #[test]
    fn dv2_041_temperror_and_permerror() {
        let failed = record(PolicyFailure::Failed(None));
        let unavailable = "TEMPERROR: DKIM2-Signature i=1 policy for void.test unavailable";
        let (alone, text) = combined(failed.clone(), Ok(())).unwrap_err();
        assert_eq!(
            (alone.state(), text.as_deref()),
            (State::Temporary, Some(unavailable))
        );
        let both = combined(failed.clone(), failed.clone());
        assert_eq!(decided(both).as_deref(), Some(unavailable));
        let multiple = record(PolicyFailure::Multiple);
        let expected = "PERMERROR: DKIM2-Signature i=2 multiple records for void.test policy";
        let (mixed, text) = combined(failed.clone(), multiple.clone()).unwrap_err();
        assert_eq!(
            (mixed.state(), text.as_deref()),
            (State::Permanent, Some(expected))
        );
        let malformed = record(PolicyFailure::Malformed(PolicyRule::Flags, 11));
        let refused = record(PolicyFailure::Refused);
        for (first, second) in [(malformed, multiple), (refused, failed)] {
            let (failed, text) = combined(first.clone(), second).unwrap_err();
            assert_eq!((failed.state(), text), (State::Permanent, None));
            assert_eq!(Err(failed.why), first);
        }
    }

    /// The draft text and the text of the policy step of the From field `a@void.test` checked
    /// against `d=mail.void.test` and `i=1`, with `lookup` as the answer and `limits`. The step
    /// must fail.
    fn policy_strings(lookup: &Lookup<'_>, limits: &Limits) -> (Option<String>, Option<String>) {
        let domain = subdomain(" a@void.test", "mail.void.test");
        let failure = authorized(lookup).unwrap_err();
        let (raw, fields) = signed();
        let raw = raw.as_bytes();
        let draft = failure.draft_text(raw, &fields, 0, &domain);
        (draft, failure.text(raw, &fields, (0, &domain), limits))
    }

    /// KEY-095, REC-054, SAF-002, ADR 0027, ADR 0117, draft-09 §14.8: a malformed record and a
    /// refused question get a text of their own, a failure with a draft text takes it as its
    /// text, and the combined From checks take the text of the check that decides.
    #[test]
    fn key_095_the_text_of_a_policy() {
        let four = Limits {
            dns_question_count: 4,
            ..Limits::default()
        };
        let syntax = "PERMERROR: DKIM2-Signature i=1 policy for void.test has a syntax error";
        let malformed = txt(&["v=DKIM1; f=1x"]);
        let given = policy_strings(&Lookup::Answer(&malformed), &four);
        assert_eq!(given, (None, Some(syntax.to_owned())));
        let refused = concat!(
            "PERMERROR: DKIM2-Signature i=1 policy for void.test not fetched, past the ",
            "verifier's limit of 4 distinct DNS queries for the message"
        );
        let given = policy_strings(&Lookup::Limited(Limit::DnsQuestionCount), &four);
        assert_eq!(given, (None, Some(refused.to_owned())));
        let strict = "FAIL: DKIM2-Signature i=1 From void.test forbids subdomain signing";
        let strict = Some(strict.to_owned());
        let forbidding = txt(&["v=DKIM1; f=strict"]);
        let given = policy_strings(&Lookup::Answer(&forbidding), &four);
        assert_eq!(given, (strict.clone(), strict));
        let malformed = record(PolicyFailure::Malformed(PolicyRule::Flags, 11));
        let multiple = record(PolicyFailure::Multiple);
        let (failed, draft) = combined(malformed, multiple).unwrap_err();
        assert_eq!(draft, None);
        let raw = header(&[], 2, TWO);
        let bytes = raw.as_bytes();
        let fields = read(bytes, &split(bytes), &Limits::default());
        let fields = fields.unwrap().unwrap();
        let text = failed.text(bytes, &fields, &four);
        assert_eq!(text.as_deref(), Some(syntax));
    }
}

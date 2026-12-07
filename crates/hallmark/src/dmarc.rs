//! The result of DMARC. The record parser, policy discovery, alignment and
//! evaluation stay crate-private.

// The doc comments link to items of other modules.
#[cfg(doc)]
use crate::CheckResults;

use crate::{Data, Domain, HeaderLimit, Limit, Position, QuestionType};

// The record parser reads the URIs, and the evaluation the record, in later
// changes, so only the tests and the fuzz entry points use them for now.
#[cfg_attr(
    not(any(test, feature = "fuzzing")),
    expect(dead_code, reason = "the evaluation comes later")
)]
pub(crate) mod uri;

// The evaluation reads the record in a later change.
#[cfg_attr(
    not(any(test, feature = "fuzzing")),
    expect(dead_code, reason = "the evaluation comes later")
)]
pub(crate) mod record;

// The codes of the steps that the evaluation records.
#[cfg_attr(not(test), expect(dead_code, reason = "the evaluation comes later"))]
pub(crate) mod codes;

// The evaluation reads the author domain in a later change.
#[cfg_attr(not(test), expect(dead_code, reason = "the evaluation comes later"))]
pub(crate) mod author;

// The evaluation gives its result in a later change.
#[cfg_attr(not(test), expect(dead_code, reason = "the evaluation comes later"))]
pub(crate) mod result;

// The check runs the evaluation in a later change.
#[cfg_attr(not(test), expect(dead_code, reason = "the check comes later"))]
pub(crate) mod evaluation;

// The evaluation runs policy discovery in a later change.
#[cfg_attr(not(test), expect(dead_code, reason = "the evaluation comes later"))]
pub(crate) mod discovery;

// The evaluation aligns the identifiers in a later change.
#[cfg_attr(not(test), expect(dead_code, reason = "the evaluation comes later"))]
pub(crate) mod alignment;

// The evaluation decides the policy in a later change.
#[cfg_attr(not(test), expect(dead_code, reason = "the evaluation comes later"))]
pub(crate) mod policy;

/// The result of DMARC for the message (DMC-002, DMC-006).
///
/// [`CheckResults::dmarc`] holds it. hallmark computes no policy
/// from these values: the verifying caller decides what to do with the message
/// ([ADR 0020](https://github.com/photom/hallmark/blob/main/docs/adr/0020-test-modes-are-reported-and-the-caller-decides-what-they-mean.md)).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct DmarcResult {
    /// The author domain, absent for `Threat` and when DMARC wasn't applied
    /// for lack of one (DMC-002).
    pub author_domain: Option<Domain>,
    /// The DMARC result (DMC-002, DMC-006).
    pub outcome: DmarcOutcome,
    /// Why DMARC gave that result (GEN-004, AR-002).
    pub reason: DmarcReason,
    /// The policy tag that applied (DMC-006, REC-032).
    pub policy_tag: PolicyTag,
    /// Every policy tag of the record, as published (REC-032).
    pub published: PublishedPolicy,
    /// The tag that set test mode: `t=y`, or `pct=0` in RFC 7489 mode
    /// (DMC-007).
    pub test_mode: Option<TestModeTag>,
    /// A pass rests only on DKIM keys with `t=y` (DMC-008).
    pub rests_on_testing_keys: bool,
    /// Each identifier checked, in the order checked (DMC-005).
    pub alignments: Vec<Alignment>,
    /// The result's place in the trace (DMC-005).
    pub position: Position,
}

/// The DMARC result, under RFC 9989 or RFC 7489 (DMC-006).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DmarcOutcome {
    /// `pass`.
    Pass,
    /// `fail`.
    Fail,
    /// `none`.
    None,
    /// `temperror`.
    Temperror,
    /// `permerror`.
    Permerror,
    /// The From fields give no single readable domain, or the header section
    /// reached a header limit, a denial of DMARC processing attack (RFC 9989
    /// §11.5). hallmark evaluates no policy, and
    /// [`DmarcReason::Threat`] lists the cases
    /// ([ADR 0075](https://github.com/photom/hallmark/blob/main/docs/adr/0075-from-fields-that-dmarc-cant-read-as-one-domain-are-a-threat-result.md)).
    Threat,
    /// DMARC wasn't applied. [`DmarcReason::NotApplied`] says why
    /// (DMC-002).
    NotApplied,
}

/// Why DMARC gave its result (GEN-004, AR-002).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum DmarcReason {
    /// An identifier aligned with the author domain and passed, for `Pass`
    /// (RFC 9989 §5.3.5, DMC-005).
    AlignedPass {
        /// The SPF or DKIM result of the first such identifier, in the order
        /// checked.
        identifier: Position,
    },
    /// A record applies, and no identifier aligned with a pass, for `Fail`
    /// (RFC 9989 §5.3.5).
    NoAlignedPass,
    /// No DMARC Policy Record, for `None` (DMC-006).
    NoRecord,
    /// A DNS question that the result needs failed, for `Temperror` (GEN-005,
    /// DNS-009, REC-032).
    TemporaryFailure {
        /// The type of the question that failed.
        record_type: QuestionType,
        /// The name of the question that failed.
        name: Vec<u8>,
        /// The resolver's description.
        description: Option<Vec<u8>>,
        /// The limit the answer went over, such as `answer_size`, when a
        /// limit made it a temporary failure rather than the resolver
        /// (SAF-004).
        limit: Option<Limit>,
    },
    /// The verifying caller has no public suffix for `domain`, and the result
    /// depends on its organizational domain, for `Temperror` (DMC-011).
    SuffixUnavailable {
        /// The domain whose public suffix is unavailable.
        domain: Domain,
        /// The verifying caller's description.
        description: Option<Vec<u8>>,
        /// The limit the description went over, such as `answer_size`, which
        /// left it out (SAF-004).
        limit: Option<Limit>,
    },
    /// A step of DMARC reached a limit, such as `dns_questions`, for
    /// `Permerror` (SAF-002). A header limit gives [`DmarcReason::Threat`]
    /// instead.
    Limit(Limit),
    /// The cases of a threat, for `Threat` (DMC-002, RFC 9989 §11.5).
    Threat(FromThreat),
    /// Why DMARC wasn't applied, for `NotApplied` (DMC-002).
    NotApplied(NotApplied),
}

/// The cases that make the From fields a threat (DMC-002, RFC 9989 §11.5,
/// [ADR 0075](https://github.com/photom/hallmark/blob/main/docs/adr/0075-from-fields-that-dmarc-cant-read-as-one-domain-are-a-threat-result.md)). hallmark builds it with at least one case
/// that holds, where a `header_limit` counts as a case even when the splitter
/// stopped before any From field, and the verifying caller only reads it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct FromThreat {
    /// The From fields name more than one domain.
    pub several_domains: bool,
    /// The message has more than one From field.
    pub several_from_fields: bool,
    /// A domain literal sits next to a domain that isn't a literal, with or
    /// without a lookup form.
    pub domain_literal: bool,
    /// A domain has no lookup form (ADS-002).
    pub no_lookup_form: bool,
    /// A From field doesn't parse (FLD-055), including one over the
    /// `comment_depth`, `mailboxes` or `address_size` limit.
    pub from_unparsable: bool,
    /// The header section reached this header limit, so a From field may lie
    /// past it (SAF-002).
    pub header_limit: Option<HeaderLimit>,
}

/// Why DMARC wasn't applied (DMC-002).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum NotApplied {
    /// The message has no From field (DMC-002).
    NoFrom,
    /// The From field holds a group with no mailbox (DMC-002, RFC 6854).
    NoMailbox,
    /// The one From field holds only domain literals (ADS-005,
    /// [ADR 0075](https://github.com/photom/hallmark/blob/main/docs/adr/0075-from-fields-that-dmarc-cant-read-as-one-domain-are-a-threat-result.md)).
    DomainLiteral,
    /// More than one DMARC Policy Record remains at a name, in RFC 7489 mode
    /// (REC-030, RFC 7489 §6.6.3).
    SeveralRecords,
    /// The policy tag is missing or invalid, and `rua` holds no valid URI
    /// (REC-032,
    /// [ADR 0023](https://github.com/photom/hallmark/blob/main/docs/adr/0023-dmarc-follows-rfc-9989-section-4-10-1-for-invalid-policy-tags-and-section-4-7-for-nonexistent-subdomains.md)).
    NoValidPolicy,
}

/// The policy tag that applied (DMC-006, REC-032).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum PolicyTag {
    /// The tag that applied, with its value as published (DMC-006).
    Applied {
        /// `p`, `sp` or `np`.
        tag: PolicyTagName,
        /// The tag's value as published.
        value: Data,
    },
    /// The question about the author domain failed, so the tag couldn't be
    /// determined (REC-032).
    Undetermined,
    /// `p` is missing or invalid, or `sp` or `np` is invalid, and `rua` holds
    /// a valid URI, so the policy is `none` (RFC 9989 §4.10.1, REC-032,
    /// [ADR 0023](https://github.com/photom/hallmark/blob/main/docs/adr/0023-dmarc-follows-rfc-9989-section-4-10-1-for-invalid-policy-tags-and-section-4-7-for-nonexistent-subdomains.md)).
    InvalidTag,
    /// No DMARC Policy Record applied, as for `None` and `NotApplied`
    /// (DMC-006).
    NoPolicy,
}

/// The name of a policy tag.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PolicyTagName {
    /// `p` (REC-032).
    #[expect(clippy::min_ident_chars, reason = "the tag's name")]
    P,
    /// `sp` (REC-032).
    Sp,
    /// `np`, in RFC 9989 mode (REC-032).
    Np,
}

/// Each policy tag of the record, as published (REC-032). A tag holds every
/// copy in the order of the record: none when the tag is absent, and several
/// when it repeats, since no copy of a repeated tag wins (ADR 0024).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct PublishedPolicy {
    /// Each value of `p`.
    #[expect(clippy::min_ident_chars, reason = "the tag's name")]
    pub p: Vec<Data>,
    /// Each value of `sp`.
    pub sp: Vec<Data>,
    /// Each value of `np`.
    pub np: Vec<Data>,
}

/// The tag that set test mode (DMC-007).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TestModeTag {
    /// `t=y`, in RFC 9989 mode (DMC-007).
    #[expect(clippy::min_ident_chars, reason = "the tag's name")]
    T,
    /// `pct=0`, in RFC 7489 mode (DMC-007).
    Pct,
}

/// One identifier that DMARC checked for alignment (DMC-005).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Alignment {
    /// The SPF or DKIM result the identifier came from (DMC-005).
    pub identifier: Position,
    /// The identifier's domain (DMC-005).
    pub domain: Domain,
    /// The mode from `aspf` or `adkim` (DMC-005).
    pub mode: AlignmentMode,
    /// Whether the domain aligned with the author domain (DMC-005).
    pub status: AlignmentStatus,
}

/// Whether an identifier aligned with the author domain (DMC-005).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum AlignmentStatus {
    /// The domain aligned (DMC-005).
    Aligned,
    /// The domain didn't align (DMC-005).
    NotAligned,
    /// The organizational domain that relaxed alignment needed is unknown:
    /// its TXT question failed, or the verifying caller had no public suffix
    /// (RFC 9989 §4.10.2, RFC 7489 §3.2, DMC-011). The result is `temperror`
    /// (RFC 9989 §5.3.6).
    Unknown,
}

/// The alignment mode, from `aspf` or `adkim`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AlignmentMode {
    /// Relaxed (DMC-005).
    Relaxed,
    /// Strict (DMC-005).
    Strict,
}

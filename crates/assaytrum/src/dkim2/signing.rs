//! DKIM2 signing: the values that the options fix (DK2-003), the plan of the fields to write, which
//! has to pass a verifier's checks
//! ([ADR 0125](https://github.com/photom/assaytrum/blob/main/docs/adr/0125-dkim2-signing-stops-when-the-earlier-fields-the-chain-of-custody-the-from-field-or-a-body-change-breaks-a-rule-hashes-with-sha-256-and-writes-its-tags-in-a-fixed-order.md)),
//! in [`fields`] the fields themselves, and in [`options`] what the signing caller chooses.

pub(crate) mod fields;
pub(crate) mod open_line;
pub(crate) mod options;

use super::authentic::{Change, Unauthentic};
use super::bodies::{Bodies, OUTGOING, Reading};
use super::codes::FROM_CALLER;
use super::custody::{Broken, links};
use super::custody_steps::{Chained, record_custody};
use super::digests::{Section, computed, earlier};
use super::field_steps::record_fields;
use super::fields::instance::MessageInstance;
use super::fields::set::{Fields, INSTANCE, Invalid, Placed, SIGNATURE, numbered, pick};
use super::from_check::{NotBuilt, VersionCheck, versions};
use super::from_steps::{record_new, record_unbuilt};
use super::hash_steps::{Source, record_instance};
use super::hashes::{Failed, Version, compare};
use super::header_sets::HeaderSet;
use super::key::Algorithm;
use super::recipe::Recipes;
use super::recipe_writing::{json, settled};
use super::sign_steps::{
    CUSTODY, FIELDS, FROM, INSTANCE as BELOW, record_new_hashes, record_new_instance,
    record_new_recipes, record_new_signature, record_sign,
};
use super::signing_input::signature_input;
use crate::canonical::places::BodyFacts;
use crate::crypto::rsa::{self, KeyData};
use crate::crypto::{Digest, ed25519, mldsa, nistp384, sha256, sha384};
use crate::header::section::{HeaderLine, HeaderSection, first_line_folded, split};
use crate::limits::as_size;
use crate::trace::recorder::Recorder;
use crate::trace::wide;
use crate::{
    Algorithm as StatedAlgorithm, FieldForm, HeaderFieldOut, HeaderLimit, Limit, Limits, Signature,
    SignatureError, SignerFailure, SigningRequest,
};
use fields::{InstanceTags, Numbers, OptionTags, SignatureSet, write_instance, write_signature};
use open_line::OpenLine;

/// The place of the new DKIM2-Signature among those of the outgoing header section, whose top it
/// takes.
const NEW: usize = 0;

/// The error where no input leads, such as a fault without a text, which takes a header section
/// other than the fault's own. DKIM2 signing stops as at the limit of the section, so the signing
/// still finishes (ADR 0004).
const UNREACHED: SignatureError = SignatureError::HeaderLimit(HeaderLimit::HeaderSectionSize);

/// The DKIM2 signing of a message from its first state (ADR 0101).
#[derive(Debug)]
pub(crate) struct Signing {
    /// What the options fix.
    checked: Checked,
    /// The places that the trace keeps of each kind of body change, when a trace is asked for
    /// (TRC-010).
    place_count: Option<usize>,
    /// Where the signing stands.
    state: State,
}

/// Where the DKIM2 signing of a message stands.
#[derive(Debug)]
pub(crate) enum State {
    /// The header section hasn't ended.
    Open,
    /// The header section gave the fields to write, and the body comes.
    Planned(Plan, Box<Versions>),
    /// The message ended, a new Message-Instance gets these contents, and each signer has its
    /// request for the signing input with this SHA-256 hash.
    Asked(Plan, Contents, [u8; 32]),
    /// DKIM2 signing writes no field (SGN-004, ADR 0125).
    Stopped(SignatureError),
}

/// The fields that DKIM2 signing writes for a message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Plan {
    /// The numbers of the DKIM2-Signature: `i=` is one more than the highest (draft-12 §10.1).
    pub(crate) numbers: Numbers,
    /// Whether the message gets a Message-Instance, with the `m=` of `numbers` (§12.1).
    pub(crate) adds_instance: bool,
}

/// What DKIM2 signing compares at the end of the message: the version below the outgoing message,
/// with the Message-Instance that describes it (DK2-014).
#[derive(Debug)]
pub(crate) struct Versions {
    /// The bodies of both versions.
    bodies: Reading,
    /// The last line of the outgoing body, for the recipes (ADR 0087). It keeps `recipe_size` octets,
    /// and a recipe with that many goes over the limit, so none is written with less of the line.
    open_line: OpenLine,
    /// The highest Message-Instance of the message, or `None` when it has no DKIM2 field.
    highest: Option<Placed<MessageInstance>>,
}

/// The hashes of a new Message-Instance, both `sha256` (ADR 0125).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Hashes {
    /// The header hash (draft-12 §6.2).
    pub(crate) header: [u8; 32],
    /// The body hash (draft-12 §6.1).
    pub(crate) body: [u8; 32],
}

/// What a new Message-Instance says of the message, besides its number.
#[derive(Debug)]
pub(crate) struct Contents {
    /// The hashes of `h=`.
    pub(crate) hashes: Hashes,
    /// The JSON object of `r=`, when the revision describes a change (DK2-014).
    pub(crate) recipes: Option<Vec<u8>>,
}

/// Zeros in the place of the hashes, until the message ends.
const ZEROS: Hashes = Hashes {
    header: [0; 32],
    body: [0; 32],
};

/// The signature that DKIM2 signing asks one signer for (SGN-002, DK2-009).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Ask {
    /// `d=`, in lookup form.
    pub(crate) domain: String,
    /// The signer's selector, in lookup form: with `domain`, it names the key record (DNS-008).
    pub(crate) selector: String,
    /// What the signer signs: for `mldsa44` the signing input of draft-12 §12.8 (§3.5), for
    /// `nistp384-sha384` its SHA-384 hash (§3.4), and for the other two algorithms its SHA-256 hash
    /// (§3.2, §3.3).
    pub(crate) data: Vec<u8>,
}

/// The request of one signer, with the signer's answer.
pub(crate) type Answered<'a> = (&'a SigningRequest, &'a Result<Signature, SignerFailure>);

/// What the options fix for DKIM2 signing, as `Signing::new` checked it (VAL-230 to VAL-246).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Checked {
    /// The tags of the DKIM2-Signature field other than its numbers and `s=`.
    pub(crate) tags: OptionTags,
    /// `s=`: the signers of each group.
    pub(crate) groups: Vec<Vec<SignerTags>>,
    /// The recipes of the new Message-Instance, when the revision describes a change (DK2-014).
    pub(crate) recipes: Option<Recipes>,
    /// Whether each signature has to verify with the stated key before the field is written
    /// (VAL-143, SGN-006).
    pub(crate) verify: bool,
}

/// What one signer gives `s=` besides its signature (draft-12 §10.9).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SignerTags {
    /// The selector, in lookup form (draft-12 §18).
    pub(crate) selector: String,
    /// The algorithm.
    pub(crate) algorithm: Algorithm,
    /// The size of each signature that the stated key gives, in octets: the octets of the RSA
    /// modulus (RFC 8017 §8.2.1), 64 for Ed25519 (RFC 8032 §5.1.6), 96 for P-384 (draft-12 §3.4)
    /// or 2,420 for ML-DSA-44 (FIPS 204 Table 2).
    pub(crate) signature_size: usize,
}

impl Signing {
    /// DKIM2 signing with what the options fix, `checked`, keeping `place_count` places of each kind
    /// of body change for the trace, if given.
    pub(crate) fn new(checked: Checked, place_count: Option<usize>) -> Signing {
        Signing {
            checked,
            place_count,
            state: State::Open,
        }
    }

    /// Ends the header section `input`, split into `section`, which reached the header limit
    /// `limit` if one is given: plans the fields to write, or stops DKIM2 signing, at that limit
    /// (SAF-002), at a folded first line (SGN-007, ADR 0129) or as [`plan`] says, with the steps
    /// of its checks.
    pub(crate) fn end_header(
        &mut self,
        (input, section): (&[u8], &HeaderSection),
        limit: Option<HeaderLimit>,
        limits: &Limits,
        recorder: &mut Recorder,
    ) {
        let planned = match limit {
            Some(limit) => Err(SignatureError::HeaderLimit(limit)),
            None if first_line_folded(input) => Err(SignatureError::FirstLineFolded),
            None => plan(&self.checked, (input, section), limits, recorder),
        };
        self.state = match planned {
            Ok((plan, highest)) => {
                let recipes = self.checked.recipes.as_ref();
                let versions = Versions {
                    bodies: Reading::outgoing(recipes, self.place_count),
                    open_line: OpenLine::new(as_size(limits.recipe_size)),
                    highest,
                };
                State::Planned(plan, Box::new(versions))
            }
            Err(error) => State::Stopped(error),
        };
    }

    /// Takes the next chunk of the body, unless DKIM2 signing stopped.
    pub(crate) fn body(&mut self, chunk: &[u8]) {
        if let State::Planned(_, versions) = &mut self.state {
            versions.bodies.body(chunk);
            versions.open_line.read(chunk);
        }
    }

    /// Ends the message, whose header section is `section`: hashes it for the new Message-Instance
    /// and asks each signer, in the order of `s=`, for a signature (SGN-002), or stops DKIM2 signing
    /// as [`asked`] says. `limits` are those of the end of the header section. The recorder gets the
    /// steps of the hashes that signing compares, and of the new Message-Instance.
    pub(crate) fn end_message(
        &mut self,
        section: Section<'_>,
        limits: &Limits,
        recorder: &mut Recorder,
    ) -> Vec<Ask> {
        let (plan, versions) = match core::mem::replace(&mut self.state, State::Open) {
            State::Planned(plan, versions) => (plan, *versions),
            state => {
                self.state = state;
                return Vec::new();
            }
        };
        let bodies = versions.bodies.finish();
        let planned = (&plan, versions.open_line.string());
        let read = (&bodies, versions.highest.as_ref());
        match asked(&self.checked, planned, read, (section, limits), recorder) {
            Ok((contents, (hash, asks))) => {
                self.state = State::Asked(plan, contents, hash);
                asks
            }
            Err(error) => {
                if plan.adds_instance {
                    // `dkim2.instance` has the hashes that differ. The DKIM2-Signature kept its
                    // limits in `plan`, so a limit is one of the new Message-Instance.
                    let limit = matches!(error, SignatureError::Limit(_));
                    let decided = limit || bodies.rejected.is_some();
                    record_new_instance(recorder, (plan.numbers.instance, decided), None);
                }
                self.state = State::Stopped(error);
                Vec::new()
            }
        }
    }

    /// The header fields to add, as [`new_fields`] gives them in `form`, with the signatures in
    /// `answers`, which pairs each request with its answer in the order of `s=`. The error is the one
    /// that stopped DKIM2 signing before the requests, or that of the first signer in this order
    /// whose answer [`signature_of`] refuses (SGN-004). The recorder gets `dkim2.sign`, and the steps
    /// of the new fields when the signers were asked (TRC-002).
    pub(crate) fn outcome(
        &self,
        answers: &[Answered<'_>],
        form: FieldForm,
        recorder: &mut Recorder,
    ) -> Result<Vec<HeaderFieldOut>, SignatureError> {
        let outcome = match &self.state {
            State::Asked(plan, contents, hash) => {
                self.signed((plan, contents, hash), answers, form, recorder)
            }
            State::Stopped(error) => Err(error.clone()),
            State::Open | State::Planned(..) => Err(UNREACHED),
        };
        let mut signers = 0;
        for group in &self.checked.groups {
            signers += group.len();
        }
        record_sign(recorder, signers, outcome.as_ref().err());
        outcome
    }

    /// The fields of `plan` with `contents` and the signatures in `answers`, or the error of the
    /// first signer that gave none, as [`Signing::outcome`] says. The recorder gets the steps of
    /// both fields, with `hash`, the SHA-256 hash of the signing input.
    fn signed(
        &self,
        (plan, contents, hash): (&Plan, &Contents, &[u8; 32]),
        answers: &[Answered<'_>],
        form: FieldForm,
        recorder: &mut Recorder,
    ) -> Result<Vec<HeaderFieldOut>, SignatureError> {
        let signers = self.checked.groups.iter().flatten();
        let mut taken = Vec::with_capacity(answers.len());
        for (signer, answered) in signers.zip(answers) {
            taken.push(signature_of(signer, self.checked.verify, answered));
        }
        let outcome = match self.signatures(&taken) {
            Ok(groups) => Ok(new_fields(&self.checked, (plan, contents), &groups, form)),
            Err(error) => Err(error),
        };
        // `new_fields` gives the DKIM2-Signature first and the Message-Instance last.
        let (signature, instance) = match &outcome {
            Ok(fields) => (fields.first(), fields.last()),
            Err(_) => (None, None),
        };
        if plan.adds_instance {
            // Once the requests are out, only a signer stops signing, so a field that isn't written
            // isn't the reason.
            let place = (plan.numbers.instance, instance.is_some());
            record_new_instance(recorder, place, instance);
        }
        record_new_signature(
            recorder,
            (&self.checked, plan.numbers, hash),
            (answers, &taken),
            signature,
        );
        outcome
    }

    /// The sig-sets of each group with the signatures `taken`, one for each signer in the order of
    /// `s=`, or the first error among them.
    fn signatures(
        &self,
        taken: &[Result<&Signature, SignatureError>],
    ) -> Result<Vec<Vec<SignatureSet<'_>>>, SignatureError> {
        let mut taken = taken.iter();
        let mut groups = Vec::with_capacity(self.checked.groups.len());
        for group in &self.checked.groups {
            let mut signatures = Vec::with_capacity(group.len());
            for signer in group {
                match taken.next() {
                    Some(Ok(signature)) => signatures.push(signer.set(signature.bytes.clone())),
                    Some(Err(error)) => return Err(error.clone()),
                    None => return Err(UNREACHED),
                }
            }
            groups.push(signatures);
        }
        Ok(groups)
    }

    /// What the options fix.
    #[cfg(test)]
    pub(crate) fn checked(&self) -> &Checked {
        &self.checked
    }

    /// Where the signing stands.
    #[cfg(test)]
    pub(crate) fn state(&self) -> &State {
        &self.state
    }
}

impl SignerTags {
    /// The signature of `s=` with the octets `signature`.
    fn set(&self, signature: Vec<u8>) -> SignatureSet<'_> {
        SignatureSet {
            selector: &self.selector,
            algorithm: self.algorithm,
            signature,
        }
    }
}

/// The signature in `answer`, the answer to `request`, or the error that stops DKIM2 signing: the
/// failure of the signer, a signature of another size than the key of `signer` gives (VAL-142), or,
/// with `verify` on, one that doesn't verify (VAL-143). The error names the signer in lookup form,
/// as its request does.
fn signature_of<'a>(
    signer: &SignerTags,
    verify: bool,
    (request, answer): &Answered<'a>,
) -> Result<&'a Signature, SignatureError> {
    let (domain, selector) = (request.domain.clone(), request.selector.clone());
    match answer {
        Ok(signature) if signature.bytes.len() != signer.signature_size => {
            Err(SignatureError::WrongSize {
                domain,
                selector,
                expected: signer.signature_size,
                actual: signature.bytes.len(),
            })
        }
        Ok(signature) if verify && !verifies(request, &signature.bytes) => {
            Err(SignatureError::NotVerified { domain, selector })
        }
        Ok(signature) => Ok(signature),
        Err(failure) => Err(SignatureError::SignerFailed {
            domain,
            selector,
            description: failure.description.clone(),
        }),
    }
}

/// Whether `signature` verifies with the public key that `request` states, over the request's data:
/// the SHA-256 hash of the signing input for `rsa-sha256` and `ed25519-sha256` (draft-12 §3.2,
/// §3.3), its SHA-384 hash for `nistp384-sha384` (§3.4), and the input itself for `mldsa44` (§3.5).
/// `Signing::new` decoded the key (VAL-234), so a key that doesn't decode here, which no input
/// gives, verifies nothing.
fn verifies(request: &SigningRequest, signature: &[u8]) -> bool {
    let (key, data) = (&request.statement.public_key, request.data.as_slice());
    match request.statement.algorithm {
        StatedAlgorithm::RsaSha256 => {
            let Ok(digest) = <&[u8; 32]>::try_from(data) else {
                return false;
            };
            let Ok(key) = KeyData::decode(key) else {
                return false;
            };
            match rsa::PublicKey::new(&key) {
                Some(key) => key.verify_sha256(digest, signature),
                None => false,
            }
        }
        StatedAlgorithm::Ed25519Sha256 => match ed25519::PublicKey::from_bytes(key) {
            Ok(key) => key.verify(data, signature),
            Err(_) => false,
        },
        StatedAlgorithm::Nistp384Sha384 => {
            let Ok(digest) = <&[u8; nistp384::HASH_LEN]>::try_from(data) else {
                return false;
            };
            match nistp384::PublicKey::from_bytes(key) {
                Ok(key) => key.verify_sha384(digest, signature),
                Err(_) => false,
            }
        }
        StatedAlgorithm::Mldsa44 => match mldsa::PublicKey::from_bytes(key) {
            Ok(key) => key.verify(data, signature),
            Err(_) => false,
        },
    }
}

/// The fields to write above the header section `input`, split into `section`, with the highest
/// Message-Instance of the message, or the error that stops DKIM2 signing. The new fields go on top
/// of `input` with placeholders for what the header section doesn't show yet, and pass three checks
/// of a verifier with the limits `limits`: that of the DKIM2 fields, with their counts, that of the
/// chain of custody, and the From check (DK2-015, DK2-016). No new field goes over
/// `header_field_size`. The recorder gets the steps of the fields of the message, of the chain of
/// custody and of the From check.
fn plan(
    checked: &Checked,
    (input, section): (&[u8], &HeaderSection),
    limits: &Limits,
    recorder: &mut Recorder,
) -> Result<(Plan, Option<Placed<MessageInstance>>), SignatureError> {
    let earlier = pick(input, section);
    let signatures = wide(earlier.signatures.len());
    let instances = wide(earlier.instances.len());
    let highest = match earlier.is_empty() {
        true => None,
        false => {
            let read = numbered(earlier, limits);
            let invalid = read.as_ref().err();
            record_fields(recorder, &FIELDS, (input, section), limits, invalid);
            match read {
                Ok(fields) => Some(highest(fields)?),
                Err(invalid) => return Err(fields_invalid(&invalid, input, limits)),
            }
        }
    };
    // draft-12 §12.5: the flag never stands on the first signature.
    if signatures == 0 && checked.tags.flags.exploded {
        return Err(SignatureError::ExplodedFirstSignature);
    }
    // §12.1: the first signature describes the message, and a Reviser its changes. Valid fields
    // have the numbers from 1 to their count (§9.1, §10.1).
    let adds_instance = instances == 0 || checked.recipes.is_some();
    let plan = Plan {
        numbers: Numbers {
            sequence: signatures + 1,
            instance: instances + u64::from(adds_instance),
        },
        adds_instance,
    };
    let contents = contents(ZEROS, checked.recipes.as_ref());
    let raw = outgoing(checked, (&plan, &contents), input);
    let lines = split(&raw);
    let fields = accepted(&plan, (&raw, &lines), limits)?;
    let walk = links(&fields);
    let source = ((raw.as_slice(), &fields), Chained::ToSign { new: NEW });
    record_custody(recorder, &CUSTODY, source, &walk);
    if let Err(broken) = &walk.chain {
        return Err(custody_broken(broken, &raw, &fields));
    }
    from_authentic(&plan, (&raw, lines.lines()), &fields, limits, recorder)?;
    Ok((plan, highest))
}

/// The DKIM2 fields of the outgoing header section `raw`, split into `section`, with the new ones of
/// `plan` on top, or the error of the rule that a verifier with `limits` finds broken (DK2-016).
fn accepted(
    plan: &Plan,
    (raw, section): (&[u8], &HeaderSection),
    limits: &Limits,
) -> Result<Fields, SignatureError> {
    // The new fields are the first lines. A verifier splits the header section before it reads a
    // field, so this limit comes first.
    let new = 1 + usize::from(plan.adds_instance);
    for line in section.lines().iter().take(new) {
        if line.raw.len() > as_size(limits.header_field_size) {
            return Err(SignatureError::Limit(Limit::HeaderFieldSize));
        }
    }
    match numbered(pick(raw, section), limits) {
        Ok(fields) => Ok(fields),
        Err(invalid) => Err(match invalid.limit() {
            Some(limit) => SignatureError::Limit(limit),
            None => fields_invalid(&invalid, raw, limits),
        }),
    }
}

/// The contents of a new Message-Instance with `hashes` and `recipes`.
fn contents(hashes: Hashes, recipes: Option<&Recipes>) -> Contents {
    let recipes = match recipes {
        Some(recipes) => Some(json(recipes)),
        None => None,
    };
    Contents { hashes, recipes }
}

/// The Message-Instance with the highest `m=` of `fields`, which hold at least one (draft-12
/// §14.2).
fn highest(fields: Fields) -> Result<Placed<MessageInstance>, SignatureError> {
    let Some(at) = fields.instance_order.last() else {
        return Err(UNREACHED);
    };
    match fields.instances.into_iter().nth(*at) {
        Some(highest) => Ok(highest),
        None => Err(UNREACHED),
    }
}

/// The hashes of the message with the header section `input`, split into `lines`, and `bodies`.
/// DKIM2 signing stops when a recipe copies past the end of the message, and unless the version
/// below, which `recipes` rebuild from the message, has the hashes of `highest`, the highest
/// Message-Instance, as [`compare_below`] says. Without recipes, that version is the message
/// itself. A null body recipe leaves only its header hashes to compare (DK2-014, draft-12 §12.1).
/// `adds` says whether signing adds a Message-Instance, whose steps the recorder gets then.
fn hashed(
    (adds, recipes): (bool, Option<&Recipes>),
    (bodies, highest): (&Bodies, Option<&Placed<MessageInstance>>),
    (input, lines): Section<'_>,
    recorder: &mut Recorder,
) -> Result<Hashes, SignatureError> {
    let [below, Some(sent)] = bodies.versions.as_slice() else {
        return Err(UNREACHED);
    };
    let Some(set) = HeaderSet::current(input, lines) else {
        return Err(UNREACHED);
    };
    let Some(digests) = computed(&set, (input, lines), Some(*sent)) else {
        return Err(UNREACHED);
    };
    let (Digest::Sha256(header), Digest::Sha256(body)) = (digests.sha256, sent.sha256) else {
        return Err(UNREACHED);
    };
    let hashes = Hashes { header, body };
    if adds {
        record_new_hashes(recorder, (input, lines), (&set, &digests), bodies);
    }
    let (rebuilt, broken) = earlier(set, (OUTGOING, recipes), bodies.rejected);
    if let Some(recipes) = recipes {
        record_new_recipes(recorder, recipes, broken, bodies);
    }
    let version = match rebuilt {
        Some(set) => {
            let Some(rebuilt) = computed(&set, (input, lines), *below) else {
                return Err(UNREACHED);
            };
            Version::Built {
                computed: Box::new(rebuilt),
                header: set,
                broken: None,
            }
        }
        None => Version::NotBuilt,
    };
    if let Some(highest) = highest {
        // Without recipes, the instance describes the message to sign, body and all.
        let facts = match recipes {
            Some(_) => None,
            None => bodies.facts(),
        };
        compare_below(highest, &version, ((input, lines), facts), recorder)?;
    }
    match version {
        Version::Built { .. } => Ok(hashes),
        Version::NotBuilt => Err(SignatureError::RevisionMismatch),
    }
}

/// Compares `version`, the one below the outgoing message, with the hashes of `highest`, the
/// Message-Instance of the header section `input` that describes it, as [`compare`] combines them,
/// and records the comparison with `facts`, those of the body when `version` is the message to sign.
/// DKIM2 signing stops when the hashes give FAIL. With PERMERROR, no hash that assaytrum can compare
/// differs, and signing goes on (draft-12 §14.7).
fn compare_below(
    highest: &Placed<MessageInstance>,
    version: &Version<'_>,
    ((input, lines), facts): (Section<'_>, Option<&BodyFacts>),
    recorder: &mut Recorder,
) -> Result<(), SignatureError> {
    let Some(field) = input.get(highest.value.clone()) else {
        return Err(UNREACHED);
    };
    let result = match version {
        Version::Built { computed, .. } => Some(compare(field, &highest.field, computed)),
        Version::NotBuilt => None,
    };
    let stops = matches!(&result, Some(Err(failed)) if failed.fails());
    let checked = ((field, &highest.field), (version, result.as_ref()));
    let source = Source {
        section: (input, lines),
        body: facts,
        notes: None,
        given: FROM_CALLER,
    };
    record_instance(recorder, (&BELOW, stops), checked, &source);
    match stops {
        true => Err(SignatureError::RevisionMismatch),
        false => Ok(()),
    }
}

/// The contents of a new Message-Instance for the header section `section` and the bodies of
/// `read`, and what [`asks`] gives for them. `open` is the last line of the outgoing body, if a
/// string of a recipe can hold it. DKIM2 signing stops as [`hashed`] says, or when the recipes as
/// [`settled`] writes them break a limit of `limits`.
fn asked(
    checked: &Checked,
    (plan, open): (&Plan, Option<&[u8]>),
    read: (&Bodies, Option<&Placed<MessageInstance>>),
    (section, limits): (Section<'_>, &Limits),
    recorder: &mut Recorder,
) -> Result<(Contents, Asks), SignatureError> {
    let recipes = checked.recipes.as_ref();
    let hashes = hashed((plan.adds_instance, recipes), read, section, recorder)?;
    let contents = match recipes {
        Some(recipes) => {
            let most = as_size(limits.recipe_size);
            let settled = settled(recipes, &read.0.notes, open, most);
            contents(hashes, Some(&settled))
        }
        None => contents(hashes, None),
    };
    let asks = asks(checked, (plan, &contents), section.0, limits)?;
    Ok((contents, asks))
}

/// The SHA-256 hash of the signing input, and what each signer signs, in the order of `s=`.
type Asks = ([u8; 32], Vec<Ask>);

/// What to ask the signers for the fields of `plan` with `contents` above the header section
/// `input`. The signing input is the one that a verifier with `limits` builds from the outgoing
/// header section, which empties the signatures (HCN-007, draft-12 §12.8, §14.6).
fn asks(
    checked: &Checked,
    (plan, contents): (&Plan, &Contents),
    input: &[u8],
    limits: &Limits,
) -> Result<Asks, SignatureError> {
    let raw = outgoing(checked, (plan, contents), input);
    let section = split(&raw);
    let fields = accepted(plan, (&raw, &section), limits)?;
    let Some(signed) = signature_input(&raw, section.lines(), &fields, NEW) else {
        return Err(UNREACHED);
    };
    let hash = sha256(&signed);
    let mut asks = Vec::new();
    for signer in checked.groups.iter().flatten() {
        asks.push(Ask {
            domain: checked.tags.domain.clone(),
            selector: signer.selector.clone(),
            data: match signer.algorithm {
                Algorithm::RsaSha256 | Algorithm::Ed25519Sha256 => hash.to_vec(),
                Algorithm::NistP384Sha384 => sha384(&signed).to_vec(),
                Algorithm::MlDsa44 => signed.clone(),
            },
        });
    }
    Ok((hash, asks))
}

/// Checks that the new signature makes the From fields Authentic where it has to: on `i=1`, and on
/// a version whose From fields or body the revision changes (draft-12 §11.2, §12.4, ADR 0124).
/// `fields` are the DKIM2 fields of the outgoing header section `raw`, split into `lines`, with the
/// new ones of `plan`. A `d=` that is a subdomain of the From domain passes, because the Domain
/// Policy Record decides then (ADR 0125). The recorder gets the step of the check when the new
/// signature covers a new version, or when the check can't read the versions.
fn from_authentic(
    plan: &Plan,
    (raw, lines): (&[u8], &[HeaderLine]),
    fields: &Fields,
    limits: &Limits,
    recorder: &mut Recorder,
) -> Result<(), SignatureError> {
    let checks = match versions((raw, lines), fields, limits) {
        Ok(checks) => checks,
        Err(not_built) => {
            let error = recipe_invalid(&not_built, raw, fields);
            if let SignatureError::Dkim2FieldsInvalid { text } = &error {
                record_unbuilt(recorder, &FROM, text);
            }
            return Err(error);
        }
    };
    let mut new = None;
    for check in &checks {
        if check.relevant.at == NEW {
            new = Some(check);
        }
    }
    if plan.adds_instance {
        record_new(recorder, &FROM, (raw, fields), (plan.numbers.instance, new));
    }
    let Some(VersionCheck {
        relevant,
        matched: Err(why),
    }) = new
    else {
        return Ok(());
    };
    let why = Unauthentic::Fields(why.clone());
    let Some(text) = why.draft_text(raw, fields, *relevant) else {
        return Err(UNREACHED);
    };
    Err(match relevant.change {
        Change::From => SignatureError::FromNotAuthentic { text },
        Change::Body => SignatureError::FromUnchanged { text },
    })
}

/// The error for the versions of `fields` that `not_built` leaves out: a header recipe in the
/// header section `raw` copies a field past the end, so no verifier rebuilds them (draft-12 §14.2,
/// ADR 0096).
fn recipe_invalid(not_built: &NotBuilt, raw: &[u8], fields: &Fields) -> SignatureError {
    let NotBuilt::Recipe { at, step } = *not_built else {
        return UNREACHED;
    };
    let Some(placed) = fields.instances.get(at) else {
        return UNREACHED;
    };
    let Some(field) = raw.get(placed.value.clone()) else {
        return UNREACHED;
    };
    match (Failed::Recipe { step }).draft_text(field, &placed.field) {
        Some(text) => SignatureError::Dkim2FieldsInvalid { text },
        None => UNREACHED,
    }
}

/// The error for the `invalid` DKIM2 fields of the header section `raw`, read with `limits`.
fn fields_invalid(invalid: &Invalid, raw: &[u8], limits: &Limits) -> SignatureError {
    match invalid.text(raw, limits) {
        Some(text) => SignatureError::Dkim2FieldsInvalid { text },
        None => UNREACHED,
    }
}

/// The error for the chain of custody of `fields`, read from the header section `raw`, which breaks
/// at `broken`.
fn custody_broken(broken: &Broken, raw: &[u8], fields: &Fields) -> SignatureError {
    match broken.draft_text(raw, fields) {
        Some(text) => SignatureError::CustodyBroken { text },
        None => UNREACHED,
    }
}

/// The header section `input` with the fields of `plan` on top, the DKIM2-Signature first, as a
/// verifier gets them, with `contents` in a new Message-Instance. Zeros stand for the signatures, in
/// the sizes that the real ones have.
fn outgoing(checked: &Checked, (plan, contents): (&Plan, &Contents), input: &[u8]) -> Vec<u8> {
    let mut groups = Vec::with_capacity(checked.groups.len());
    for group in &checked.groups {
        let mut signatures = Vec::with_capacity(group.len());
        for signer in group {
            signatures.push(signer.set(vec![0; signer.signature_size]));
        }
        groups.push(signatures);
    }
    let mut raw = Vec::new();
    for field in new_fields(checked, (plan, contents), &groups, FieldForm::default()) {
        raw.extend_from_slice(field.name().as_bytes());
        raw.push(b':');
        raw.extend_from_slice(field.value());
        raw.extend_from_slice(b"\r\n");
    }
    raw.extend_from_slice(input);
    raw
}

/// The fields of `plan` in `form`, in the order they stand above the header section: the
/// DKIM2-Signature with the signatures `groups`, then the new Message-Instance with `contents`, if
/// the plan has one (ADR 0125).
fn new_fields(
    checked: &Checked,
    (plan, contents): (&Plan, &Contents),
    groups: &[Vec<SignatureSet<'_>>],
    form: FieldForm,
) -> Vec<HeaderFieldOut> {
    let value = write_signature(plan.numbers, &checked.tags, groups, form);
    let mut fields = vec![HeaderFieldOut::new(SIGNATURE.to_owned(), value)];
    if plan.adds_instance {
        let tags = InstanceTags {
            number: plan.numbers.instance,
            header_hash: &contents.hashes.header,
            body_hash: &contents.hashes.body,
            recipes: contents.recipes.as_deref(),
        };
        let value = write_instance(&tags, form);
        fields.push(HeaderFieldOut::new(INSTANCE.to_owned(), value));
    }
    fields
}

#[cfg(test)]
mod tests {
    use super::{
        Numbers, Plan, UNREACHED, custody_broken, fields_invalid, from_authentic, hashed, highest,
        recipe_invalid,
    };
    use crate::dkim2::bodies::Reading;
    use crate::dkim2::custody::links;
    use crate::dkim2::custody::tests::{envelope, header};
    use crate::dkim2::fields::set::read;
    use crate::dkim2::fields::set::tests::{instance, section, signature};
    use crate::dkim2::from_check::NotBuilt;
    use crate::dkim2::from_check::tests::{PAST, two_versions};
    use crate::header::section::split;
    use crate::tags::number::Number;
    use crate::trace::recorder::Recorder;
    use crate::{Level, Limits, SignatureError};

    /// ADR 0004: a fault that meets another header section has no text, and stops DKIM2 signing as
    /// at the limit of the section.
    #[test]
    fn a_fault_without_a_text_stops_as_at_the_header_limit() {
        let limits = Limits::default();
        let hash = instance("1").replace("AAAA:BBBB", "AAAA");
        let raw = section(&[signature("1", "1"), hash]);
        let invalid = read(raw.as_bytes(), &split(raw.as_bytes()), &limits).unwrap_err();
        let text = "PERMERROR: Message-Instance m=1 syntax error".to_owned();
        let given = fields_invalid(&invalid, raw.as_bytes(), &limits);
        assert_eq!(given, SignatureError::Dkim2FieldsInvalid { text });
        assert_eq!(fields_invalid(&invalid, b"", &limits), UNREACHED);
        let one = envelope("<a@void.test>", &["<b@other.test>"]);
        let raw = header(&[("2", "void.test", one.clone()), ("1", "void.test", one)]);
        let lines = split(raw.as_bytes());
        let fields = read(raw.as_bytes(), &lines, &limits).unwrap().unwrap();
        let broken = links(&fields).chain.unwrap_err();
        let text = "FAIL: DKIM2-Signature i=2 mf= does not match the rt= of i=1".to_owned();
        let given = custody_broken(&broken, raw.as_bytes(), &fields);
        assert_eq!(given, SignatureError::CustodyBroken { text });
        assert_eq!(custody_broken(&broken, b"", &fields), UNREACHED);
        let other = NotBuilt::OtherSection;
        assert_eq!(recipe_invalid(&other, raw.as_bytes(), &fields), UNREACHED);
        let raw = two_versions("void.test", PAST, ("void.test", "void.test"));
        let lines = split(raw.as_bytes());
        let fields = read(raw.as_bytes(), &lines, &limits).unwrap().unwrap();
        let numbers = Numbers {
            sequence: 3,
            instance: 2,
        };
        let plan = Plan {
            numbers,
            adds_instance: false,
        };
        let mut recorder = Recorder::new(Level::Off, None, 0);
        let given = from_authentic(&plan, (b"", &[]), &fields, &limits, &mut recorder);
        assert_eq!(given, Err(UNREACHED));
    }

    /// SIGN-020, DK2-014 and draft-12 §9.1: the highest `m=` counts, wherever its field stands.
    #[test]
    fn the_highest_message_instance_in_either_order() {
        for order in [["2", "1"], ["1", "2"]] {
            let raw = section(&[order.map(instance).concat(), signature("1", "2")]);
            let lines = split(raw.as_bytes());
            let fields = read(raw.as_bytes(), &lines, &Limits::default());
            let highest = highest(fields.unwrap().unwrap()).unwrap();
            assert_eq!(highest.field.number.value, Number::Finite(2));
        }
    }

    /// The reading of a message to sign without a revision.
    fn own() -> Reading {
        Reading::outgoing(None, None)
    }

    /// ADR 0004: fields and bodies that don't belong to the header section stop DKIM2 signing as at
    /// the limit of the section.
    #[test]
    fn hashes_of_another_section_stop_as_at_the_header_limit() {
        let raw = section(&[signature("1", "1"), instance("1")]);
        let (raw, lines) = (raw.as_bytes(), split(raw.as_bytes()));
        let fields = read(raw, &lines, &Limits::default()).unwrap().unwrap();
        for (bodies, input, lines) in [
            (Reading::new(&fields, None), raw, lines.lines()),
            (own(), b"".as_slice(), lines.lines()),
            (own(), b"From: a", lines.lines()),
            (own(), b"", &[]),
        ] {
            let highest = highest(fields.clone()).unwrap();
            let bodies = bodies.finish();
            let mut recorder = Recorder::new(Level::Off, None, 0);
            let read = (&bodies, Some(&highest));
            let given = hashed((false, None), read, (input, lines), &mut recorder);
            assert_eq!(given, Err(UNREACHED));
        }
        let mut other = fields;
        other.instances.clear();
        assert_eq!(highest(other.clone()), Err(UNREACHED));
        other.instance_order.clear();
        assert_eq!(highest(other), Err(UNREACHED));
    }
}

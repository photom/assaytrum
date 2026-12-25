//! The evaluations of a check, fixed when it is created
//! ([ADR 0101](https://github.com/photom/assaytrum/blob/main/docs/adr/0101-checks-and-signings-fix-their-evaluations-when-created-keep-each-input-once-and-lend-it-to-each-call-that-reads-it.md)).

use super::identifiers::from_sources;
use super::requests::Requests;
use super::{CheckOptions, DkimSource, DmarcMode, Envelope, Kind, SpfSource, handed_over};
#[cfg(feature = "unstable-dkim2")]
use crate::Dkim2Result;
use crate::address::envelope::{PathError, ReversePath, Rule, broken_path, helo, reverse_path};
use crate::address::header::ListLimits;
use crate::address::parts::{DomainName, Host};
use crate::dkim::evaluation::Dkim;
#[cfg(feature = "unstable-dkim2")]
use crate::dkim2::evaluation::Dkim2;
use crate::dmarc::discovery::rfc7489::SuffixLookup;
use crate::dmarc::evaluation::Dmarc;
use crate::dmarc::record::Mode;
use crate::dns::codes::Lookup;
use crate::header::input::HeaderInput;
use crate::limits::as_size;
use crate::spf::evaluation::{Identity, NoDomain, Source, Spf};
use crate::trace::recorder::Recorder;
use crate::{
    Data, DkimResults, DmarcResult, Domain, Limits, Parties, QuestionType, SpfIdentity, SpfResult,
};
use std::net::IpAddr;

/// The parties of a value from the envelope (TRC-013).
const FROM_SENDER: Parties = Parties {
    caller: false,
    dns: false,
    sender: true,
};

/// The local part of a `<sender>` that has none (RFC 7208 §4.3).
const POSTMASTER: &[u8] = b"postmaster";

/// One field for each kind of check. `new` alone decides which fields hold an
/// evaluation, and `None` means the verifying caller didn't ask for that kind
/// (GEN-001, INV-016).
pub(super) struct Evaluations {
    spf_helo: Option<Spf>,
    spf_mail_from: Option<Spf>,
    dkim: Option<Dkim>,
    #[cfg(feature = "unstable-dkim2")]
    dkim2: Option<Dkim2>,
    dmarc: Option<Dmarc>,
    /// The lookup form of the receiving host for SPF's `%{r}`, which
    /// `Check::new` worked out (VAL-215, REC-014).
    receiver: Option<Vec<u8>>,
    /// The domains that the verifying caller signs as next, which
    /// `Check::new` read from the options, for the DKIM2 chain of custody
    /// (VAL-216, ADR 0086).
    #[cfg(feature = "unstable-dkim2")]
    signs_as: Vec<Domain>,
}

impl Evaluations {
    /// The evaluations of `kinds`, each in its first state, with `receiver`,
    /// the lookup form of the receiving host, and `signs_as`, the domains
    /// that the verifying caller signs as next.
    pub(super) fn new(
        kinds: &[Kind],
        receiver: Option<Vec<u8>>,
        #[cfg(feature = "unstable-dkim2")] signs_as: Vec<Domain>,
    ) -> Evaluations {
        let mut evaluations = Evaluations {
            spf_helo: None,
            spf_mail_from: None,
            dkim: None,
            #[cfg(feature = "unstable-dkim2")]
            dkim2: None,
            dmarc: None,
            receiver,
            #[cfg(feature = "unstable-dkim2")]
            signs_as,
        };
        if kinds.contains(&Kind::SpfHelo) {
            evaluations.spf_helo = Some(Spf::Envelope);
        }
        if kinds.contains(&Kind::SpfMailFrom) {
            evaluations.spf_mail_from = Some(Spf::Envelope);
        }
        if kinds.contains(&Kind::Dkim) {
            evaluations.dkim = Some(Dkim::Header);
        }
        #[cfg(feature = "unstable-dkim2")]
        if kinds.contains(&Kind::Dkim2) {
            evaluations.dkim2 = Some(Dkim2::Envelope);
        }
        if kinds.contains(&Kind::Dmarc) {
            evaluations.dmarc = Some(Dmarc::Header);
        }
        evaluations
    }

    /// Gives DKIM2 MAIL FROM and RCPT TO, and starts SPF for each identity,
    /// from `envelope`, which `Check::envelope` checked: when the kinds hold
    /// SPF, the envelope has the client address and the HELO name, and MAIL
    /// FROM for SPF MAIL FROM; when they hold DKIM2, MAIL FROM and one RCPT
    /// TO path at least (VAL-102 to VAL-105).
    pub(super) fn envelope(
        &mut self,
        envelope: &Envelope,
        options: &CheckOptions,
        recorder: &mut Recorder,
    ) {
        #[cfg(feature = "unstable-dkim2")]
        if let (Some(dkim2), Some(mail_from), [first, rest @ ..]) = (
            &mut self.dkim2,
            envelope.mail_from.as_deref(),
            envelope.rcpt_to.as_slice(),
        ) {
            let address_size = as_size(options.limits.address_size);
            dkim2.envelope(mail_from, (first, rest), address_size);
        }
        let (Some(client), Some(name)) = (envelope.client_ip, envelope.helo.as_deref()) else {
            return;
        };
        if let Some(spf) = &mut self.spf_helo {
            let sender = postmaster(helo_domain(name, options));
            let context = (options, &self.receiver);
            let helo = identity(SpfIdentity::Helo, client, sender, name, context);
            spf.start(helo, recorder);
        }
        if let (Some(spf), Some(path)) = (&mut self.spf_mail_from, envelope.mail_from.as_deref()) {
            let sender = mail_from_sender(path, name, options);
            let context = (options, &self.receiver);
            let mail_from = identity(SpfIdentity::MailFrom, client, sender, name, context);
            spf.start(mail_from, recorder);
        }
    }

    /// Starts the evaluations that read the header section, once it is
    /// complete.
    pub(super) fn header(
        &mut self,
        header: &HeaderInput,
        options: &CheckOptions,
        recorder: &mut Recorder,
    ) {
        if let Some(dkim) = &mut self.dkim {
            let split = (header.raw(), header.section());
            let context = (&options.limits, options.time, options.time_checks);
            dkim.start(split, header.limit(), context, recorder);
        }
        #[cfg(feature = "unstable-dkim2")]
        if let Some(dkim2) = &mut self.dkim2 {
            let split = (header.raw(), header.section());
            let context = (&options.limits, options.time, options.time_checks);
            dkim2.start(split, header.limit(), context, (&self.signs_as, recorder));
        }
        if let Some(dmarc) = &mut self.dmarc {
            let limits = &options.limits;
            let list = ListLimits {
                comment_depth: as_size(limits.comment_depth),
                mailbox_count: as_size(limits.mailbox_count),
                address_size: as_size(limits.address_size),
            };
            let mode = match options.dmarc_mode {
                DmarcMode::Rfc9989 => Mode::Rfc9989,
                DmarcMode::Rfc7489 => Mode::Rfc7489,
            };
            let values = header.values("From");
            dmarc.start(&values, header.limit(), (&list, mode), recorder);
        }
    }

    /// Passes the next chunk of the body to the evaluations that hash it.
    pub(super) fn body(&mut self, chunk: &[u8]) {
        if let Some(dkim) = &mut self.dkim {
            dkim.body(chunk);
        }
        #[cfg(feature = "unstable-dkim2")]
        if let Some(dkim2) = &mut self.dkim2 {
            dkim2.body(chunk);
        }
    }

    /// Ends the body for the evaluations that hash it, and lends DKIM and
    /// DKIM2 `header`, the header section that the check keeps (ADR 0101).
    pub(super) fn end_body(&mut self, header: Option<&HeaderInput>, recorder: &mut Recorder) {
        // DKIM starts when the header section ends, and the check keeps it from then on.
        if let (Some(dkim), Some(header)) = (&mut self.dkim, header) {
            dkim.end_body((header.raw(), header.section()), recorder);
        }
        // DKIM2 starts when the header section ends, as DKIM does.
        #[cfg(feature = "unstable-dkim2")]
        if let (Some(dkim2), Some(header)) = (&mut self.dkim2, header) {
            dkim2.end_body((header.raw(), header.section()), recorder);
        }
    }

    /// The DKIM results, once every signature has one.
    pub(super) fn dkim_results(&self) -> Option<DkimResults> {
        self.dkim.as_ref()?.results()
    }

    /// The DKIM2 result, once decided.
    #[cfg(feature = "unstable-dkim2")]
    pub(super) fn dkim2_result(&self) -> Option<&Dkim2Result> {
        self.dkim2.as_ref()?.result()
    }

    /// The questions that the evaluations wait for, by type and name. Each
    /// evaluation moves on when it takes the answer to a question it lists,
    /// comparing names without regard to ASCII case (ADS-003), and lists none
    /// once it has its result: `Check::ask` relies on both to end.
    pub(super) fn questions(&self) -> Vec<(QuestionType, String)> {
        let mut questions = Vec::new();
        for spf in [&self.spf_helo, &self.spf_mail_from].into_iter().flatten() {
            for (record_type, name) in spf.questions() {
                questions.push((record_type, name.to_owned()));
            }
        }
        if let Some(dkim) = &self.dkim {
            for name in dkim.questions() {
                questions.push((QuestionType::Txt, name.to_owned()));
            }
        }
        // draft-12 §14.5, §14.8: DKIM2 keys and Domain Policy Records are TXT records.
        #[cfg(feature = "unstable-dkim2")]
        if let Some(dkim2) = &self.dkim2 {
            for name in dkim2.questions() {
                questions.push((QuestionType::Txt, name.to_owned()));
            }
        }
        if let Some(dmarc) = &self.dmarc {
            questions.extend(dmarc.questions());
        }
        questions
    }

    /// Passes what the check took for the question of `record_type` at `name`
    /// to every evaluation. Only one that waits for it moves on. DKIM is lent
    /// `header`, the header section that the check keeps (ADR 0101).
    pub(super) fn answer(
        &mut self,
        (record_type, name): (QuestionType, &str),
        lookup: &Lookup<'_>,
        (header, limits): (Option<&HeaderInput>, &Limits),
        recorder: &mut Recorder,
    ) {
        for spf in [&mut self.spf_helo, &mut self.spf_mail_from]
            .into_iter()
            .flatten()
        {
            spf.answer(record_type, name, lookup, recorder);
        }
        // DKIM asks nothing before the header section ends, and the check keeps it from then on.
        if let (Some(dkim), QuestionType::Txt, Some(header)) = (&mut self.dkim, record_type, header)
        {
            let header = (header.raw(), header.section());
            dkim.answer(name, lookup, (header, limits), recorder);
        }
        // DKIM2 takes its answers together, from the table, in `Check::ask`.
        #[cfg(feature = "unstable-dkim2")]
        if let (Some(dkim2), QuestionType::Txt) = (&mut self.dkim2, record_type) {
            dkim2.answered(name);
        }
        if let Some(dmarc) = &mut self.dmarc {
            dmarc.answer((record_type, name), lookup, recorder);
        }
    }

    /// Hands the first SPF evaluation that waits for a hand-over the address answers that its
    /// trace steps show, once its `mx` or `ptr` term decided or its lookups of `%{p}` have every
    /// answer, and says whether it did (DNS-007, ADR 0101). Each of those answers came before,
    /// so `requests` holds it, and the answers go to the evaluation that listed their questions.
    pub(super) fn hand_over_spf(&mut self, requests: &Requests, recorder: &mut Recorder) -> bool {
        for spf in [&mut self.spf_helo, &mut self.spf_mail_from]
            .into_iter()
            .flatten()
        {
            if let Some(questions) = spf.hand_over() {
                let lookups = handed_over(requests, questions);
                spf.answers(&lookups, recorder);
                return true;
            }
        }
        false
    }

    /// The TXT questions whose answers the DKIM2 evaluation waits for together, in the order it
    /// asked them, once each has its answer in the table or the table refused it.
    #[cfg(feature = "unstable-dkim2")]
    pub(super) fn dkim2_hand_over(&self) -> Option<Vec<(QuestionType, &str)>> {
        let names = self.dkim2.as_ref()?.hand_over()?;
        let mut questions = Vec::new();
        // draft-12 §14.5, §14.8: DKIM2 keys and Domain Policy Records are TXT records.
        for name in names {
            questions.push((QuestionType::Txt, name));
        }
        Some(questions)
    }

    /// Hands `lookups`, the answers to the names of [`Evaluations::dkim2_hand_over`] in that
    /// order, to the DKIM2 evaluation, and lends it `header`, the header section that the check
    /// keeps (ADR 0101).
    #[cfg(feature = "unstable-dkim2")]
    pub(super) fn dkim2_answers(
        &mut self,
        (header, lookups): (&HeaderInput, &[Lookup<'_>]),
        limits: &Limits,
        recorder: &mut Recorder,
    ) {
        if let Some(dkim2) = &mut self.dkim2 {
            let header = (header.raw(), header.section());
            dkim2.answers(header, lookups, limits, recorder);
        }
    }

    /// The questions whose answers DMARC waits for the check to hand over, once it has its
    /// result and the trace records (DNS-007, ADR 0101).
    pub(super) fn dmarc_hand_over(&self) -> Option<Vec<(QuestionType, &str)>> {
        self.dmarc.as_ref()?.hand_over()
    }

    /// Hands `lookups`, the answers to the questions of [`Evaluations::dmarc_hand_over`] in
    /// that order, to the DMARC evaluation.
    pub(super) fn dmarc_answers(&mut self, lookups: &[Lookup<'_>], recorder: &mut Recorder) {
        if let Some(dmarc) = &mut self.dmarc {
            dmarc.answers(lookups, recorder);
        }
    }

    /// Gives DMARC its authenticated identifiers once it runs and each of its
    /// `sources` has its results (DMC-005).
    pub(super) fn identify(&mut self, sources: (&SpfSource, &DkimSource), recorder: &mut Recorder) {
        let waits = match &self.dmarc {
            Some(dmarc) => dmarc.waits_for_identifiers(),
            None => false,
        };
        if !waits {
            return;
        }
        let spf = self.spf_result(SpfIdentity::MailFrom);
        let results = (spf, self.dkim.as_ref());
        let Some(authenticated) = from_sources(sources, results, recorder.records()) else {
            return;
        };
        if let Some(dmarc) = &mut self.dmarc {
            dmarc.identifiers(
                authenticated.candidates,
                authenticated.spf_failure,
                recorder,
            );
        }
    }

    /// Whether every evaluation has its result (CHK-002).
    pub(super) fn finished(&self) -> bool {
        for spf in [&self.spf_helo, &self.spf_mail_from].into_iter().flatten() {
            if spf.result().is_none() {
                return false;
            }
        }
        if let Some(dkim) = &self.dkim
            && dkim.results().is_none()
        {
            return false;
        }
        #[cfg(feature = "unstable-dkim2")]
        if let Some(dkim2) = &self.dkim2
            && dkim2.result().is_none()
        {
            return false;
        }
        match &self.dmarc {
            Some(dmarc) => dmarc.result().is_some(),
            None => true,
        }
    }

    /// The domains whose public suffix answer the evaluations wait for. Each
    /// moves on when it takes the answer for a domain it lists, as for
    /// [`Evaluations::questions`] (DMC-010).
    pub(super) fn suffix_questions(&self) -> Vec<String> {
        match &self.dmarc {
            Some(dmarc) => dmarc.suffix_questions(),
            None => Vec::new(),
        }
    }

    /// Passes `lookup`, the public suffix answer for `domain`, to DMARC.
    pub(super) fn answer_suffix(
        &mut self,
        domain: &str,
        lookup: &SuffixLookup<'_>,
        recorder: &mut Recorder,
    ) {
        if let Some(dmarc) = &mut self.dmarc {
            dmarc.answer_suffix(domain, lookup, recorder);
        }
    }

    /// The DMARC result, once there is one.
    pub(super) fn dmarc_result(&self) -> Option<&DmarcResult> {
        self.dmarc.as_ref()?.result()
    }

    /// The SPF result for `identity`, once there is one.
    pub(super) fn spf_result(&self, identity: SpfIdentity) -> Option<&SpfResult> {
        let spf = match identity {
            SpfIdentity::Helo => &self.spf_helo,
            SpfIdentity::MailFrom => &self.spf_mail_from,
        };
        spf.as_ref()?.result()
    }
}

/// `<sender>` as `check_host()` takes it (RFC 7208 §4.1, ADS-023).
struct Sender<'a> {
    /// The local part as written, or `postmaster` (RFC 7208 §4.3).
    local: &'a [u8],
    /// The `<domain>`, or why `check_host()` can't look it up.
    domain: Result<Domain, (Domain, NoDomain)>,
    /// The rule and offset where a MAIL FROM broke whose domain could be read
    /// (ADR 0139).
    broke: Option<(Rule, usize)>,
}

/// The SPF identity `kind` from the client, `<sender>`, the HELO name for
/// `%{h}`, and the receiving host for `%{r}` (RFC 7208 §4.1, ADS-023, REC-014).
fn identity(
    kind: SpfIdentity,
    client: IpAddr,
    sender: Sender<'_>,
    helo_name: &[u8],
    (options, receiver): (&CheckOptions, &Option<Vec<u8>>),
) -> Identity {
    Identity {
        kind,
        client,
        local: sender.local.to_vec(),
        domain: sender.domain,
        broke: sender.broke,
        helo: helo_name.to_vec(),
        receiver: receiver.clone(),
        time: options.time.unix_seconds(),
        void_limit: options.limits.spf_void_lookup_count,
    }
}

/// `<sender>` at `domain` with the local part `postmaster` (RFC 7208 §4.3).
fn postmaster(domain: Result<Domain, (Domain, NoDomain)>) -> Sender<'static> {
    Sender {
        local: POSTMASTER,
        domain,
        broke: None,
    }
}

/// `<sender>` of the MAIL FROM identity: the mailbox, or `postmaster` and the
/// HELO name when MAIL FROM is `<>` (RFC 7208 §2.4).
fn mail_from_sender<'a>(path: &'a [u8], helo_name: &[u8], options: &CheckOptions) -> Sender<'a> {
    match reverse_path(path, as_size(options.limits.address_size)) {
        Ok(ReversePath::Null) => postmaster(helo_domain(helo_name, options)),
        Ok(ReversePath::Mailbox(mailbox)) => Sender {
            local: part(path, &mailbox.local_part.written),
            domain: host_domain(path, &mailbox.host),
            broke: None,
        },
        Err(error) => broken_sender(path, error),
    }
}

/// `<sender>` of a MAIL FROM for which the path parser gave `error`: its domain
/// with the local part as written, or `postmaster` for an empty one (RFC 7208
/// §4.3), or MAIL FROM as written when its domain can't be read (ADR 0139).
fn broken_sender(path: &[u8], error: PathError) -> Sender<'_> {
    let broken = match broken_path(path, error) {
        Ok(broken) => broken,
        Err(error) => {
            let malformed = NoDomain::Malformed(Source::MailFrom, error);
            return postmaster(Err((written(path), malformed)));
        }
    };
    let local = match part(path, &broken.local_part) {
        [] => POSTMASTER,
        local => local,
    };
    Sender {
        local,
        domain: host_domain(path, &broken.host),
        broke: Some(broken.broke),
    }
}

/// The `<domain>` that the HELO name gives (ADS-022).
fn helo_domain(name: &[u8], options: &CheckOptions) -> Result<Domain, (Domain, NoDomain)> {
    match helo(name, as_size(options.limits.helo_size)) {
        Ok(host) => host_domain(name, &host),
        Err(error) => Err((written(name), NoDomain::Malformed(Source::Helo, error))),
    }
}

/// The `<domain>` of `host` in `input`: a domain name with its lookup form, or
/// an address literal, which isn't a domain name (RFC 5321 §4.1.3).
fn host_domain(input: &[u8], host: &Host) -> Result<Domain, (Domain, NoDomain)> {
    match host {
        Host::Domain(name) => domain_name(input, name),
        Host::Literal(range, _) => Err((written(part(input, range)), NoDomain::Literal)),
    }
}

/// The domain `name` of `input` with its lookup form, or the rule it broke
/// (ADS-002).
fn domain_name(input: &[u8], name: &DomainName) -> Result<Domain, (Domain, NoDomain)> {
    let value = String::from_utf8_lossy(&name.value);
    match Domain::new(part(input, &name.written), &value, FROM_SENDER) {
        Ok(domain) => Ok(domain),
        Err((domain, rule)) => Err((domain, NoDomain::Name(rule))),
    }
}

/// A domain written as `bytes`, with no lookup form.
fn written(bytes: &[u8]) -> Domain {
    let written = Data {
        bytes: bytes.to_vec(),
        from: FROM_SENDER,
    };
    Domain {
        written,
        lookup: None,
    }
}

/// The octets of `input` in `range`, which the parser gave for `input`.
fn part<'a>(input: &'a [u8], range: &core::ops::Range<usize>) -> &'a [u8] {
    match input.get(range.clone()) {
        Some(part) => part,
        None => input,
    }
}

#[cfg(test)]
mod tests {
    use super::super::{
        Check, CheckError, CheckOptions, CheckResults, DkimSource, DmarcMode, Envelope, Kind,
        Request, SpfSource, Waiting,
    };
    use crate::crypto::{HashAlgorithm, HashState};
    #[cfg(feature = "unstable-dkim2")]
    use crate::dkim2::evaluation::tests::{hashed, hashed_next, two_signatures};
    #[cfg(feature = "unstable-dkim2")]
    use crate::dkim2::verification::tests::{ONE, record};
    use crate::dmarc::discovery::rfc7489::SuffixLookup;
    use crate::{
        Answer, Canonicalizer, CanonicalizerMode, DmarcOutcome, DmarcReason, Domain, Level, Limit,
        Limits, Parties, Position, Question, QuestionType, Record, SpfIdentity, SpfOutcome,
        SpfReason, SpfResult, SuffixAnswer, SuffixQuestion, VerificationTime,
    };
    #[cfg(feature = "unstable-dkim2")]
    use crate::{Dkim2Reason, Dkim2State, dkim2::custody::tests as custody};

    /// A check of `kinds` at the full trace level that has taken an envelope
    /// from the client 192.0.2.1 with `mail_from` and `helo`.
    fn checking(kinds: Vec<Kind>, mail_from: &str, helo: &str) -> Check {
        let count = Limits::default().dns_question_count;
        checking_limited(kinds, (mail_from, helo), count)
    }

    /// A check as `checking` makes it, with the limit `dns_question_count`
    /// set to `count`.
    fn checking_limited(kinds: Vec<Kind>, (mail_from, helo): (&str, &str), count: u32) -> Check {
        let time = VerificationTime::from_unix_seconds(0).unwrap();
        let mut options = CheckOptions::new(kinds, time);
        options.trace_level = Level::Full;
        options.limits.dns_question_count = count;
        with_envelope(options, (mail_from, helo))
    }

    /// A check with `options` that has taken an envelope from the client 192.0.2.1 with
    /// `mail_from` and `helo`.
    fn with_envelope(options: CheckOptions, (mail_from, helo): (&str, &str)) -> Check {
        let mut check = Check::new(options).unwrap();
        let envelope = Envelope {
            client_ip: Some("192.0.2.1".parse().unwrap()),
            helo: Some(helo.as_bytes().to_vec()),
            mail_from: Some(mail_from.as_bytes().to_vec()),
            rcpt_to: Vec::new(),
        };
        check.envelope(envelope).unwrap();
        check
    }

    /// Answers every question `check` asks until it asks no more: a TXT
    /// question at a name of `records` gets that one record, and any other
    /// question gets "name not found". Gives the questions in the order asked.
    fn answer_all(check: &mut Check, records: &[(&str, &str)]) -> Vec<Question> {
        let mut asked = Vec::new();
        loop {
            let requests = check.take_requests();
            if requests.is_empty() {
                return asked;
            }
            for request in requests {
                asked.push(answer_request(check, request, records));
            }
        }
    }

    /// Answers `request`, a DNS question, from `records`, and gives it.
    fn answer_request(check: &mut Check, request: Request, records: &[(&str, &str)]) -> Question {
        let Request::Question(question) = request else {
            panic!("only DNS questions");
        };
        let answer = answer_for(&question, records);
        check.answer(question.id, answer).unwrap();
        question
    }

    /// The answer of `records` to `question`: the one record at its name for
    /// a TXT question, in strings of at most 255 octets (RFC 1035 §3.3), and
    /// otherwise "name not found".
    fn answer_for(question: &Question, records: &[(&str, &str)]) -> Answer {
        for (name, record) in records {
            if question.record_type == QuestionType::Txt && question.name == name.as_bytes() {
                return Answer::Records(vec![Record::Txt(txt_strings(record))]);
            }
        }
        Answer::NameNotFound
    }

    /// `record` in TXT strings of at most 255 octets (RFC 1035 §3.3).
    fn txt_strings(record: &str) -> Vec<Vec<u8>> {
        let mut strings = Vec::new();
        for part in record.as_bytes().chunks(255) {
            strings.push(part.to_vec());
        }
        strings
    }

    /// The outcome of SPF for `identity`, once it has one.
    fn outcome(check: &Check, identity: SpfIdentity) -> Option<SpfOutcome> {
        let result = check.evaluations.spf_result(identity)?;
        Some(result.outcome)
    }

    /// CHK-001, DNS-005, RFC 7208 §4.4: SPF asks its TXT question once the
    /// envelope arrives.
    #[test]
    fn run_001_spf_asks_once_the_envelope_arrives() {
        let mut check = checking(vec![Kind::SpfMailFrom], "<a@void.test>", "mail.void.test");
        let requests = check.take_requests();
        let [Request::Question(question)] = requests.as_slice() else {
            panic!("one question: {requests:?}");
        };
        assert_eq!(question.record_type, QuestionType::Txt);
        assert_eq!(question.name, b"void.test");
    }

    /// DNS-007, RFC 7208 §4.6.4: a target named twice is asked once and
    /// counts twice.
    #[test]
    fn run_010_one_question_for_a_target_named_twice() {
        let mut check = checking(vec![Kind::SpfMailFrom], "<a@void.test>", "mail.void.test");
        let records = [
            (
                "void.test",
                "v=spf1 include:a.void.test include:a.void.test -all",
            ),
            ("a.void.test", "v=spf1 -all"),
        ];
        let asked = answer_all(&mut check, &records);
        let mut targets = 0;
        for question in &asked {
            targets += usize::from(question.name == b"a.void.test");
        }
        assert_eq!((asked.len(), targets), (2, 1));
        let fail = Some(SpfOutcome::Fail);
        assert_eq!(outcome(&check, SpfIdentity::MailFrom), fail);
        let mut buffer = vec![0_u8; 1 << 16];
        let written = check.recorder.read(&mut buffer);
        let trace = String::from_utf8(buffer[..written].to_vec()).unwrap();
        assert!(trace.contains(r#""lookups":2"#), "{trace}");
    }

    /// ADS-022, RFC 7208 §2.3: SPF checks a HELO name that is a domain name.
    #[test]
    fn path_020_spf_checks_a_helo_domain_name() {
        let mut check = checking(vec![Kind::SpfHelo], "<a@void.test>", "mail.void.test");
        let asked = answer_all(&mut check, &[("mail.void.test", "v=spf1 -all")]);
        assert_eq!(asked[0].name, b"mail.void.test");
        let fail = Some(SpfOutcome::Fail);
        assert_eq!(outcome(&check, SpfIdentity::Helo), fail);
    }

    /// ADS-022, ADS-023, RFC 7208 §2.3 and §4.3, RFC 8616 §4: a single label,
    /// an address literal and U-labels give `none`.
    #[test]
    fn path_021_to_023_helo_names_that_give_none() {
        for helo in ["localhost", "[192.0.2.1]", "例え.test"] {
            let mut check = checking(vec![Kind::SpfHelo], "<a@void.test>", helo);
            assert!(check.take_requests().is_empty(), "{helo}");
            let none = Some(SpfOutcome::None);
            assert_eq!(outcome(&check, SpfIdentity::Helo), none, "{helo}");
        }
    }

    /// SPF-001, ADS-023, RFC 7208 §2.4: a null MAIL FROM takes `postmaster` at
    /// the HELO name.
    #[test]
    fn path_040_a_null_mail_from_takes_the_helo_name() {
        let mut check = checking(vec![Kind::SpfMailFrom], "<>", "mail.void.test");
        let asked = answer_all(&mut check, &[("mail.void.test", "v=spf1 -all")]);
        assert_eq!(asked[0].name, b"mail.void.test");
        let result = check.evaluations.spf_result(SpfIdentity::MailFrom).unwrap();
        assert_eq!(result.domain.lookup.as_deref(), Some("mail.void.test"));
        let mut buffer = vec![0_u8; 1 << 16];
        let written = check.recorder.read(&mut buffer);
        let trace = String::from_utf8(buffer[..written].to_vec()).unwrap();
        let sender = r#""sender":{"text":"postmaster@mail.void.test""#;
        assert!(trace.contains(sender), "{trace}");
    }

    /// ADS-023, RFC 7208 §4.3: a null MAIL FROM with a literal HELO name gives
    /// `none`.
    #[test]
    fn path_044_a_null_mail_from_with_a_literal_helo_name() {
        let mut check = checking(vec![Kind::SpfMailFrom], "<>", "[192.0.2.1]");
        assert!(check.take_requests().is_empty());
        let none = Some(SpfOutcome::None);
        assert_eq!(outcome(&check, SpfIdentity::MailFrom), none);
    }

    /// DNS-007, CHK-003, RFC 7208 §4.6.4: an answer that came first serves
    /// both identities.
    #[test]
    fn run_019_both_identities_share_an_answer_that_came_first() {
        let kinds = vec![Kind::SpfHelo, Kind::SpfMailFrom];
        let mut check = checking(kinds, "<x@void.test>", "a.void.test");
        let records = [
            (
                "void.test",
                "v=spf1 include:a.void.test include:a.void.test -all",
            ),
            ("a.void.test", "v=spf1 -all"),
        ];
        let asked = answer_all(&mut check, &records);
        assert_eq!(asked.len(), 2, "{asked:?}");
        assert_eq!(asked[0].name, b"a.void.test");
        let fail = Some(SpfOutcome::Fail);
        assert_eq!(outcome(&check, SpfIdentity::Helo), fail);
        assert_eq!(outcome(&check, SpfIdentity::MailFrom), fail);
    }

    /// The questions of `check` that wait for an answer, taken from it.
    fn take_questions(check: &mut Check) -> Vec<Question> {
        let mut questions = Vec::new();
        for request in check.take_requests() {
            if let Request::Question(question) = request {
                questions.push(question);
            }
        }
        questions
    }

    /// Every trace byte that `check` has for the verifying caller, read with
    /// `read_trace`.
    fn read_all(check: &mut Check) -> String {
        let mut trace = Vec::new();
        let mut buffer = [0_u8; 64];
        loop {
            let read = check.read_trace(&mut buffer).unwrap();
            trace.extend_from_slice(&buffer[..read.written]);
            if read.written == 0 {
                return String::from_utf8(trace).unwrap();
            }
        }
    }

    /// CHK-002: the check gives no result while a question waits.
    #[test]
    fn run_003_results_wait_for_an_open_question() {
        let mut check = checking(vec![Kind::SpfMailFrom], "<a@void.test>", "mail.void.test");
        let [question] = take_questions(&mut check).try_into().unwrap();
        let waiting = Waiting {
            input: None,
            questions: vec![question.id],
        };
        assert_eq!(check.waiting(), waiting);
        let error = check.take_results().unwrap_err();
        assert_eq!(error, CheckError::NotFinished(waiting));
        assert_eq!(error.code(), "check.not_finished");
    }

    /// CHK-002, DNS-009, GEN-005, RFC 7208 §4.4: a temporary failure gives
    /// `temperror`, and the trace keeps the description.
    #[test]
    fn run_004_a_temporary_failure_gives_temperror_and_its_description() {
        let time = VerificationTime::from_unix_seconds(0).unwrap();
        let mut check = Check::new(CheckOptions::new(vec![Kind::SpfMailFrom], time)).unwrap();
        let envelope = Envelope {
            client_ip: Some("192.0.2.1".parse().unwrap()),
            helo: Some(b"mail.void.test".to_vec()),
            mail_from: Some(b"<a@void.test>".to_vec()),
            ..Envelope::default()
        };
        check.envelope(envelope).unwrap();
        let [question] = take_questions(&mut check).try_into().unwrap();
        let failure = Answer::TemporaryFailure(Some(b"timeout".to_vec()));
        check.answer(question.id, failure).unwrap();
        assert_eq!(check.waiting().questions, Vec::new());
        let results = check.take_results().unwrap();
        let spf = results.spf_mail_from.unwrap();
        assert_eq!(spf.outcome, SpfOutcome::Temperror);
        assert!(results.spf_helo.is_none() && results.dkim.is_none());
        let trace = read_all(&mut check);
        assert!(
            trace.contains(r#""description":{"text":"timeout""#),
            "{trace}"
        );
        let done = check.read_trace(&mut [0_u8; 8]).unwrap();
        assert!(done.complete && done.written == 0);
    }

    /// STR-002: a trace buffer holds at least one byte (VAL-150).
    #[test]
    fn api_150_a_buffer_holds_at_least_one_byte() {
        let mut check = checking(vec![Kind::SpfHelo], "<a@void.test>", "localhost");
        assert_eq!(check.waiting().input, None);
        let error = check.read_trace(&mut []).unwrap_err();
        assert_eq!(error, CheckError::BufferEmpty);
        assert_eq!(error.code(), "check.buffer_empty");
        let mut buffer = [0_u8; 1024];
        let read = check.read_trace(&mut buffer).unwrap();
        assert!(read.written > 0);
        assert_eq!(buffer[0], 0x1E);
    }

    /// CHK-002: the results come once, and the trace stays readable
    /// (VAL-161).
    #[test]
    fn api_161_results_come_once() {
        let mut check = checking(vec![Kind::SpfHelo], "<a@void.test>", "localhost");
        let results = check.take_results().unwrap();
        assert_eq!(results.spf_helo.unwrap().outcome, SpfOutcome::None);
        let error = check.take_results().unwrap_err();
        assert_eq!(error, CheckError::ResultsTaken);
        assert_eq!(error.code(), "check.results_taken");
        assert!(read_all(&mut check).contains("spf.helo"));
    }

    /// A DKIM check that has taken the default envelope and the header
    /// section `header`.
    fn dkim_header(header: &str) -> Check {
        let time = VerificationTime::from_unix_seconds(0).unwrap();
        let mut check = Check::new(CheckOptions::new(vec![Kind::Dkim], time)).unwrap();
        check.envelope(Envelope::default()).unwrap();
        check.header_section(header.as_bytes()).unwrap();
        check
    }

    /// CHK-001, DNS-005, RFC 6376 §3.6.2.1: DKIM asks its key question once
    /// the header section ends, before any body chunk.
    #[test]
    fn run_002_dkim_asks_its_key_question_at_the_end_of_the_header() {
        let tags = "v=1; a=rsa-sha256; d=void.test; s=sel; h=from; bh=YWJj; b=YWJj";
        let header = format!("From: a@void.test\r\nDKIM-Signature: {tags}\r\n");
        let mut check = dkim_header(&header);
        let [question] = take_questions(&mut check).try_into().unwrap();
        assert_eq!(question.record_type, QuestionType::Txt);
        assert_eq!(question.name, b"sel._domainkey.void.test");
    }

    /// DNS-007, ADS-003, RFC 4343: signatures with the same key name, in any
    /// ASCII case, share one key question.
    #[test]
    fn run_009_signatures_share_one_key_question() {
        let lower = "v=1; a=rsa-sha256; d=void.test; s=sel; h=from; bh=YWJj; b=YWJj";
        let upper = "v=1; a=rsa-sha256; d=void.test; s=SEL; h=from; bh=YWJj; b=YWJj";
        let mut header = String::from("From: a@void.test\r\n");
        for tags in [lower, lower, upper] {
            header.push_str(&format!("DKIM-Signature: {tags}\r\n"));
        }
        let mut check = dkim_header(&header);
        let questions = take_questions(&mut check);
        assert_eq!(questions.len(), 1, "{questions:?}");
    }

    /// SAF-002: a raw header section over `header_section_size` stays in the
    /// check only up to two octets past the limit, and its step names the
    /// limit (FLD-064).
    #[test]
    fn fld_064_the_check_keeps_no_more_of_the_header_than_the_limit_allows() {
        let time = VerificationTime::from_unix_seconds(0).unwrap();
        let mut options = CheckOptions::new(vec![Kind::Dkim], time);
        options.limits.header_section_size = 128;
        options.limits.header_field_size = 128;
        options.trace_level = Level::Full;
        let mut check = Check::new(options).unwrap();
        check.envelope(Envelope::default()).unwrap();
        let mut header = String::new();
        while header.len() < 10_000 {
            header.push_str("X-Filler: abcdefghij\r\n");
        }
        check.header_section(header.as_bytes()).unwrap();
        assert!(check.inputs.header().unwrap().raw().len() <= 130);
        let trace = read_all(&mut check);
        let limit = r#""outcome":"permerror","params":{"input":"header_section","#;
        assert!(trace.contains(limit), "{trace}");
        assert!(
            trace.contains(r#""limit":"header_section_size""#),
            "{trace}"
        );
    }

    /// The body of RFC 8463 Appendix A.3, whose last line a blank line follows.
    const RFC_8463_BODY: &str =
        "Hi.\r\n\r\nWe lost the game.  Are you hungry yet?\r\n\r\nJoe.\r\n\r\n";

    /// A DKIM check at the full level, verifying at `seconds` since 1970, that
    /// has taken the default envelope.
    fn dkim_at(seconds: u64) -> Check {
        let time = VerificationTime::from_unix_seconds(seconds).unwrap();
        let mut options = CheckOptions::new(vec![Kind::Dkim], time);
        options.trace_level = Level::Full;
        let mut check = Check::new(options).unwrap();
        check.envelope(Envelope::default()).unwrap();
        check
    }

    /// CHK-001, RFC 6376 §3.4.3: the end of the message may follow the end of
    /// the header section with no body chunk, and the hash of the empty body
    /// is that of one CRLF (CAN-001).
    #[test]
    fn run_013_an_empty_body() {
        let tags =
            "v=1; a=rsa-sha256; c=simple/simple; d=void.test; s=sel; h=from; bh=YWJj; b=YWJj";
        let header = format!("From: a@void.test\r\nDKIM-Signature: {tags}\r\n");
        let mut check = dkim_at(0);
        check.header_section(header.as_bytes()).unwrap();
        assert_eq!(check.end_of_message(), Ok(()));
        let key = crate::dkim::lookup_steps::tests::rsa_record(0xc0);
        answer_all(&mut check, &[("sel._domainkey.void.test", &key)]);
        let results = check.take_results().unwrap();
        assert_eq!(results.dkim.unwrap().signatures.len(), 1);
        let trace = read_all(&mut check);
        assert!(
            trace.contains("frcCV1k9oG9oKj3dpUqdJg1PxRT2RSN/XKdLCPjaYaY="),
            "{trace}"
        );
        // A whole message with no empty line is a header section with no body
        // (CHK-001).
        let mut whole = dkim_at(0);
        whole.whole_message(header.as_bytes()).unwrap();
        answer_all(&mut whole, &[("sel._domainkey.void.test", &key)]);
        assert!(whole.take_results().is_ok());
        let trace = read_all(&mut whole);
        assert!(
            trace.contains("frcCV1k9oG9oKj3dpUqdJg1PxRT2RSN/XKdLCPjaYaY="),
            "{trace}"
        );
    }

    /// The results of the message of RFC 8463 Appendix A.3, once its keys of
    /// A.2 answer the questions of `check`.
    fn rfc_8463_results(mut check: Check) -> CheckResults {
        let ed25519 = "v=DKIM1; k=ed25519; p=11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo=";
        let rsa = format!("v=DKIM1; k=rsa; p={}", crate::crypto::rsa::tests::RFC_8463);
        let keys = [
            ("brisbane._domainkey.football.example.com", ed25519),
            ("test._domainkey.football.example.com", rsa.as_str()),
        ];
        answer_all(&mut check, &keys);
        check.take_results().unwrap()
    }

    /// GEN-003, STR-008, CHK-001, RFC 8463 Appendix A: the message gives the
    /// same results whether it comes whole, as a header section and body
    /// chunks, or one field at a time.
    #[test]
    fn run_016_three_ways_to_pass_a_message() {
        let header = crate::dkim::header_hash::tests::RFC_8463;
        let message = format!("{header}\r\n{RFC_8463_BODY}");
        let mut whole = dkim_at(1_700_000_000);
        whole.whole_message(message.as_bytes()).unwrap();
        let first = rfc_8463_results(whole);
        let mut section = dkim_at(1_700_000_000);
        section.header_section(header.as_bytes()).unwrap();
        for chunk in RFC_8463_BODY.as_bytes().chunks(7) {
            section.body_chunk(chunk).unwrap();
        }
        section.end_of_message().unwrap();
        let second = rfc_8463_results(section);
        let mut fields = dkim_at(1_700_000_000);
        let split = crate::header::section::split(header.as_bytes());
        for line in split.lines() {
            let crate::header::section::LineKind::Field { name, value } = &line.kind else {
                panic!("only fields");
            };
            let input = header.as_bytes();
            fields
                .header_field(&input[name.clone()], &input[value.clone()])
                .unwrap();
        }
        fields.end_of_header_fields().unwrap();
        fields.body_chunk(RFC_8463_BODY.as_bytes()).unwrap();
        fields.end_of_message().unwrap();
        let third = rfc_8463_results(fields);
        assert_eq!(first, second);
        assert_eq!(second, third);
        let mut passed = 0;
        for signature in &first.dkim.unwrap().signatures {
            passed += usize::from(signature.outcome == crate::DkimOutcome::Success);
        }
        assert_eq!(passed, 2);
    }

    /// How a test answers the open questions of a check (RUN-008).
    #[derive(Clone, Copy)]
    enum Order {
        /// Every open question, in the order asked.
        AllAtOnce,
        /// The first open question. The check's new questions join the rest.
        OneAtATime,
        /// Every open question, the last asked first.
        Reverse,
    }

    /// Answers the questions of `check` from `records` in `order` until it
    /// asks no more.
    fn answer_in(check: &mut Check, records: &[(&str, &str)], order: Order) {
        let mut open = Vec::new();
        loop {
            open.extend(take_questions(check));
            let answering = match order {
                Order::AllAtOnce => core::mem::take(&mut open),
                Order::OneAtATime if open.is_empty() => Vec::new(),
                Order::OneAtATime => vec![open.remove(0)],
                Order::Reverse => {
                    let mut all = core::mem::take(&mut open);
                    all.reverse();
                    all
                }
            };
            if answering.is_empty() {
                return;
            }
            for question in answering {
                let answer = answer_for(&question, records);
                check.answer(question.id, answer).unwrap();
            }
        }
    }

    /// The snapshot of RUN-008. Every other question gets "name not found".
    const RUN_008: [(&str, &str); 2] = [
        ("void.test", "v=spf1 ip4:192.0.2.1 -all"),
        ("_dmarc.void.test", "v=DMARC1; p=reject; np=reject"),
    ];

    /// CHK-003, GEN-001: the results of a DMARC check with SPF MAIL FROM and
    /// DKIM in one call don't depend on the order of the answers.
    #[test]
    fn run_008_the_order_of_the_answers_changes_no_result() {
        let tags =
            "v=1; a=rsa-sha256; c=simple/simple; d=void.test; s=sel; h=from; bh=YWJj; b=YWJj";
        let message = format!("From: a@mail.void.test\r\nDKIM-Signature: {tags}\r\n\r\nHi.\r\n");
        let mut results = Vec::new();
        for order in [Order::AllAtOnce, Order::OneAtATime, Order::Reverse] {
            let kinds = vec![Kind::SpfMailFrom, Kind::Dkim, Kind::Dmarc];
            let mut check = checking(kinds, "<b@void.test>", "mail.void.test");
            check.whole_message(message.as_bytes()).unwrap();
            answer_in(&mut check, &RUN_008, order);
            results.push(check.take_results().unwrap());
        }
        let dmarc = results[0].dmarc.as_ref().unwrap();
        assert_eq!(dmarc.outcome, DmarcOutcome::Pass);
        assert_eq!(results[0], results[1]);
        assert_eq!(results[1], results[2]);
    }

    /// A DMARC check of `options` that has taken the default envelope,
    /// `header` and the end of the message.
    fn ended(options: CheckOptions, header: &str) -> Check {
        let mut check = Check::new(options).unwrap();
        check.envelope(Envelope::default()).unwrap();
        check.header_section(header.as_bytes()).unwrap();
        check.end_of_message().unwrap();
        check
    }

    /// DMC-001, RFC 9989 §4.10: DMARC runs in RFC 9989 mode unless the
    /// options say otherwise.
    #[test]
    fn run_017_dmarc_runs_in_rfc_9989_mode_by_default() {
        let time = VerificationTime::from_unix_seconds(0).unwrap();
        let mut options = CheckOptions::new(vec![Kind::Dmarc], time);
        options.dmarc_spf = SpfSource::Absent;
        options.dmarc_dkim = DkimSource::Absent;
        let mut check = ended(options, "From: a@void.test\r\n\r\n");
        answer_all(&mut check, &[]);
        assert!(check.take_results().unwrap().dmarc.is_some());
        let trace = read_all(&mut check);
        let event = r#""pos":[5],"kind":"fact","code":"dmarc","params":{"mode":"rfc9989"}"#;
        assert!(trace.contains(event), "{trace}");
    }

    /// DMC-005, GEN-001, RFC 9989 §4.4.2: an SPF result from an earlier check
    /// gives DMARC its SPF identifier, and the result names it by its
    /// position in that check.
    #[test]
    fn run_020_an_earlier_spf_result_gives_the_identifier() {
        let time = VerificationTime::from_unix_seconds(0).unwrap();
        let mut options = CheckOptions::new(vec![Kind::Dmarc], time);
        options.dmarc_spf = SpfSource::Earlier(earlier_spf_pass());
        options.dmarc_dkim = DkimSource::Absent;
        let mut check = ended(options, "From: a@void.test\r\n\r\n");
        answer_all(&mut check, &[("_dmarc.void.test", "v=DMARC1; p=reject")]);
        let dmarc = check.take_results().unwrap().dmarc.unwrap();
        assert_eq!(dmarc.outcome, DmarcOutcome::Pass);
        let identifier = Position { path: vec![2] };
        assert_eq!(dmarc.reason, DmarcReason::AlignedPass { identifier });
    }

    /// The SPF `pass` for the MAIL FROM domain `void.test` of an earlier check, at `[2]`.
    fn earlier_spf_pass() -> SpfResult {
        let from = Parties {
            caller: true,
            dns: false,
            sender: true,
        };
        SpfResult {
            identity: SpfIdentity::MailFrom,
            domain: Domain::new(b"void.test", "void.test", from).unwrap(),
            outcome: SpfOutcome::Pass,
            reason: SpfReason::Default,
            explanation: None,
            position: Position { path: vec![2] },
        }
    }

    /// Options for a DMARC check in RFC 7489 mode with no SPF or DKIM source,
    /// at the full trace level.
    fn rfc_7489_options() -> CheckOptions {
        let time = VerificationTime::from_unix_seconds(0).unwrap();
        let mut options = CheckOptions::new(vec![Kind::Dmarc], time);
        options.dmarc_mode = DmarcMode::Rfc7489;
        options.dmarc_spf = SpfSource::Absent;
        options.dmarc_dkim = DkimSource::Absent;
        options.trace_level = Level::Full;
        options
    }

    /// The new requests of `check`: its DNS questions and its public suffix
    /// questions.
    fn take_both(check: &mut Check) -> (Vec<Question>, Vec<SuffixQuestion>) {
        let mut questions = Vec::new();
        let mut suffixes = Vec::new();
        for request in check.take_requests() {
            match request {
                Request::Question(question) => questions.push(question),
                Request::Suffix(suffix) => suffixes.push(suffix),
            }
        }
        (questions, suffixes)
    }

    /// Answers the DNS questions of `check` from `records` until it asks no
    /// more, and gives the public suffix questions it asked meanwhile.
    fn answer_dns(check: &mut Check, records: &[(&str, &str)]) -> Vec<SuffixQuestion> {
        let mut suffixes = Vec::new();
        loop {
            let (questions, asked) = take_both(check);
            suffixes.extend(asked);
            if questions.is_empty() {
                return suffixes;
            }
            for question in questions {
                let answer = answer_for(&question, records);
                check.answer(question.id, answer).unwrap();
            }
        }
    }

    /// The public suffix answer of `labels` labels, with no list name.
    fn suffix(labels: u8) -> SuffixAnswer {
        SuffixAnswer::Suffix { labels, list: None }
    }

    /// CHK-002, DMC-010, RFC 7489 §6.6.3: a check whose DMARC evaluation
    /// needs a public suffix answer isn't finished once its DNS questions have
    /// their answers.
    #[test]
    fn run_021_dmarc_without_its_result_keeps_the_check_from_finishing() {
        let mut check = ended(rfc_7489_options(), "From: a@mail.void.test\r\n\r\n");
        let suffixes = answer_dns(&mut check, &[("_dmarc.void.test", "v=DMARC1; p=reject")]);
        assert_eq!(suffixes.len(), 1);
        assert_eq!(suffixes[0].domain, b"mail.void.test");
        let result = check.take_results();
        assert!(
            matches!(result, Err(CheckError::NotFinished(_))),
            "{result:?}"
        );
        assert_eq!(check.waiting().questions, vec![suffixes[0].id]);
    }

    /// CHK-001, DMC-010, DMC-012, DNS-005, RFC 7489 §3.1.2, §3.2 and
    /// §6.6.3: in RFC 7489 mode the check asks the public suffix of the author
    /// domain at the end of the header section, and that of the
    /// SPF-authenticated domain once relaxed alignment needs it (ADR 0077).
    #[test]
    fn run_014_public_suffix_questions_when_dmarc_needs_them() {
        let mut options = rfc_7489_options();
        options.kinds = vec![Kind::SpfMailFrom, Kind::Dmarc];
        options.dmarc_spf = SpfSource::SameCheck;
        let mut check = Check::new(options).unwrap();
        let envelope = Envelope {
            client_ip: Some("192.0.2.1".parse().unwrap()),
            helo: Some(b"mail.void.test".to_vec()),
            mail_from: Some(b"<b@mail.void.test>".to_vec()),
            rcpt_to: Vec::new(),
        };
        check.envelope(envelope).unwrap();
        let records = [
            ("mail.void.test", "v=spf1 ip4:192.0.2.1 -all"),
            ("_dmarc.void.test", "v=DMARC1; p=reject"),
        ];
        let (questions, suffixes) = take_both(&mut check);
        assert!(suffixes.is_empty());
        for question in questions {
            check
                .answer(question.id, answer_for(&question, &records))
                .unwrap();
        }
        check
            .whole_message(b"From: a@void.test\r\n\r\nHi.\r\n")
            .unwrap();
        let author = answer_dns(&mut check, &records);
        assert_eq!(author.len(), 1);
        assert_eq!(author[0].domain, b"void.test");
        check.answer_suffix(author[0].id, suffix(1)).unwrap();
        let spf = answer_dns(&mut check, &records);
        assert_eq!(spf.len(), 1);
        assert_eq!(spf[0].domain, b"mail.void.test");
        check.answer_suffix(spf[0].id, suffix(1)).unwrap();
        let dmarc = check.take_results().unwrap().dmarc.unwrap();
        assert_eq!(dmarc.outcome, DmarcOutcome::Pass);
    }

    /// CHK-004: a public suffix answer with the ID of a DNS question is an
    /// error, as is a DNS answer with the ID of a public suffix question, and
    /// both questions stay open (VAL-130, VAL-120).
    #[test]
    fn api_130_a_suffix_answer_needs_a_suffix_question() {
        let mut check = ended(rfc_7489_options(), "From: a@void.test\r\n\r\n");
        let (questions, suffixes) = take_both(&mut check);
        assert_eq!(questions[0].name, b"_dmarc.void.test");
        let id = questions[0].id;
        let error = check.answer_suffix(id, suffix(1));
        assert_eq!(error, Err(CheckError::UnknownQuestion));
        let error = check.answer(suffixes[0].id, Answer::NameNotFound);
        assert_eq!(error, Err(CheckError::UnknownQuestion));
        assert_eq!(check.waiting().questions, vec![id, suffixes[0].id]);
    }

    /// CHK-004: a second answer to a public suffix question is an error, and
    /// the check keeps the first (VAL-131).
    #[test]
    fn api_131_a_second_suffix_answer_keeps_the_first() {
        let mut check = ended(rfc_7489_options(), "From: a@void.test\r\n\r\n");
        let (_, suffixes) = take_both(&mut check);
        let id = suffixes[0].id;
        assert_eq!(check.answer_suffix(id, suffix(1)), Ok(()));
        let again = check.answer_suffix(id, suffix(2));
        assert_eq!(again, Err(CheckError::AlreadyAnswered));
        let kept = check.requests.suffix_answered("void.test");
        let first = SuffixAnswer::Suffix {
            labels: 1,
            list: None,
        };
        assert!(matches!(kept, Some(SuffixLookup::Answer(answer)) if *answer == first));
    }

    /// DMC-011, CHK-004, RFC 7489 §3.2: a public suffix of 0 labels, or of
    /// more labels than the domain has, is an error, and the question stays
    /// open (VAL-132).
    #[test]
    fn dmr_067_a_suffix_outside_the_labels_of_the_domain() {
        let mut check = ended(rfc_7489_options(), "From: a@a.void.test\r\n\r\n");
        let (_, suffixes) = take_both(&mut check);
        let id = suffixes[0].id;
        for labels in [0, 4] {
            let error = check.answer_suffix(id, suffix(labels));
            assert_eq!(error, Err(CheckError::SuffixOutOfRange));
        }
        assert!(check.waiting().questions.contains(&id));
        assert_eq!(check.answer_suffix(id, suffix(3)), Ok(()));
    }

    /// DMC-010, RFC 7493 §2.1: a list name holds 1 to 256 octets, and the
    /// question stays open after a list name outside that range (VAL-133).
    #[test]
    fn api_133_a_list_name_holds_1_to_256_octets() {
        let mut check = ended(rfc_7489_options(), "From: a@void.test\r\n\r\n");
        let (_, suffixes) = take_both(&mut check);
        let id = suffixes[0].id;
        for list in [String::new(), "x".repeat(257)] {
            let named = SuffixAnswer::Suffix {
                labels: 1,
                list: Some(list),
            };
            let error = check.answer_suffix(id, named);
            assert_eq!(error, Err(CheckError::ListNameInvalid));
        }
        assert!(check.waiting().questions.contains(&id));
        let named = SuffixAnswer::Suffix {
            labels: 1,
            list: Some("x".repeat(256)),
        };
        assert_eq!(check.answer_suffix(id, named), Ok(()));
    }

    /// SAF-004, DMC-010, RFC 7489 §3.2: an unavailable suffix whose
    /// description goes over `answer_size` isn't an error. The check takes it as unavailable
    /// without the description, and the trace names the limit (VAL-134).
    #[test]
    fn api_134_a_description_over_answer_size() {
        let mut options = rfc_7489_options();
        options.limits.answer_size = 512;
        let mut check = ended(options, "From: a@a.void.test\r\n\r\n");
        let suffixes = answer_dns(&mut check, &[]);
        let unavailable = SuffixAnswer::Unavailable(Some(vec![b'x'; 600]));
        assert_eq!(check.answer_suffix(suffixes[0].id, unavailable), Ok(()));
        let dmarc = check.take_results().unwrap().dmarc.unwrap();
        assert_eq!(dmarc.outcome, DmarcOutcome::Temperror);
        let trace = read_all(&mut check);
        let step = r#""outcome":"unavailable","params":{"domain":{"text":"a.void.test","from":["sender"]},"limit":"answer_size"}"#;
        assert!(trace.contains(step), "{trace}");
    }

    /// The SPF MAIL FROM result of `check`, once it has finished.
    fn mail_from_result(check: &mut Check) -> SpfResult {
        check.take_results().unwrap().spf_mail_from.unwrap()
    }

    /// SAF-002: a term whose DNS question would go past
    /// `dns_question_count` gives `permerror` through `spf.limit.check`, and
    /// the check asks nothing for it.
    #[test]
    fn step_087_a_term_past_dns_question_count() {
        let kinds = vec![Kind::SpfMailFrom];
        let mut check = checking_limited(kinds, ("<x@void.test>", "mail.void.test"), 2);
        let record = "v=spf1 a:x1.void.test a:x2.void.test -all";
        assert_eq!(answer_all(&mut check, &[("void.test", record)]).len(), 2);
        let result = mail_from_result(&mut check);
        assert_eq!(result.outcome, SpfOutcome::Permerror);
        let limit = Limit::DnsQuestionCount;
        let term = Some(Position {
            path: vec![2, 1, 6],
        });
        assert_eq!(result.reason, SpfReason::CheckLimit { limit, term });
        let trace = read_all(&mut check);
        let step = r#""pos":[2,1,6,2],"kind":"fact","code":"spf.limit.check","outcome":"permerror","params":{"term":[2,1,6],"limit":"dns_question_count"}"#;
        assert!(trace.contains(step), "{trace}");
        for event in trace.lines() {
            let asked = event.contains(r#""code":"dns.a""#) && event.contains("x2.void.test");
            assert!(!asked, "{event}");
        }
    }

    /// SAF-002: the record's own TXT question past `dns_question_count` gives
    /// `permerror` with no term.
    #[test]
    fn step_171_the_record_question_past_dns_question_count() {
        let kinds = vec![Kind::SpfHelo, Kind::SpfMailFrom];
        let mut check = checking_limited(kinds, ("<x@b.void.test>", "a.void.test"), 1);
        assert_eq!(answer_all(&mut check, &[]).len(), 1);
        let result = mail_from_result(&mut check);
        assert_eq!(result.outcome, SpfOutcome::Permerror);
        let limit = Limit::DnsQuestionCount;
        assert_eq!(result.reason, SpfReason::CheckLimit { limit, term: None });
        let trace = read_all(&mut check);
        let step = r#""pos":[2,1,2],"kind":"fact","code":"spf.limit.check","outcome":"permerror","params":{"limit":"dns_question_count"}"#;
        assert!(trace.contains(step), "{trace}");
    }

    /// SAF-002, RFC 7208 §5.2: the TXT question of an `include` target past
    /// `dns_question_count` gives `permerror` that names the `include`.
    #[test]
    fn step_172_an_include_target_past_dns_question_count() {
        let kinds = vec![Kind::SpfMailFrom];
        let mut check = checking_limited(kinds, ("<x@void.test>", "mail.void.test"), 1);
        let record = "v=spf1 include:x.void.test -all";
        assert_eq!(answer_all(&mut check, &[("void.test", record)]).len(), 1);
        let result = mail_from_result(&mut check);
        assert_eq!(result.outcome, SpfOutcome::Permerror);
        let limit = Limit::DnsQuestionCount;
        let term = Some(Position {
            path: vec![2, 1, 5],
        });
        assert_eq!(result.reason, SpfReason::CheckLimit { limit, term });
        let trace = read_all(&mut check);
        let step = r#""pos":[2,1,5,2,2],"kind":"fact","code":"spf.limit.check","outcome":"permerror","params":{"term":[2,1,5],"limit":"dns_question_count"}"#;
        assert!(trace.contains(step), "{trace}");
        let include = r#""pos":[2,1,5],"kind":"fact","code":"spf.term","outcome":"permerror""#;
        assert!(trace.contains(include), "{trace}");
    }

    /// SAF-002, RFC 7208 §6.1: the TXT question of a `redirect` target past
    /// `dns_question_count` gives `permerror` that names the `redirect`.
    #[test]
    fn step_173_a_redirect_target_past_dns_question_count() {
        let kinds = vec![Kind::SpfMailFrom];
        let mut check = checking_limited(kinds, ("<x@void.test>", "mail.void.test"), 1);
        let record = "v=spf1 redirect=x.void.test";
        assert_eq!(answer_all(&mut check, &[("void.test", record)]).len(), 1);
        let result = mail_from_result(&mut check);
        assert_eq!(result.outcome, SpfOutcome::Permerror);
        let limit = Limit::DnsQuestionCount;
        let term = Some(Position {
            path: vec![2, 1, 5],
        });
        assert_eq!(result.reason, SpfReason::CheckLimit { limit, term });
        let trace = read_all(&mut check);
        let step = r#""pos":[2,1,5,2,2],"kind":"fact","code":"spf.limit.check","outcome":"permerror","params":{"term":[2,1,5],"limit":"dns_question_count"}"#;
        assert!(trace.contains(step), "{trace}");
    }

    /// Answers every question of `check` until it asks no more: a question
    /// whose type and name `answers` holds gets that answer, and any other
    /// "name not found".
    fn answer_typed(check: &mut Check, answers: &[(QuestionType, &str, Answer)]) {
        loop {
            let questions = take_questions(check);
            if questions.is_empty() {
                return;
            }
            for question in questions {
                let answer = typed_answer(&question, answers);
                check.answer(question.id, answer).unwrap();
            }
        }
    }

    /// The answer that `answers` holds for the type and name of `question`,
    /// or "name not found".
    fn typed_answer(question: &Question, answers: &[(QuestionType, &str, Answer)]) -> Answer {
        for (record_type, name, given) in answers {
            if question.record_type == *record_type && question.name == name.as_bytes() {
                return given.clone();
            }
        }
        Answer::NameNotFound
    }

    /// A TXT answer with the one record `record`.
    fn txt_answer(record: &str) -> Answer {
        Answer::Records(vec![Record::Txt(txt_strings(record))])
    }

    /// The SPF MAIL FROM check of `<x@void.test>` from 192.0.2.1 with the
    /// limit `dns_question_count` set to `count`, once `answers` have answered
    /// its questions, and its trace.
    fn refused_run(answers: &[(QuestionType, &str, Answer)], count: u32) -> (SpfResult, String) {
        let kinds = vec![Kind::SpfMailFrom];
        let mut check = checking_limited(kinds, ("<x@void.test>", "mail.void.test"), count);
        answer_typed(&mut check, answers);
        let result = mail_from_result(&mut check);
        (result, read_all(&mut check))
    }

    /// The reason that the term at `[2, 1, 5]` reached `dns_question_count`.
    fn refused_at_first_term() -> SpfReason {
        let limit = Limit::DnsQuestionCount;
        let term = Some(Position {
            path: vec![2, 1, 5],
        });
        SpfReason::CheckLimit { limit, term }
    }

    /// SAF-002, RFC 7208 §5.4: an `mx` exchange whose address question would
    /// go past `dns_question_count` gives `permerror` through
    /// `spf.limit.check`.
    #[test]
    fn step_174_an_exchange_past_dns_question_count() {
        let mx = Record::Mx {
            preference: 10,
            exchange: b"e.void.test".to_vec(),
        };
        let answers = [
            (
                QuestionType::Txt,
                "void.test",
                txt_answer("v=spf1 mx:m.void.test -all"),
            ),
            (QuestionType::Mx, "m.void.test", Answer::Records(vec![mx])),
        ];
        let (result, trace) = refused_run(&answers, 2);
        assert_eq!(result.outcome, SpfOutcome::Permerror);
        assert_eq!(result.reason, refused_at_first_term());
        let step = r#""pos":[2,1,5,3],"kind":"fact","code":"spf.limit.check","outcome":"permerror","params":{"term":[2,1,5],"limit":"dns_question_count"}"#;
        assert!(trace.contains(step), "{trace}");
        for event in trace.lines() {
            let asked = event.contains(r#""code":"dns.a""#) && event.contains("e.void.test");
            assert!(!asked, "{event}");
        }
    }

    /// SAF-002, RFC 7208 §5.5: a `ptr` name whose address question would go
    /// past `dns_question_count` gives `permerror`, where a DNS error would
    /// skip the name.
    #[test]
    fn step_175_a_ptr_name_past_dns_question_count() {
        let ptr = Record::Ptr(b"n.void.test".to_vec());
        let answers = [
            (
                QuestionType::Txt,
                "void.test",
                txt_answer("v=spf1 ptr -all"),
            ),
            (
                QuestionType::Ptr,
                "1.2.0.192.in-addr.arpa",
                Answer::Records(vec![ptr]),
            ),
        ];
        let (result, trace) = refused_run(&answers, 2);
        assert_eq!(result.outcome, SpfOutcome::Permerror);
        assert_eq!(result.reason, refused_at_first_term());
        let step = r#""pos":[2,1,5,3],"kind":"fact","code":"spf.limit.check","outcome":"permerror","params":{"term":[2,1,5],"limit":"dns_question_count"}"#;
        assert!(trace.contains(step), "{trace}");
    }

    /// SAF-002, RFC 7208 §7.3: a refused PTR question of `%{p}` in a target
    /// gives `permerror`, and `spf.limit.check` stands where the target's step
    /// would be.
    #[test]
    fn step_176_a_p_macro_past_dns_question_count() {
        let record = "v=spf1 exists:%{p}.void.test -all";
        let answers = [(QuestionType::Txt, "void.test", txt_answer(record))];
        let (result, trace) = refused_run(&answers, 1);
        assert_eq!(result.outcome, SpfOutcome::Permerror);
        assert_eq!(result.reason, refused_at_first_term());
        let step = r#""pos":[2,1,5,1],"kind":"fact","code":"spf.limit.check","outcome":"permerror","params":{"term":[2,1,5],"limit":"dns_question_count"}"#;
        assert!(trace.contains(step), "{trace}");
        let term = r#""pos":[2,1,5],"kind":"fact","code":"spf.term","outcome":"permerror""#;
        assert!(trace.contains(term), "{trace}");
    }

    /// SAF-002, RFC 7208 §6.2: a refused `exp=` question leaves the `fail`
    /// without an explanation, and the trace names the limit.
    #[test]
    fn step_177_an_explanation_past_dns_question_count() {
        let record = "v=spf1 -all exp=e.void.test";
        let answers = [(QuestionType::Txt, "void.test", txt_answer(record))];
        let (result, trace) = refused_run(&answers, 1);
        assert_eq!(result.outcome, SpfOutcome::Fail);
        assert_eq!(result.explanation, None);
        let step = r#""pos":[2,1,8],"kind":"fact","code":"spf.explanation","outcome":"unexplained","params":{"reason":"limit","limit":"dns_question_count"}"#;
        assert!(trace.contains(step), "{trace}");
        for event in trace.lines() {
            let name = r#""name":{"text":"e.void.test""#;
            let asked = event.contains(r#""code":"dns.txt""#) && event.contains(name);
            assert!(!asked, "{event}");
        }
    }

    /// The PTR answer at the client's reverse name with `names`.
    fn ptr_answer(names: &[&str]) -> (QuestionType, &'static str, Answer) {
        let mut records = Vec::new();
        for name in names {
            records.push(Record::Ptr(name.as_bytes().to_vec()));
        }
        let reverse = "1.2.0.192.in-addr.arpa";
        (QuestionType::Ptr, reverse, Answer::Records(records))
    }

    /// SAF-002, RFC 7208 §7.3: a refused address question of a `%{p}` name
    /// that could change the pick ends the evaluation, and the lookups made
    /// before stay under `spf.limit.check`.
    #[test]
    fn step_178_a_p_name_past_dns_question_count() {
        let record = "v=spf1 exists:%{p}.void.test -all";
        let answers = [
            (QuestionType::Txt, "void.test", txt_answer(record)),
            ptr_answer(&["n.void.test"]),
        ];
        let (result, trace) = refused_run(&answers, 2);
        assert_eq!(result.reason, refused_at_first_term());
        let step = r#""pos":[2,1,5,1],"kind":"fact","code":"spf.limit.check""#;
        assert!(trace.contains(step), "{trace}");
        let ptr = r#""pos":[2,1,5,1,1],"kind":"fact","code":"dns.ptr""#;
        assert!(trace.contains(ptr), "{trace}");
    }

    /// SAF-002, RFC 7208 §7.3: a refused address question of a `%{p}` name
    /// that can't change the pick, since `<domain>` itself validates, leaves
    /// the evaluation going.
    #[test]
    fn step_179_a_p_name_that_cant_change_the_pick() {
        let address = Record::A("192.0.2.1".parse().unwrap());
        let answers = [
            (
                QuestionType::Txt,
                "void.test",
                txt_answer("v=spf1 exists:%{p} -all"),
            ),
            ptr_answer(&["void.test", "x.void.test"]),
            (QuestionType::A, "void.test", Answer::Records(vec![address])),
        ];
        let (result, _) = refused_run(&answers, 3);
        assert_eq!(result.outcome, SpfOutcome::Pass);
    }

    /// SAF-002, RFC 7208 §6.1: a refused question of `%{p}` in a `redirect`
    /// target gives `permerror` that names the `redirect`.
    #[test]
    fn step_180_a_p_macro_in_a_redirect_past_dns_question_count() {
        let record = "v=spf1 redirect=%{p}.void.test";
        let answers = [(QuestionType::Txt, "void.test", txt_answer(record))];
        let (result, trace) = refused_run(&answers, 1);
        assert_eq!(result.reason, refused_at_first_term());
        let step = r#""pos":[2,1,5,1],"kind":"fact","code":"spf.limit.check""#;
        assert!(trace.contains(step), "{trace}");
        let whole = r#""outcome":"permerror","params":{"text":{"text":"redirect=%{p}.void.test""#;
        assert!(trace.contains(whole), "{trace}");
    }

    /// SAF-002, RFC 7208 §6.2: a refused question of `%{p}` in an explanation,
    /// in its target or in its fetched text, leaves the `fail` without one.
    #[test]
    fn step_181_a_p_macro_in_an_explanation_past_dns_question_count() {
        let record = "v=spf1 -all exp=%{p}.void.test";
        let answers = [(QuestionType::Txt, "void.test", txt_answer(record))];
        let (result, trace) = refused_run(&answers, 1);
        assert_eq!(
            (result.outcome, result.explanation),
            (SpfOutcome::Fail, None)
        );
        let step = r#""pos":[2,1,8],"kind":"fact","code":"spf.explanation","outcome":"unexplained","params":{"reason":"limit","limit":"dns_question_count"}"#;
        assert!(trace.contains(step), "{trace}");
        let answers = [
            (
                QuestionType::Txt,
                "void.test",
                txt_answer("v=spf1 -all exp=e.void.test"),
            ),
            (QuestionType::Txt, "e.void.test", txt_answer("from %{p}")),
        ];
        let (result, trace) = refused_run(&answers, 2);
        assert_eq!(
            (result.outcome, result.explanation),
            (SpfOutcome::Fail, None)
        );
        let step = r#""outcome":"unexplained","params":{"text":{"text":"from %{p}","from":["dns"]},"reason":"limit","limit":"dns_question_count"}"#;
        assert!(trace.contains(step), "{trace}");
    }

    /// A DMARC check with `spf` as its SPF source and no DKIM source, with
    /// the limit `dns_question_count` set to `count`, whose message
    /// `From: a@{domain}` has ended.
    fn dmarc_limited(spf: SpfSource, domain: &str, count: u32) -> Check {
        let time = VerificationTime::from_unix_seconds(0).unwrap();
        let mut options = CheckOptions::new(vec![Kind::Dmarc], time);
        options.trace_level = Level::Full;
        options.limits.dns_question_count = count;
        options.dmarc_spf = spf;
        options.dmarc_dkim = DkimSource::Absent;
        ended(options, &format!("From: a@{domain}\r\n\r\n"))
    }

    /// SAF-002: a question of DMARC's tree walk past `dns_question_count`
    /// gives `permerror` with the reason `limit`, and no `dmarc.query` step
    /// for it.
    #[test]
    fn step_150_a_dmarc_question_past_dns_question_count() {
        let mut check = dmarc_limited(SpfSource::Absent, "mail.void.test", 1);
        answer_all(&mut check, &[]);
        let dmarc = check.take_results().unwrap().dmarc.unwrap();
        assert_eq!(dmarc.outcome, DmarcOutcome::Permerror);
        assert_eq!(dmarc.reason, DmarcReason::Limit(Limit::DnsQuestionCount));
        let trace = read_all(&mut check);
        let result = r#""reason":"limit","limit":"dns_question_count""#;
        assert!(trace.contains(result), "{trace}");
        let discovery = r#""pos":[5,2,1],"kind":"fact","code":"dmarc.discovery","outcome":"limit","params":{"limit":"dns_question_count"}"#;
        assert!(trace.contains(discovery), "{trace}");
        let query = r#""pos":[5,2,1,2],"kind":"fact","code":"dmarc.query""#;
        assert!(trace.contains(query), "{trace}");
        assert!(!trace.contains(r#""pos":[5,2,1,3]"#), "{trace}");
    }

    /// SAF-002: a DKIM key question past `dns_question_count` gives PERMFAIL
    /// with the reason that names the limit, and no `dns.txt` step for it.
    #[test]
    fn step_182_a_key_question_past_dns_question_count() {
        let kinds = vec![Kind::SpfMailFrom, Kind::Dkim];
        let mut check = checking_limited(kinds, ("<x@void.test>", "mail.void.test"), 1);
        let tags =
            "v=1; a=rsa-sha256; c=simple/simple; d=void.test; s=sel; h=from; bh=YWJj; b=YWJj";
        let message = format!("From: a@void.test\r\nDKIM-Signature: {tags}\r\n\r\nHi.\r\n");
        check.whole_message(message.as_bytes()).unwrap();
        answer_all(&mut check, &[]);
        let dkim = check.take_results().unwrap().dkim.unwrap();
        let signature = &dkim.signatures[0];
        assert_eq!(signature.outcome, crate::DkimOutcome::Permfail);
        let reason = crate::DkimReason::Limit(Limit::DnsQuestionCount);
        assert_eq!(signature.reason, reason);
        let trace = read_all(&mut check);
        let key =
            r#""code":"dkim.key","outcome":"permfail","params":{"limit":"dns_question_count"}"#;
        assert!(trace.contains(key), "{trace}");
        for event in trace.lines() {
            let name = r#""name":{"text":"sel._domainkey.void.test""#;
            assert!(!event.contains(name), "{event}");
        }
    }

    /// SAF-002, REC-032: a refused A question at the author domain, which the
    /// policy needs, gives `permerror` with the reason `limit`.
    #[test]
    fn step_183_an_existence_question_past_dns_question_count() {
        let mut check = dmarc_limited(SpfSource::Absent, "mail.void.test", 3);
        let record = "v=DMARC1; p=reject; np=reject";
        answer_all(&mut check, &[("_dmarc.void.test", record)]);
        let dmarc = check.take_results().unwrap().dmarc.unwrap();
        assert_eq!(dmarc.outcome, DmarcOutcome::Permerror);
        assert_eq!(dmarc.reason, DmarcReason::Limit(Limit::DnsQuestionCount));
        let trace = read_all(&mut check);
        let policy =
            r#""code":"dmarc.policy","outcome":"limit","params":{"limit":"dns_question_count"}"#;
        assert!(trace.contains(policy), "{trace}");
        for event in trace.lines() {
            let asked = event.contains(r#""code":"dns.a""#);
            assert!(!asked, "{event}");
        }
    }

    /// SAF-002, DMC-012: a refused question of a walk for an organizational
    /// domain that relaxed alignment needs gives `permerror` with the reason
    /// `limit`.
    #[test]
    fn step_184_an_alignment_question_past_dns_question_count() {
        let from = Parties {
            caller: true,
            dns: false,
            sender: true,
        };
        let earlier = SpfResult {
            identity: SpfIdentity::MailFrom,
            domain: Domain::new(b"mail.void.test", "mail.void.test", from).unwrap(),
            outcome: SpfOutcome::Pass,
            reason: SpfReason::Default,
            explanation: None,
            position: Position { path: vec![2] },
        };
        let mut check = dmarc_limited(SpfSource::Earlier(earlier), "void.test", 1);
        answer_all(&mut check, &[("_dmarc.void.test", "v=DMARC1; p=reject")]);
        let dmarc = check.take_results().unwrap().dmarc.unwrap();
        assert_eq!(dmarc.outcome, DmarcOutcome::Permerror);
        assert_eq!(dmarc.reason, DmarcReason::Limit(Limit::DnsQuestionCount));
        let trace = read_all(&mut check);
        let org = r#""code":"dmarc.org_domain","outcome":"unknown","params":{"domain":{"text":"void.test","from":["sender"]},"limit":"dns_question_count"}"#;
        assert!(trace.contains(org), "{trace}");
    }

    /// SAF-002, ADR 0076: a refused A question at the author domain that the
    /// result doesn't rest on, since an identifier aligned and passed, leaves
    /// `pass`, and the policy names the limit.
    #[test]
    fn step_185_a_refused_question_the_result_doesnt_rest_on() {
        let from = Parties {
            caller: true,
            dns: false,
            sender: true,
        };
        let earlier = SpfResult {
            identity: SpfIdentity::MailFrom,
            domain: Domain::new(b"void.test", "void.test", from).unwrap(),
            outcome: SpfOutcome::Pass,
            reason: SpfReason::Default,
            explanation: None,
            position: Position { path: vec![2] },
        };
        let mut check = dmarc_limited(SpfSource::Earlier(earlier), "mail.void.test", 3);
        let record = "v=DMARC1; p=reject; np=reject";
        answer_all(&mut check, &[("_dmarc.void.test", record)]);
        let dmarc = check.take_results().unwrap().dmarc.unwrap();
        assert_eq!(dmarc.outcome, DmarcOutcome::Pass);
        let trace = read_all(&mut check);
        let policy = r#""code":"dmarc.policy","outcome":"undetermined","params":{"limit":"dns_question_count"}"#;
        assert!(trace.contains(policy), "{trace}");
    }

    /// REC-032, DNS-007, TRC-004, RFC 9989 §3.2.13: a DMARC check whose policy
    /// asks whether the author domain exists finishes, at the full level, once
    /// the check has handed the A answer back to DMARC, whose `dns.a` step
    /// shows it and goes out before `dmarc.result` (ADR 0101). The off level
    /// gives the same result.
    #[test]
    fn run_027_dmarc_shows_the_existence_answer_that_the_check_hands_over() {
        let address = Record::A("192.0.2.1".parse().unwrap());
        let record = txt_answer("v=DMARC1; p=reject; np=reject");
        let answers = [
            (QuestionType::Txt, "_dmarc.void.test", record),
            (
                QuestionType::A,
                "mail.void.test",
                Answer::Records(vec![address]),
            ),
        ];
        let mut results = Vec::new();
        let mut traces = Vec::new();
        for level in [Level::Full, Level::Off] {
            let time = VerificationTime::from_unix_seconds(0).unwrap();
            let mut options = CheckOptions::new(vec![Kind::Dmarc], time);
            options.trace_level = level;
            options.dmarc_spf = SpfSource::Absent;
            options.dmarc_dkim = DkimSource::Absent;
            let mut check = ended(options, "From: a@mail.void.test\r\n\r\n");
            answer_typed(&mut check, &answers);
            results.push(check.take_results().unwrap().dmarc.unwrap());
            traces.push(read_all(&mut check));
        }
        assert_eq!(results[0].outcome, DmarcOutcome::Fail);
        assert_eq!(results[0], results[1]);
        let existence = r#""pos":[5,2,4,1],"kind":"fact","code":"dns.a","outcome":"records","params":{"name":{"text":"mail.void.test","from":["sender"]},"records":["192.0.2.1"]}"#;
        let mut places = (None, None);
        for (place, event) in traces[0].lines().enumerate() {
            if event.contains(existence) {
                places.0 = Some(place);
            }
            if event.contains(r#""pos":[5,2],"#) {
                places.1 = Some(place);
            }
        }
        let (Some(asked), Some(result)) = places else {
            panic!("{}", traces[0]);
        };
        assert!(asked < result, "{}", traces[0]);
        assert!(traces[1].is_empty());
    }

    /// TRC-004, TRC-008, DNS-007, RFC 9989 §4.10.1, ADR 0101: the steps of the tree walk show
    /// the TXT answers that the check hands over to DMARC once it has its result, each name's
    /// steps before `dmarc.discovery` and that before `dmarc.result` (RUN-028).
    #[test]
    fn run_028_dmarc_shows_the_txt_answers_that_the_check_hands_over() {
        let record = txt_answer("v=DMARC1; p=reject");
        let answers = [(QuestionType::Txt, "_dmarc.void.test", record)];
        let runs = [
            (Level::Full, answers.as_slice()),
            (Level::Off, answers.as_slice()),
            (Level::Full, &[][..]),
        ];
        let mut results = Vec::new();
        let mut traces = Vec::new();
        for (level, given) in runs {
            let time = VerificationTime::from_unix_seconds(0).unwrap();
            let mut options = CheckOptions::new(vec![Kind::Dmarc], time);
            options.trace_level = level;
            options.dmarc_spf = SpfSource::Absent;
            options.dmarc_dkim = DkimSource::Absent;
            let mut check = ended(options, "From: a@mail.void.test\r\n\r\n");
            answer_typed(&mut check, given);
            results.push(check.take_results().unwrap().dmarc.unwrap());
            traces.push(read_all(&mut check));
        }
        assert_eq!(results[0].outcome, DmarcOutcome::Fail);
        assert_eq!(results[0], results[1]);
        assert!(traces[1].is_empty());
        assert_eq!(results[2].outcome, DmarcOutcome::None);
        assert_eq!(results[2].reason, DmarcReason::NoRecord);
        let shown = r#""pos":[5,2,1,3,1],"kind":"fact","code":"dns.txt","outcome":"records","params":{"name":{"text":"_dmarc.void.test","from":["sender"]},"records":[[{"text":"v=DMARC1; p=reject","from":["dns"]}]]}"#;
        assert!(traces[0].contains(shown), "{}", traces[0]);
        let order = [
            r#""pos":[5,2,1,2,1],"#,
            r#""pos":[5,2,1,2],"#,
            r#""pos":[5,2,1,3,1],"#,
            r#""pos":[5,2,1,3],"#,
            r#""pos":[5,2,1,4,1],"#,
            r#""pos":[5,2,1,4],"#,
            r#""pos":[5,2,1],"#,
            r#""pos":[5,2],"#,
        ];
        assert_order(&traces[0], &order);
        assert_order(&traces[2], &order);
    }

    /// TRC-004, TRC-008, DNS-007, DMC-010, RFC 7489 §6.6.3, ADR 0101: in RFC 7489 mode, the
    /// steps of discovery show the TXT answers that the check hands over to DMARC once it has
    /// its result, the suffix step and each name's steps before `dmarc.discovery` and that
    /// before `dmarc.result` (RUN-029).
    #[test]
    fn run_029_dmarc_in_rfc_7489_mode_shows_the_txt_answers_handed_over() {
        let records = [("_dmarc.void.test", "v=DMARC1; p=reject")];
        let mut results = Vec::new();
        let mut traces = Vec::new();
        for level in [Level::Full, Level::Off] {
            let mut options = rfc_7489_options();
            options.trace_level = level;
            let mut check = ended(options, "From: a@mail.void.test\r\n\r\n");
            let suffixes = answer_dns(&mut check, &records);
            assert_eq!(suffixes[0].domain, b"mail.void.test");
            check.answer_suffix(suffixes[0].id, suffix(1)).unwrap();
            assert!(answer_dns(&mut check, &records).is_empty());
            results.push(check.take_results().unwrap().dmarc.unwrap());
            traces.push(read_all(&mut check));
        }
        assert_eq!(results[0].outcome, DmarcOutcome::Fail);
        assert_eq!(results[0], results[1]);
        assert!(traces[1].is_empty());
        let organizational = r#""organizational":{"text":"void.test","from":["sender"]}"#;
        let shown = r#""pos":[5,2,1,3,1],"kind":"fact","code":"dns.txt","outcome":"records","params":{"name":{"text":"_dmarc.void.test","from":["sender"]},"records":[[{"text":"v=DMARC1; p=reject","from":["dns"]}]]}"#;
        for text in [organizational, shown] {
            assert!(traces[0].contains(text), "{}", traces[0]);
        }
        let cite = r#""cite":["RFC 7489 §6.6.3"]"#;
        for position in [r#""pos":[5,2,1,3],"#, r#""pos":[5,2,1],"#] {
            let place = line_of(&traces[0], position);
            let event = traces[0].lines().nth(place).unwrap();
            assert!(event.contains(cite), "{event}");
        }
        let order = [
            r#""pos":[5,2,1,1],"#,
            r#""pos":[5,2,1,2,1],"#,
            r#""pos":[5,2,1,2],"#,
            r#""pos":[5,2,1,3,1],"#,
            r#""pos":[5,2,1,3],"#,
            r#""pos":[5,2,1],"#,
            r#""pos":[5,2],"#,
        ];
        assert_order(&traces[0], &order);
    }

    /// TRC-004, TRC-008, DNS-007, DMC-005, RFC 9989 §4.10.2, ADR 0101: the steps of the tree
    /// walks that find the organizational domains for relaxed alignment show the TXT answers
    /// that the check hands over to DMARC once it has its result, each name's steps before
    /// their `dmarc.org_domain`, that before `dmarc.alignment`, and that before `dmarc.result`
    /// (RUN-030).
    #[test]
    fn run_030_dmarc_alignment_shows_the_txt_answers_handed_over() {
        let record = txt_answer("v=DMARC1; p=reject");
        let answers = [(QuestionType::Txt, "_dmarc.void.test", record)];
        let mut results = Vec::new();
        let mut traces = Vec::new();
        for level in [Level::Full, Level::Off] {
            let time = VerificationTime::from_unix_seconds(0).unwrap();
            let mut options = CheckOptions::new(vec![Kind::Dmarc], time);
            options.trace_level = level;
            options.dmarc_spf = SpfSource::Earlier(earlier_spf_pass());
            options.dmarc_dkim = DkimSource::Absent;
            let mut check = ended(options, "From: a@mail.void.test\r\n\r\n");
            answer_typed(&mut check, &answers);
            results.push(check.take_results().unwrap().dmarc.unwrap());
            traces.push(read_all(&mut check));
        }
        assert_eq!(results[0].outcome, DmarcOutcome::Pass);
        let identifier = Position { path: vec![2] };
        assert_eq!(results[0].reason, DmarcReason::AlignedPass { identifier });
        assert_eq!(results[0], results[1]);
        assert!(traces[1].is_empty());
        let shown = r#""kind":"fact","code":"dns.txt","outcome":"records","params":{"name":{"text":"_dmarc.void.test","from":["sender"]},"records":[[{"text":"v=DMARC1; p=reject","from":["dns"]}]]}"#;
        for position in ["5,2,3,1,3,1", "5,2,3,2,1,2,1"] {
            let event = format!(r#""pos":[{position}],{shown}"#);
            assert!(traces[0].contains(&event), "{}", traces[0]);
        }
        let author = [
            r#""pos":[5,2,3,1,2,1],"#,
            r#""pos":[5,2,3,1,2],"#,
            r#""pos":[5,2,3,1,3,1],"#,
            r#""pos":[5,2,3,1,3],"#,
            r#""pos":[5,2,3,1,4,1],"#,
            r#""pos":[5,2,3,1,4],"#,
            r#""pos":[5,2,3,1],"#,
            r#""pos":[5,2,3],"#,
            r#""pos":[5,2],"#,
        ];
        assert_order(&traces[0], &author);
        let identifier = [
            r#""pos":[5,2,3,2,1,2,1],"#,
            r#""pos":[5,2,3,2,1,2],"#,
            r#""pos":[5,2,3,2,1,3,1],"#,
            r#""pos":[5,2,3,2,1,3],"#,
            r#""pos":[5,2,3,2,1],"#,
            r#""pos":[5,2,3,2],"#,
            r#""pos":[5,2,3],"#,
        ];
        assert_order(&traces[0], &identifier);
    }

    /// TRC-004, DNS-007, REC-017, RFC 7208 §5.4, ADR 0101: the address step of an `mx`
    /// exchange shows the answer that the check hands back to SPF once the term decides, after
    /// the MX step and before the term's step (RUN-031).
    #[test]
    fn run_031_spf_shows_the_exchange_answer_handed_over() {
        let mx = Record::Mx {
            preference: 10,
            exchange: b"e.void.test".to_vec(),
        };
        let address = Answer::Records(vec![Record::A("192.0.2.1".parse().unwrap())]);
        let answers = [
            (QuestionType::Txt, "void.test", txt_answer("v=spf1 mx -all")),
            (QuestionType::Mx, "void.test", Answer::Records(vec![mx])),
            (QuestionType::A, "e.void.test", address),
        ];
        let traces = assert_spf_pass_at_both_levels(&answers, 5);
        let shown = r#""pos":[2,1,5,3],"kind":"fact","code":"dns.a","outcome":"records","params":{"name":{"text":"e.void.test","from":["dns"]},"records":["192.0.2.1"]}"#;
        assert!(traces[0].contains(shown), "{}", traces[0]);
        let order = [
            r#""pos":[2,1,5,2],"#,
            r#""pos":[2,1,5,3],"#,
            r#""pos":[2,1,5],"#,
            r#""pos":[2],"#,
        ];
        assert_order(&traces[0], &order);
    }

    /// TRC-004, DNS-007, RFC 7208 §5.3, §5.4, ADR 0101: once the check hands the address
    /// answers back to SPF for an `mx` term that missed, SPF goes on to the next term, and the
    /// check asks its question (RUN-032).
    #[test]
    fn run_032_spf_goes_on_after_the_exchange_answers_handed_over() {
        let mx = Record::Mx {
            preference: 10,
            exchange: b"e.void.test".to_vec(),
        };
        let exchange = Answer::Records(vec![Record::A("192.0.2.9".parse().unwrap())]);
        let client = Answer::Records(vec![Record::A("192.0.2.1".parse().unwrap())]);
        let record = txt_answer("v=spf1 mx a:a.void.test -all");
        let answers = [
            (QuestionType::Txt, "void.test", record),
            (QuestionType::Mx, "void.test", Answer::Records(vec![mx])),
            (QuestionType::A, "e.void.test", exchange),
            (QuestionType::A, "a.void.test", client),
        ];
        let traces = assert_spf_pass_at_both_levels(&answers, 6);
        let shown = r#""pos":[2,1,5,3],"kind":"fact","code":"dns.a","outcome":"records","params":{"name":{"text":"e.void.test","from":["dns"]},"records":["192.0.2.9"]}"#;
        assert!(traces[0].contains(shown), "{}", traces[0]);
        let order = [
            r#""pos":[2,1,5,3],"#,
            r#""pos":[2,1,5],"#,
            r#""pos":[2,1,6],"#,
            r#""pos":[2],"#,
        ];
        assert_order(&traces[0], &order);
    }

    /// TRC-004, DNS-007, REC-014, RFC 7208 §7.3, ADR 0101: the address step of a name of
    /// `%{p}` shows the answer that the check hands back to SPF once every name has its answer,
    /// after the PTR step and before the term's `spf.target` step (RUN-033).
    #[test]
    fn run_033_spf_shows_the_p_answer_handed_over() {
        let ptr = Answer::Records(vec![Record::Ptr(b"e.void.test".to_vec())]);
        let address = Answer::Records(vec![Record::A("192.0.2.1".parse().unwrap())]);
        let exists = Answer::Records(vec![Record::A("127.0.0.2".parse().unwrap())]);
        let record = txt_answer("v=spf1 exists:%{p}.void.test -all");
        let answers = [
            (QuestionType::Txt, "void.test", record),
            (QuestionType::Ptr, "1.2.0.192.in-addr.arpa", ptr),
            (QuestionType::A, "e.void.test", address),
            (QuestionType::A, "e.void.test.void.test", exists),
        ];
        let traces = assert_spf_pass_at_both_levels(&answers, 5);
        let shown = r#""pos":[2,1,5,1,2],"kind":"fact","code":"dns.a","outcome":"records","params":{"name":{"text":"e.void.test","from":["dns"]},"records":["192.0.2.1"]}"#;
        assert!(traces[0].contains(shown), "{}", traces[0]);
        let order = [
            r#""pos":[2,1,5,1,1],"#,
            r#""pos":[2,1,5,1,2],"#,
            r#""pos":[2,1,5,1],"#,
            r#""pos":[2,1,5],"#,
        ];
        assert_order(&traces[0], &order);
    }

    /// SAF-002, DNS-007, RFC 7208 §7.3, ADR 0101: when the check refuses the address question
    /// of a `%{p}` name and answers a later one from its table, the later name's step shows its
    /// own answer (RUN-034).
    #[test]
    fn run_034_spf_shows_a_p_answer_after_a_refused_name() {
        let address = Answer::Records(vec![Record::A("192.0.2.9".parse().unwrap())]);
        let record = "v=spf1 a:n2.void.test exists:%{p}.void.test -all";
        let answers = [
            (QuestionType::Txt, "void.test", txt_answer(record)),
            (QuestionType::A, "n2.void.test", address),
            ptr_answer(&["n1.void.test", "n2.void.test"]),
        ];
        let (result, trace) = refused_run(&answers, 3);
        let limit = Limit::DnsQuestionCount;
        let term = Some(Position {
            path: vec![2, 1, 6],
        });
        assert_eq!(result.reason, SpfReason::CheckLimit { limit, term });
        let shown = r#""pos":[2,1,6,1,3],"kind":"fact","code":"dns.a","outcome":"records","params":{"name":{"text":"n2.void.test","from":["dns"]},"records":["192.0.2.9"]}"#;
        assert!(trace.contains(shown), "{trace}");
        for event in trace.lines() {
            let asked = event.contains(r#""code":"dns.a""#) && event.contains("n1.void.test");
            assert!(!asked, "{event}");
        }
    }

    /// Runs the SPF MAIL FROM check of `<x@void.test>` from 192.0.2.1 at the full and the off
    /// level with `answers`, asserts that both pass, matched by the term at `[2,1,term]`, and
    /// that the off level gives no trace, and gives both traces.
    fn assert_spf_pass_at_both_levels(
        answers: &[(QuestionType, &str, Answer)],
        term: u64,
    ) -> Vec<String> {
        let mut results = Vec::new();
        let mut traces = Vec::new();
        for level in [Level::Full, Level::Off] {
            let time = VerificationTime::from_unix_seconds(0).unwrap();
            let mut options = CheckOptions::new(vec![Kind::SpfMailFrom], time);
            options.trace_level = level;
            let mut check = with_envelope(options, ("<x@void.test>", "mail.void.test"));
            answer_typed(&mut check, answers);
            results.push(mail_from_result(&mut check));
            traces.push(read_all(&mut check));
        }
        assert_eq!(results[0].outcome, SpfOutcome::Pass);
        let term = Position {
            path: vec![2, 1, term],
        };
        assert_eq!(results[0].reason, SpfReason::Matched { term });
        assert_eq!(results[0], results[1]);
        assert!(traces[1].is_empty());
        traces
    }

    /// Asserts that the lines of `trace` that hold each of `texts` come in that order.
    fn assert_order(trace: &str, texts: &[&str]) {
        let mut last = None;
        for text in texts {
            let place = line_of(trace, text);
            assert!(last < Some(place), "{text}: {trace}");
            last = Some(place);
        }
    }

    /// The place of the line of `trace` that holds `text`, counted from 0.
    fn line_of(trace: &str, text: &str) -> usize {
        for (place, event) in trace.lines().enumerate() {
            if event.contains(text) {
                return place;
            }
        }
        panic!("{text}: {trace}");
    }

    /// The tags of a DKIM-Signature with `c=` set to `canon` and the
    /// `extra` tags, whose `bh=` matches no body.
    fn signature(canon: &str, extra: &str) -> String {
        format!("v=1; a=rsa-sha256; c={canon};{extra} d=void.test; s=sel; h=from; bh=YWJj; b=YWJj")
    }

    /// TRC-004, RFC 6376 §6.1.3: the message of STEP-001, whose one DKIM
    /// signature fails because its body hash doesn't match `bh=`, verified at
    /// the off level, gives the same result as at the full level, and no
    /// trace (STEP-003).
    #[test]
    fn step_003_the_off_level_gives_the_same_result_and_no_trace() {
        // RFC 8463 Appendix A.3 with its Ed25519 signature alone and a
        // changed body, as STEP-001 has it.
        let header = crate::dkim::header_hash::tests::RFC_8463;
        let (ed25519, rest) = header
            .split_once("DKIM-Signature: v=1; a=rsa-sha256")
            .unwrap();
        let (_, fields) = rest.split_once("From: ").unwrap();
        let body = RFC_8463_BODY.replace("Joe.", "Jim.");
        let message = format!("{ed25519}From: {fields}\r\n{body}");
        let key = "v=DKIM1; k=ed25519; p=11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo=";
        let mut runs = Vec::new();
        for level in [Level::Full, Level::Off] {
            let time = VerificationTime::from_unix_seconds(1_700_000_000).unwrap();
            let mut options = CheckOptions::new(vec![Kind::Dkim], time);
            options.trace_level = level;
            let mut check = Check::new(options).unwrap();
            check.envelope(Envelope::default()).unwrap();
            check.whole_message(message.as_bytes()).unwrap();
            answer_all(
                &mut check,
                &[("brisbane._domainkey.football.example.com", key)],
            );
            let results = check.take_results().unwrap();
            runs.push((results, read_all(&mut check)));
        }
        let [(full, full_trace), (off, off_trace)] = runs.as_slice() else {
            panic!("two runs");
        };
        assert_eq!(full, off);
        let signatures = &full.dkim.as_ref().unwrap().signatures;
        assert_eq!(signatures[0].outcome, crate::DkimOutcome::Permfail);
        assert!(full_trace.contains(r#""code":"dkim.body_hash","outcome":"mismatch""#));
        assert!(off_trace.is_empty(), "{off_trace}");
    }

    /// The trace of a DKIM check of `header`, `body` and the key `key`, with
    /// the body passed in chunks of `size` bytes, or in one chunk. Each chunk
    /// sits in one buffer, which the test overwrites as soon as the call
    /// that passed it returns.
    fn body_trace(header: &str, body: &str, key: &str, size: Option<usize>) -> String {
        let mut check = dkim_at(0);
        check.header_section(header.as_bytes()).unwrap();
        match size {
            None => check.body_chunk(body.as_bytes()).unwrap(),
            Some(size) => {
                let mut buffer = Vec::with_capacity(size);
                for part in body.as_bytes().chunks(size) {
                    buffer.clear();
                    buffer.extend_from_slice(part);
                    check.body_chunk(&buffer).unwrap();
                    buffer.fill(0xff);
                }
            }
        }
        check.end_of_message().unwrap();
        answer_all(&mut check, &[("sel._domainkey.void.test", key)]);
        check.take_results().unwrap();
        read_all(&mut check)
    }

    /// STR-010, STR-007, STR-001, RFC 6376 §3.4.3, §3.4.4 and §3.5: the body
    /// passed once, in chunks of 7 bytes whose buffer is overwritten after
    /// each call, gives each signature the body hash that its mode and `l=`
    /// give for the whole body in one chunk (RUN-018).
    #[test]
    fn run_018_each_chunk_is_read_once_during_its_call() {
        let mut header = String::from("From: a@void.test\r\n");
        let tags = [
            signature("simple/simple", ""),
            signature("relaxed/relaxed", ""),
            signature("relaxed/relaxed", " l=10;"),
        ];
        for each in tags {
            header.push_str(&format!("DKIM-Signature: {each}\r\n"));
        }
        let mut body = String::new();
        for line in 0..100 {
            body.push_str(&format!("Line  {line}\t of the body \r\n"));
        }
        let key = crate::dkim::lookup_steps::tests::rsa_record(0xc0);
        let whole = body_trace(&header, &body, &key, None);
        assert_eq!(body_trace(&header, &body, &key, Some(7)), whole);
        assert_eq!(whole.matches(r#""code":"dkim.body_hash""#).count(), 3);
    }

    /// STR-012, RFC 6376 §3.7: for a signature with `c=relaxed/relaxed` and
    /// `l=5`, the canonicalizer streams the bytes that the check hashes, so
    /// their SHA-256 hash is the computed body hash in the trace (CAN-304).
    #[test]
    fn can_304_the_canonicalizer_streams_what_the_check_hashes() {
        let tags = signature("relaxed/relaxed", " l=5;");
        let header = format!("From: a@void.test\r\nDKIM-Signature: {tags}\r\n");
        let body = " C \r\nD \t E\r\n\r\n\r\n";
        let key = crate::dkim::lookup_steps::tests::rsa_record(0xc0);
        let trace = body_trace(&header, body, &key, None);
        let mode = CanonicalizerMode::Relaxed;
        let limits = Limits::default();
        let mut canonicalizer = Canonicalizer::new(mode, Some(5), None, &limits).unwrap();
        let mut output = [0_u8; 64];
        let progress = canonicalizer
            .canonicalize(body.as_bytes(), &mut output)
            .unwrap();
        assert_eq!(progress.read, body.len());
        let mut state = HashState::new(HashAlgorithm::Sha256);
        state.update(&output[..progress.written]);
        let finish = canonicalizer.finish(&mut output).unwrap();
        assert!(finish.complete);
        state.update(&output[..finish.written]);
        let mut computed = Vec::new();
        crate::base64::encode(state.finish().as_bytes(), &mut computed);
        let computed = String::from_utf8(computed).unwrap();
        let parameter = format!(r#""computed":"{computed}""#);
        assert!(trace.contains(&parameter), "{trace}");
    }

    /// A DKIM2 check at the time of the DKIM2 test fields, at the full trace
    /// level, that has taken MAIL FROM `<>` and RCPT TO `rcpt_to`, the header
    /// section `header` and the end of the message.
    #[cfg(feature = "unstable-dkim2")]
    fn dkim2_ended(rcpt_to: &str, header: &str) -> Check {
        let count = Limits::default().dns_question_count;
        let mut check = dkim2_header(rcpt_to, header, count);
        check.end_of_message().unwrap();
        check
    }

    /// A DKIM2 check as `dkim2_ended` makes it, with the limit
    /// `dns_question_count` set to `count`, whose header section has ended.
    #[cfg(feature = "unstable-dkim2")]
    fn dkim2_header(rcpt_to: &str, header: &str, count: u32) -> Check {
        dkim2_started(dkim2_options(count), rcpt_to, header)
    }

    /// The options of a DKIM2 check at the time of the DKIM2 test fields, at
    /// the full trace level, with the limit `dns_question_count` set to
    /// `count`.
    #[cfg(feature = "unstable-dkim2")]
    fn dkim2_options(count: u32) -> CheckOptions {
        let time = VerificationTime::from_unix_seconds(1_700_000_000).unwrap();
        let mut options = CheckOptions::new(vec![Kind::Dkim2], time);
        options.trace_level = Level::Full;
        options.limits.dns_question_count = count;
        options
    }

    /// A check with `options` that has taken MAIL FROM `<>` and RCPT TO
    /// `rcpt_to` and the header section `header`, which has ended.
    #[cfg(feature = "unstable-dkim2")]
    fn dkim2_started(options: CheckOptions, rcpt_to: &str, header: &str) -> Check {
        let mut check = Check::new(options).unwrap();
        let envelope = Envelope {
            mail_from: Some(b"<>".to_vec()),
            rcpt_to: vec![rcpt_to.as_bytes().to_vec()],
            ..Envelope::default()
        };
        check.envelope(envelope).unwrap();
        check.header_section(header.as_bytes()).unwrap();
        check
    }

    /// The one request that `check` has, which must be the TXT question at
    /// `name`.
    #[cfg(feature = "unstable-dkim2")]
    fn only_question(check: &mut Check, name: &str) -> Question {
        let requests = check.take_requests();
        let [Request::Question(question)] = requests.as_slice() else {
            panic!("one question: {requests:?}");
        };
        assert_eq!(question.record_type, QuestionType::Txt);
        assert_eq!(question.name, name.as_bytes());
        question.clone()
    }

    /// RUN-022, CHK-002, DK2-013, draft-12 §14.2: a DKIM2 check of a header
    /// section with no DKIM2 field finishes with `none`, and its trace holds
    /// the step of the header section, which DKIM2 reads.
    #[cfg(feature = "unstable-dkim2")]
    #[test]
    fn run_022_a_dkim2_check_without_dkim2_fields() {
        let mut check = dkim2_ended("<b@void.test>", "From: a@void.test\r\n");
        assert!(check.take_requests().is_empty());
        let dkim2 = check.take_results().unwrap().dkim2.unwrap();
        assert_eq!(dkim2.state, Dkim2State::None);
        assert_eq!(dkim2.reason, Dkim2Reason::NoFields);
        let trace = read_all(&mut check);
        for event in [
            r#""pos":[8],"kind":"fact","code":"header.section""#,
            r#""pos":[4],"kind":"fact","code":"dkim2.verify""#,
        ] {
            assert!(trace.contains(event), "{trace}");
        }
    }

    /// RUN-023, CHK-001, CHK-002, ADS-021, ADR 0101, draft-12 §14.4: the
    /// check parses RCPT TO when the envelope arrives, and the DKIM2
    /// evaluation compares it with the chain of custody when the header
    /// section ends. A chain that holds leaves the later checks to run.
    #[cfg(feature = "unstable-dkim2")]
    #[test]
    fn run_023_dkim2_compares_the_envelope_that_came_first() {
        let fields = [
            ("2", "void.test", custody::null()),
            ("1", "void.test", custody::null()),
        ];
        let header = custody::header(&fields);
        let mut held = dkim2_ended("<b@void.test>", &header);
        only_question(&mut held, "one._domainkey.void.test");
        let waiting = held.take_results();
        assert!(matches!(waiting, Err(CheckError::NotFinished(_))));
        let mut check = dkim2_ended("<c@void.test>", &header);
        assert!(check.take_requests().is_empty());
        let dkim2 = check.take_results().unwrap().dkim2.unwrap();
        assert_eq!(dkim2.state, Dkim2State::Fail);
        let step = Position {
            path: vec![4, 3, 1],
        };
        assert_eq!(dkim2.reason, Dkim2Reason::ChainOfCustody { step });
        let text = "FAIL: DKIM2-Signature i=2 RCPT TO <c@void.test> did not match";
        assert_eq!(dkim2.draft_text.as_deref(), Some(text));
    }

    /// RUN-024, CHK-001, CHK-002, DNS-007, DK2-013, draft-12 §14.1: a DKIM2
    /// check of a whole message passes whether the key answer comes before
    /// the end of the body or after it.
    #[cfg(feature = "unstable-dkim2")]
    #[test]
    fn run_024_a_dkim2_check_that_passes() {
        let raw = hashed(true);
        let count = Limits::default().dns_question_count;
        for answer_first in [true, false] {
            let mut check = dkim2_header("<b@void.test>", &raw, count);
            let question = only_question(&mut check, "one._domainkey.void.test");
            if answer_first {
                check.answer(question.id, record(ONE)).unwrap();
            }
            check.body_chunk(b"Hi\r\n").unwrap();
            check.end_of_message().unwrap();
            if !answer_first {
                check.answer(question.id, record(ONE)).unwrap();
            }
            assert!(check.take_requests().is_empty());
            let dkim2 = check.take_results().unwrap().dkim2.unwrap();
            assert_eq!(dkim2.state, Dkim2State::Pass, "{answer_first}");
            assert_eq!(dkim2.reason, Dkim2Reason::Verified);
            let trace = read_all(&mut check);
            let mut passed = false;
            for line in trace.lines() {
                let result = line.contains(r#""code":"dkim2.result","outcome":"pass""#);
                passed |= result && line.contains(r#""pos":[4,7],"#);
            }
            assert!(passed, "{trace}");
        }
    }

    /// RUN-025, CHK-002, DNS-007, SAF-002, ADR 0098, draft-12 §14.5: the
    /// check hands DKIM2 a key question that it refused, past
    /// `dns_question_count`, as a lookup that reached that limit.
    #[cfg(feature = "unstable-dkim2")]
    #[test]
    fn run_025_a_refused_dkim2_key_question() {
        let mut check = dkim2_header("<b@void.test>", &two_signatures(), 1);
        let question = only_question(&mut check, "one._domainkey.void.test");
        check.answer(question.id, record(ONE)).unwrap();
        check.end_of_message().unwrap();
        let dkim2 = check.take_results().unwrap().dkim2.unwrap();
        assert_eq!(dkim2.state, Dkim2State::Permerror);
        assert_eq!(dkim2.reason, Dkim2Reason::Limit(Limit::DnsQuestionCount));
        assert_eq!(dkim2.draft_text, None);
        let text = concat!(
            "PERMERROR: DKIM2-Signature i=2 public key two not fetched, past the verifier's ",
            "limit of 1 distinct DNS queries for the message"
        );
        assert_eq!(dkim2.text.as_deref(), Some(text));
    }

    /// RUN-026, CHK-001, DK2-013, ADR 0086, draft-12 §12.3, §14.4: a DKIM2
    /// check hands the evaluation the domains that its options name, so an
    /// `nd=` that names one awaits the verifying caller's signature, and one
    /// that names none breaks the chain of custody.
    #[cfg(feature = "unstable-dkim2")]
    #[test]
    fn run_026_a_dkim2_check_that_awaits_the_callers_signature() {
        let raw = hashed_next();
        let mut options = dkim2_options(Limits::default().dns_question_count);
        options.dkim2_next_domains = vec!["next.test".to_owned()];
        let mut check = dkim2_started(options, "<b@void.test>", &raw);
        let question = only_question(&mut check, "one._domainkey.void.test");
        check.answer(question.id, record(ONE)).unwrap();
        check.body_chunk(b"Hi\r\n").unwrap();
        check.end_of_message().unwrap();
        let dkim2 = check.take_results().unwrap().dkim2.unwrap();
        assert_eq!(dkim2.state, Dkim2State::Fail);
        let step = Position {
            path: vec![4, 3, 1],
        };
        let awaiting = Dkim2Reason::AwaitingSignature { step: step.clone() };
        assert_eq!(dkim2.reason, awaiting);
        assert_eq!(dkim2.draft_text, None);
        let text = "FAIL: DKIM2-Signature i=1 awaits the signature of next.test";
        assert_eq!(dkim2.text.as_deref(), Some(text));
        let mut check = dkim2_ended("<b@void.test>", &raw);
        assert!(check.take_requests().is_empty());
        let dkim2 = check.take_results().unwrap().dkim2.unwrap();
        assert_eq!(dkim2.state, Dkim2State::Fail);
        assert_eq!(dkim2.reason, Dkim2Reason::ChainOfCustody { step });
        let text = "FAIL: DKIM2-Signature i=1 unexpected nd= tag";
        assert_eq!(dkim2.draft_text.as_deref(), Some(text));
    }
}

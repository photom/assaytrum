//! The evaluations of a check, fixed when it is created
//! ([ADR 0063](https://github.com/photom/assaytrum/blob/main/docs/adr/0063-checks-and-signings-fix-their-evaluations-when-created-and-each-input-once-it-arrives.md)).

use super::{CheckOptions, Envelope, Kind};
use crate::address::envelope::{ReversePath, helo, reverse_path};
use crate::address::parts::{DomainName, Host};
use crate::dns::codes::Lookup;
use crate::spf::evaluation::{Identity, NoDomain, Source, Spf};
use crate::trace::recorder::Recorder;
use crate::{Data, Domain, Parties, QuestionType, SpfIdentity, SpfResult};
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
    /// The lookup form of the receiving host for SPF's `%{r}`, which
    /// `Check::new` worked out (VAL-215, REC-014).
    receiver: Option<Vec<u8>>,
}

impl Evaluations {
    /// The evaluations of `kinds`, each in its first state, with `receiver`,
    /// the lookup form of the receiving host.
    pub(super) fn new(kinds: &[Kind], receiver: Option<Vec<u8>>) -> Evaluations {
        let mut evaluations = Evaluations {
            spf_helo: None,
            spf_mail_from: None,
            receiver,
        };
        if kinds.contains(&Kind::SpfHelo) {
            evaluations.spf_helo = Some(Spf::Envelope);
        }
        if kinds.contains(&Kind::SpfMailFrom) {
            evaluations.spf_mail_from = Some(Spf::Envelope);
        }
        evaluations
    }

    /// Starts SPF for each identity from `envelope`, which `Check::envelope`
    /// checked: the SPF kinds have the parts they need (VAL-102 to VAL-104).
    pub(super) fn envelope(
        &mut self,
        envelope: &Envelope,
        options: &CheckOptions,
        recorder: &mut Recorder,
    ) {
        let Some(client) = envelope.client_ip else {
            return;
        };
        let name = envelope.helo.as_deref();
        if let (Some(spf), Some(name)) = (&mut self.spf_helo, name) {
            let domain = helo_domain(name, options);
            let sender = (POSTMASTER, domain);
            let context = (options, &self.receiver);
            let helo = identity(SpfIdentity::Helo, client, sender, name, context);
            spf.start(helo, recorder);
        }
        if let (Some(spf), Some(path)) = (&mut self.spf_mail_from, envelope.mail_from.as_deref()) {
            let mut helo_name: &[u8] = b"";
            if let Some(name) = name {
                helo_name = name;
            }
            let sender = mail_from_sender(path, helo_name, options);
            let context = (options, &self.receiver);
            let mail_from = identity(SpfIdentity::MailFrom, client, sender, helo_name, context);
            spf.start(mail_from, recorder);
        }
    }

    /// The questions that the evaluations wait for, by type and name.
    pub(super) fn questions(&self) -> Vec<(QuestionType, String)> {
        let mut questions = Vec::new();
        for spf in [&self.spf_helo, &self.spf_mail_from].into_iter().flatten() {
            for (record_type, name) in spf.questions() {
                questions.push((record_type, name.to_owned()));
            }
        }
        questions
    }

    /// Passes what the check took for the question of `record_type` at `name`
    /// to every evaluation. Only one that waits for it moves on.
    pub(super) fn answer(
        &mut self,
        record_type: QuestionType,
        name: &str,
        lookup: &Lookup<'_>,
        recorder: &mut Recorder,
    ) {
        for spf in [&mut self.spf_helo, &mut self.spf_mail_from]
            .into_iter()
            .flatten()
        {
            spf.answer(record_type, name, lookup, recorder);
        }
    }

    /// The SPF result for `identity`, once there is one.
    #[cfg_attr(not(test), expect(dead_code, reason = "the results come next"))]
    pub(super) fn spf_result(&self, identity: SpfIdentity) -> Option<&SpfResult> {
        let spf = match identity {
            SpfIdentity::Helo => &self.spf_helo,
            SpfIdentity::MailFrom => &self.spf_mail_from,
        };
        spf.as_ref()?.result()
    }
}

/// The SPF identity `kind` from the client, `<sender>` as its local part and
/// its `<domain>`, the HELO name for `%{h}`, and the receiving host for `%{r}`
/// (RFC 7208 §4.1, ADS-023, REC-014).
fn identity(
    kind: SpfIdentity,
    client: IpAddr,
    (local, domain): (&[u8], Result<Domain, (Domain, NoDomain)>),
    helo_name: &[u8],
    (options, receiver): (&CheckOptions, &Option<Vec<u8>>),
) -> Identity {
    Identity {
        kind,
        client,
        local: local.to_vec(),
        domain,
        helo: helo_name.to_vec(),
        receiver: receiver.clone(),
        time: options.time.unix_seconds(),
        void_limit: options.limits.spf_void_lookup_count,
    }
}

/// The local part and the `<domain>` of the MAIL FROM identity: from the
/// mailbox, or `postmaster` and the HELO name when MAIL FROM is `<>`
/// (RFC 7208 §2.4), or MAIL FROM as written when it doesn't parse (ADS-020).
fn mail_from_sender<'a>(
    path: &'a [u8],
    helo_name: &[u8],
    options: &CheckOptions,
) -> (&'a [u8], Result<Domain, (Domain, NoDomain)>) {
    match reverse_path(path, size(options.limits.address_size)) {
        Ok(ReversePath::Null) => (POSTMASTER, helo_domain(helo_name, options)),
        Ok(ReversePath::Mailbox(mailbox)) => {
            let local = part(path, &mailbox.local_part.written);
            (local, host_domain(path, &mailbox.host))
        }
        Err(error) => (
            b"",
            Err((written(path), NoDomain::Malformed(Source::MailFrom, error))),
        ),
    }
}

/// The `<domain>` that the HELO name gives (ADS-022).
fn helo_domain(name: &[u8], options: &CheckOptions) -> Result<Domain, (Domain, NoDomain)> {
    match helo(name, size(options.limits.helo_size)) {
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

/// A limit as a size.
fn size(limit: u32) -> usize {
    match usize::try_from(limit) {
        Ok(size) => size,
        Err(_) => usize::MAX,
    }
}

#[cfg(test)]
mod tests {
    use super::super::{Check, CheckOptions, Envelope, Kind, Request};
    use crate::{
        Answer, Level, Question, QuestionType, Record, SpfIdentity, SpfOutcome, VerificationTime,
    };

    /// A check of `kinds` at the full trace level that has taken an envelope
    /// from the client 192.0.2.1 with `mail_from` and `helo`.
    fn checking(kinds: Vec<Kind>, mail_from: &str, helo: &str) -> Check {
        let time = VerificationTime::from_unix_seconds(0).unwrap();
        let mut options = CheckOptions::new(kinds, time);
        options.trace_level = Level::Full;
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
    /// a TXT question, and otherwise "name not found".
    fn answer_for(question: &Question, records: &[(&str, &str)]) -> Answer {
        for (name, record) in records {
            if question.record_type == QuestionType::Txt && question.name == name.as_bytes() {
                let strings = vec![record.as_bytes().to_vec()];
                return Answer::Records(vec![Record::Txt(strings)]);
            }
        }
        Answer::NameNotFound
    }

    /// The outcome of SPF for `identity`, once it has one.
    fn outcome(check: &Check, identity: SpfIdentity) -> Option<SpfOutcome> {
        let result = check.evaluations.spf_result(identity)?;
        Some(result.outcome)
    }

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

    #[test]
    fn path_020_spf_checks_a_helo_domain_name() {
        let mut check = checking(vec![Kind::SpfHelo], "<a@void.test>", "mail.void.test");
        let asked = answer_all(&mut check, &[("mail.void.test", "v=spf1 -all")]);
        assert_eq!(asked[0].name, b"mail.void.test");
        let fail = Some(SpfOutcome::Fail);
        assert_eq!(outcome(&check, SpfIdentity::Helo), fail);
    }

    #[test]
    fn path_021_to_023_helo_names_that_give_none() {
        for helo in ["localhost", "[192.0.2.1]", "例え.test"] {
            let mut check = checking(vec![Kind::SpfHelo], "<a@void.test>", helo);
            assert!(check.take_requests().is_empty(), "{helo}");
            let none = Some(SpfOutcome::None);
            assert_eq!(outcome(&check, SpfIdentity::Helo), none, "{helo}");
        }
    }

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

    #[test]
    fn path_044_a_null_mail_from_with_a_literal_helo_name() {
        let mut check = checking(vec![Kind::SpfMailFrom], "<>", "[192.0.2.1]");
        assert!(check.take_requests().is_empty());
        let none = Some(SpfOutcome::None);
        assert_eq!(outcome(&check, SpfIdentity::MailFrom), none);
    }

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
}

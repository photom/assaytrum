//! A check whose DNS lookups the page makes, one response at a time (DEM-016, ADR 0130).

use assaytrum::{
    Answer, Check, DocumentLimits, Level, Question, QuestionId, QuestionType, Request,
};

use crate::dns_query::{query, url};
use crate::dns_response;
use crate::page::{CheckFailure, CheckInput, CheckReport, Lookup};

use super::{read_trace, set_up, start, steps};

/// A question that the page looks up.
struct Asked {
    question: Question,
    /// The ID that the check of the summary level has for the question.
    deciding: QuestionId,
}

/// The check behind [`page::LookupCheck`](crate::LookupCheck).
///
/// It runs once for each level of the trace. Both take the same calls, so they ask the same
/// questions in the same order (CHK-003).
pub(crate) struct LookupCheck {
    /// The URL of the DNS-over-HTTPS server.
    server: String,
    /// The check whose trace has the full level.
    all: Check,
    /// The check whose trace has the summary level.
    deciding: Check,
    /// Each question so far. The page knows a question by its place here.
    asked: Vec<Asked>,
}

impl LookupCheck {
    /// Starts a check of `message` that asks the server at `server`.
    pub(crate) fn new(
        message: &[u8],
        input: &CheckInput,
        server: String,
    ) -> Result<LookupCheck, CheckFailure> {
        let (envelope, mut options) = set_up(input)?;
        let deciding = start(message, &envelope, &options)?;
        options.trace_level = Level::Full;
        Ok(LookupCheck {
            server,
            all: start(message, &envelope, &options)?,
            deciding,
            asked: Vec::new(),
        })
    }

    /// The lookups that the check needs and that no call gave before.
    pub(crate) fn take_lookups(&mut self) -> Result<Vec<Lookup>, CheckFailure> {
        let mut lookups = Vec::new();
        // An answer that `ask` gives itself can lead to more questions.
        loop {
            let all = self.all.take_requests();
            if all.is_empty() {
                return Ok(lookups);
            }
            let deciding = self.deciding.take_requests();
            for (all, deciding) in all.into_iter().zip(deciding) {
                lookups.extend(self.ask(all, &deciding)?);
            }
        }
    }

    /// The lookup of a question, which each check has as a request of its own. A name that no DNS
    /// message holds gets its answer here. A check by RFC 9989 has no public suffix question.
    fn ask(&mut self, all: Request, deciding: &Request) -> Result<Option<Lookup>, CheckFailure> {
        let (Request::Question(question), Request::Question(Question { id: deciding, .. })) =
            (all, deciding)
        else {
            return Ok(None);
        };
        let number = self.asked.len();
        let message = query(question.record_type, &question.name);
        let mut lookup = Lookup {
            number,
            record_type: String::from(record_type(question.record_type)),
            name: String::from_utf8_lossy(&question.name).into_owned(),
            url: String::new(),
        };
        self.asked.push(Asked {
            question,
            deciding: *deciding,
        });
        let Some(message) = message else {
            self.fail(number, "no DNS message can hold the name")?;
            return Ok(None);
        };
        lookup.url = url(&self.server, &message);
        Ok(Some(lookup))
    }

    /// Takes the DNS message that came back for the lookup `number`.
    pub(crate) fn respond(&mut self, number: usize, message: &[u8]) -> Result<(), CheckFailure> {
        let question = &self.asked(number)?.question;
        let answer = dns_response::answer(question.record_type, &question.name, message);
        self.answer(number, answer)
    }

    /// Ends the lookup `number` without a response, for `reason`.
    pub(crate) fn fail(&mut self, number: usize, reason: &str) -> Result<(), CheckFailure> {
        self.answer(number, failure(reason))
    }

    /// The report, once each lookup has its answer.
    pub(crate) fn report(&mut self) -> Result<CheckReport, CheckFailure> {
        let results = self.all.take_results()?;
        let (mut all, mut deciding) = (Vec::new(), Vec::new());
        read_trace(&mut self.all, &mut all)?;
        read_trace(&mut self.deciding, &mut deciding)?;
        let limits = DocumentLimits::default();
        Ok(CheckReport::new(
            &results,
            steps(&deciding, &limits)?,
            steps(&all, &limits)?,
        ))
    }

    fn asked(&self, number: usize) -> Result<&Asked, CheckFailure> {
        match self.asked.get(number) {
            Some(asked) => Ok(asked),
            None => Err(CheckFailure::new(
                "demo.unknown_lookup",
                format!("demo.unknown_lookup: the check has no lookup {number}"),
            )),
        }
    }

    /// Hands the answer to the lookup `number` to both checks.
    fn answer(&mut self, number: usize, answer: Answer) -> Result<(), CheckFailure> {
        let asked = self.asked(number)?;
        let (all, deciding) = (asked.question.id, asked.deciding);
        self.all.answer(all, answer.clone())?;
        self.deciding.answer(deciding, answer)?;
        Ok(())
    }
}

/// A temporary failure for `reason` (DNS-009).
fn failure(reason: &str) -> Answer {
    Answer::TemporaryFailure(Some(reason.as_bytes().to_vec()))
}

/// The name of `record_type` (RFC 1035 §3.2.2, RFC 3596 §2.1).
fn record_type(record_type: QuestionType) -> &'static str {
    match record_type {
        QuestionType::A => "A",
        QuestionType::Aaaa => "AAAA",
        QuestionType::Mx => "MX",
        QuestionType::Ptr => "PTR",
        QuestionType::Txt => "TXT",
    }
}

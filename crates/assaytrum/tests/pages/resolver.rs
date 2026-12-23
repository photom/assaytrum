//! The code of the how-to guide "Answer DNS questions with your DNS client".

use std::io;
use std::time::{Duration, Instant};

use assaytrum::{
    Answer, Check, DriveError, NoSuffixSource, Question, QuestionType, Record, Resolver,
    drive_check,
};

/// What a DNS client gives for one query.
pub struct Response {
    /// The RCODE (RFC 1035 §4.1.1).
    pub rcode: u16,
    /// The records of the type asked for.
    pub records: Vec<Record>,
}

/// Stands for your DNS client.
pub trait Client: Send + Sync {
    /// Asks for the records of `record_type` at the absolute name `name`, and gives up after
    /// `limit` at the latest.
    fn query(
        &self,
        name: &[u8],
        record_type: QuestionType,
        limit: Duration,
    ) -> impl Future<Output = io::Result<Response>> + Send;
}

/// Answers the questions of one check with a DNS client.
pub struct ClientResolver<'c, C> {
    /// The client.
    pub client: &'c C,
    /// The time after which the check gets no more answers from the DNS.
    pub deadline: Instant,
}

impl<C: Client> Resolver for ClientResolver<'_, C> {
    async fn resolve(&self, question: Question) -> Answer {
        let left = self.deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return failure("no time left for this check");
        }
        let query = self
            .client
            .query(&question.name, question.record_type, left);
        answer(query.await)
    }
}

/// The answer that a check needs for `response`.
fn answer(response: io::Result<Response>) -> Answer {
    match response {
        Ok(Response { rcode: 0, records }) if records.is_empty() => Answer::NoRecords,
        Ok(Response { rcode: 0, records }) => Answer::Records(records),
        Ok(Response { rcode: 3, .. }) => Answer::NameNotFound,
        Ok(Response { rcode, .. }) => failure(&format!("RCODE {rcode}")),
        Err(error) => failure(&error.to_string()),
    }
}

/// A temporary failure with `reason`, which the trace shows.
fn failure(reason: &str) -> Answer {
    Answer::TemporaryFailure(Some(reason.as_bytes().to_vec()))
}

/// Runs `check` until it has no open question, for about 20 seconds at most.
pub async fn run(check: &mut Check, client: &impl Client) -> Result<(), DriveError> {
    let deadline = Instant::now() + Duration::from_secs(20);
    let resolver = ClientResolver { client, deadline };
    drive_check(check, &resolver, None::<&NoSuffixSource>, 16).await
}

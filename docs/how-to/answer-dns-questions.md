# Answer DNS questions with your DNS client

Use this guide when your program checks real mail. assaytrum sends no DNS queries: a check gives you questions, and you give it the answers. `drive_check` does this for you with a `Resolver` that asks your DNS client.

The code compiles as it is. Its trait `Client` stands for your DNS client, so replace it with calls to the client that you use.

## Contents

- [Describe your client](#describe-your-client)
- [Turn each response into an answer](#turn-each-response-into-an-answer)
- [Set a time limit](#set-a-time-limit)
- [Run the check](#run-the-check)
- [Related](#related)

## Describe your client

The code needs one call from your client: a query for one name and one type of record, which gives the RCODE and the records.

```rust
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
```

Set up the client like this:

- Turn off its search list. The name is complete, although it has no dot at the end.
- Let it follow CNAME records, and leave them out of `records`. A check refuses an answer that holds a record of another type.
- Let it ask again over TCP when a response has the TC bit set (RFC 2181 §9). The key record of a 4096-bit RSA key is longer than the 512 octets that RFC 1035 §4.2.1 allows over UDP.
- Give the strings of a TXT record one by one in `Record::Txt`. The check joins them.
- Remove the final dot from the names in MX and PTR records.

## Turn each response into an answer

| Your client got | Answer |
|---|---|
| RCODE 0 and records of the type asked for | `Answer::Records`, in the order of the response |
| RCODE 0 and no such records | `Answer::NoRecords` |
| RCODE 3, the name doesn't exist | `Answer::NameNotFound` |
| Any other RCODE, or no response in time | `Answer::TemporaryFailure` with the reason |

```rust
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
```

Never report a failure as `NoRecords`. SPF would then give `none`, as if the domain had published no record, where RFC 7208 §4.4 requires `temperror`.

At the full level, the trace has a step for each question, such as `dns.txt`. After a failure, its outcome is `tempfail`, and its parameter `description` holds your reason.

## Set a time limit

assaytrum reads no clock, so your resolver has to end a slow check. RFC 7208 §4.6.4 recommends a limit for SPF that allows at least 20 seconds, with the result `temperror` after it.

This resolver passes the time that is left to each query. After the deadline, it answers without a query, so the check still ends with results and a trace.

```rust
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
```

A UDP query or its response can get lost, so your client should send it again within the limit. RFC 1035 §4.2.1 recommends an interval of at least 2 to 5 seconds.

## Run the check

Pass the envelope and the message to the check, then await this function in your async runtime:

```rust
/// Runs `check` until it has no open question, for about 20 seconds at most.
pub async fn run(check: &mut Check, client: &impl Client) -> Result<(), DriveError> {
    let deadline = Instant::now() + Duration::from_secs(20);
    let resolver = ClientResolver { client, deadline };
    drive_check(check, &resolver, None::<&NoSuffixSource>, 16).await
}
```

`drive_check` waits for up to 16 answers at a time here. After it returns, `Check::take_results` gives the results.

Three cases need something else:

- DMARC in RFC 7489 mode also asks for public suffixes. [Answer them from a list](answer-public-suffix-questions.md), and pass the list in place of `None`.
- To send queries while the body still arrives, call `Check::take_requests` after the header section, and pass each answer to `Check::answer`.
- Without an async runtime, answer the questions in a loop, as the program `check.rs` of the tutorial does. The function `answer` above works there too.

## Related

- [Sign a message and check it](../tutorials/sign-and-check-a-message.md), the tutorial
- [Run a check again from its trace](run-a-check-again.md), with the answers that your client gave
- [`Resolver`](https://photom.github.io/assaytrum/api/assaytrum/trait.Resolver.html), [`drive_check`](https://photom.github.io/assaytrum/api/assaytrum/fn.drive_check.html) and [`Answer`](https://photom.github.io/assaytrum/api/assaytrum/enum.Answer.html) in the API reference
- [Requirements: DNS](../reference/requirements.md#dns)
- [Trace codes: DNS](../reference/trace-codes.md#dns)

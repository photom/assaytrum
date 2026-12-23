//! The signing requests of a signing, in the order they appeared, each with
//! the signer's answer in a write-once slot (SGN-002, SGN-004, CHK-006).

use crate::trace::wide;
use crate::write_once::{AlreadySet, WriteOnce};
use crate::{
    RequestId, Signature, SignerFailure, SignerStatement, SigningError, SigningKind, SigningRequest,
};

/// The signer's answer to a signing request (SGN-004).
type Answer = Result<Signature, SignerFailure>;

/// One signing request and the answer it got.
#[derive(Debug)]
struct Entry {
    request: SigningRequest,
    answer: WriteOnce<Answer>,
}

/// The signing requests of a signing, in the order they appeared. A
/// request's ID is its place in that order, from 0 (CHK-004).
#[derive(Debug)]
pub(super) struct Requests {
    requests: Vec<Entry>,
    /// How many requests [`Requests::take`] has handed out. The ones before
    /// this place are Taken or Answered, and the rest are Waiting
    /// ([Lifecycle](https://github.com/photom/assaytrum/blob/main/docs/reference/design/lifecycle.md#requests)).
    taken: usize,
}

impl Requests {
    /// A table with no request.
    pub(super) fn new() -> Requests {
        Requests {
            requests: Vec::new(),
            taken: 0,
        }
    }

    /// Adds the request of `kind` for the signer of `statement` to sign
    /// `data`, under `domain` and `selector`, both in lookup form.
    pub(super) fn add(
        &mut self,
        kind: SigningKind,
        statement: SignerStatement,
        (domain, selector): (String, String),
        data: Vec<u8>,
    ) {
        let id = RequestId::of(wide(self.requests.len()));
        let request = SigningRequest {
            id,
            kind,
            statement,
            domain,
            selector: selector.into_bytes(),
            data,
        };
        self.requests.push(Entry {
            request,
            answer: WriteOnce::empty(),
        });
    }

    /// The requests that appeared since the last call, in order, which move
    /// from Waiting to Taken.
    pub(super) fn take(&mut self) -> Vec<SigningRequest> {
        let mut taken = Vec::new();
        for entry in self.requests.iter().skip(self.taken) {
            taken.push(entry.request.clone());
        }
        self.taken = self.requests.len();
        taken
    }

    /// The requests without an answer, waiting or taken, in the order they appeared. They all are
    /// Taken after it.
    pub(super) fn take_open(&mut self) -> Vec<SigningRequest> {
        let mut open = Vec::new();
        for entry in &self.requests {
            if entry.answer.get().is_none() {
                open.push(entry.request.clone());
            }
        }
        self.taken = self.requests.len();
        open
    }

    /// Keeps `answer` for the request `id`, which [`Requests::take`] has
    /// handed out (VAL-140) and which has no answer yet (VAL-141). An error
    /// changes nothing.
    pub(super) fn answer(&mut self, id: RequestId, answer: Answer) -> Result<(), SigningError> {
        let Some(entry) = self.handed_out(id) else {
            return Err(SigningError::UnknownRequest);
        };
        match entry.answer.set(answer) {
            Ok(()) => Ok(()),
            Err(AlreadySet) => Err(SigningError::AlreadyAnswered),
        }
    }

    /// The IDs of the requests without an answer, waiting or taken, in order
    /// (CHK-002).
    pub(super) fn open(&self) -> Vec<RequestId> {
        let mut open = Vec::new();
        for entry in &self.requests {
            if entry.answer.get().is_none() {
                open.push(entry.request.id);
            }
        }
        open
    }

    /// Whether every request has its answer.
    pub(super) fn all_answered(&self) -> bool {
        for entry in &self.requests {
            if entry.answer.get().is_none() {
                return false;
            }
        }
        true
    }

    /// The requests of `kind` that have an answer, each with its answer, in
    /// the order the requests appeared.
    pub(super) fn answers(&self, kind: SigningKind) -> Vec<(&SigningRequest, &Answer)> {
        let mut answers = Vec::new();
        for entry in &self.requests {
            if entry.request.kind == kind
                && let Some(answer) = entry.answer.get()
            {
                answers.push((&entry.request, answer));
            }
        }
        answers
    }

    /// The answer of the request `id`, once it has one.
    #[cfg(test)]
    pub(super) fn answered(&self, id: RequestId) -> Option<&Answer> {
        let place = usize::try_from(id.number()).ok()?;
        self.requests.get(place)?.answer.get()
    }

    /// The request `id`, when [`Requests::take`] has handed it out (VAL-140).
    fn handed_out(&mut self, id: RequestId) -> Option<&mut Entry> {
        let place = usize::try_from(id.number()).ok()?;
        if place >= self.taken {
            return None;
        }
        self.requests.get_mut(place)
    }
}

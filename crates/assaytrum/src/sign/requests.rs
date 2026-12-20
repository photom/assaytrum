//! The signing requests of a signing, in the order they appeared (SGN-002,
//! CHK-006).

use crate::dkim::signing::Ask;
use crate::trace::wide;
use crate::{RequestId, SignerStatement, SigningKind, SigningRequest};

/// The signing requests of a signing, in the order they appeared. A
/// request's ID is its place in that order, from 0 (CHK-004).
#[derive(Debug)]
pub(super) struct Requests {
    requests: Vec<SigningRequest>,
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

    /// Adds the request of `kind` that `ask` gives, for the signer of
    /// `statement`.
    pub(super) fn add(&mut self, kind: SigningKind, statement: SignerStatement, ask: Ask) {
        let id = RequestId::of(wide(self.requests.len()));
        self.requests.push(SigningRequest {
            id,
            kind,
            statement,
            domain: ask.domain,
            selector: ask.selector.into_bytes(),
            data: ask.data.to_vec(),
        });
    }

    /// The requests that appeared since the last call, in order, which move
    /// from Waiting to Taken.
    pub(super) fn take(&mut self) -> Vec<SigningRequest> {
        let mut taken = Vec::new();
        for request in self.requests.iter().skip(self.taken) {
            taken.push(request.clone());
        }
        self.taken = self.requests.len();
        taken
    }
}

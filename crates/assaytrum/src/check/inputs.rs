//! The inputs that a check keeps, each in a write-once slot
//! ([ADR 0063](https://github.com/photom/assaytrum/blob/main/docs/adr/0063-checks-and-signings-fix-their-evaluations-when-created-and-each-input-once-it-arrives.md)).

use super::{CheckError, Envelope};
use crate::write_once::WriteOnce;

/// The inputs of a check. The check sets each slot when its input is
/// complete, and nothing changes it after that (INV-017).
#[derive(Debug)]
pub(super) struct Inputs {
    /// The envelope as the verifying caller passed it.
    envelope: WriteOnce<Envelope>,
}

impl Inputs {
    /// Inputs with every slot empty.
    pub(super) fn new() -> Inputs {
        Inputs {
            envelope: WriteOnce::empty(),
        }
    }

    /// Keeps `envelope`. A second envelope is the slot's error, which the
    /// check gives as `check.out_of_order` (CHK-004).
    pub(super) fn set_envelope(&mut self, envelope: Envelope) -> Result<(), CheckError> {
        match self.envelope.set(envelope) {
            Ok(()) => Ok(()),
            Err(_) => Err(CheckError::OutOfOrder),
        }
    }

    /// The envelope, once the check has taken it.
    #[cfg_attr(not(test), expect(dead_code, reason = "SPF reads it next"))]
    pub(super) fn envelope(&self) -> Option<&Envelope> {
        self.envelope.get()
    }
}

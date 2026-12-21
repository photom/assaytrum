//! The input that a signing keeps, in a write-once slot
//! ([ADR 0101](https://github.com/photom/assaytrum/blob/main/docs/adr/0101-checks-and-signings-fix-their-evaluations-when-created-keep-each-input-once-and-lend-it-to-each-call-that-reads-it.md)).

use super::SigningError;
use crate::FieldForm;
use crate::header::input::HeaderInput;
use crate::header::rebuild::Rebuilt;
use crate::write_once::WriteOnce;

/// The input of a signing. The signing sets the slot when the header section
/// is complete, and nothing changes it after that (INV-017).
#[derive(Debug)]
pub(super) struct SigningInputs {
    /// The fields that came one at a time, until the end of the header
    /// fields (STR-008).
    fields: Rebuilt,
    /// The header section, once complete.
    header: WriteOnce<HeaderInput>,
}

impl SigningInputs {
    /// Inputs with the slot empty.
    pub(super) fn new() -> SigningInputs {
        SigningInputs {
            fields: Rebuilt::new(),
            header: WriteOnce::empty(),
        }
    }

    /// Adds the field `name` with `value` in `form` to the fields that came
    /// one at a time, keeping one octet past `section_size`.
    pub(super) fn add_field(
        &mut self,
        name: &[u8],
        value: &[u8],
        form: FieldForm,
        section_size: usize,
    ) {
        self.fields.add(name, value, form, section_size);
    }

    /// The raw header section of the fields that came one at a time, and how
    /// many got one SP after the colon.
    pub(super) fn take_fields(&mut self) -> (Vec<u8>, u64) {
        let fields = core::mem::replace(&mut self.fields, Rebuilt::new());
        let assumed = fields.assumed();
        (fields.into_raw(), assumed)
    }

    /// Keeps the header section. A second one is the slot's error, which the
    /// signing gives as `signing.out_of_order` (CHK-004).
    pub(super) fn set_header(&mut self, header: HeaderInput) -> Result<(), SigningError> {
        match self.header.set(header) {
            Ok(()) => Ok(()),
            Err(_) => Err(SigningError::OutOfOrder),
        }
    }

    /// The header section, once complete.
    pub(super) fn header(&self) -> Option<&HeaderInput> {
        self.header.get()
    }
}

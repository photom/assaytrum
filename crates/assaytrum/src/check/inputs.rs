//! The inputs that a check keeps, each in a write-once slot
//! ([ADR 0101](https://github.com/photom/assaytrum/blob/main/docs/adr/0101-checks-and-signings-fix-their-evaluations-when-created-keep-each-input-once-and-lend-it-to-each-call-that-reads-it.md)).

use super::{CheckError, Envelope};
use crate::header::rebuild::Rebuilt;
use crate::header::section::{HeaderSection, LineKind};
use crate::write_once::WriteOnce;
use crate::{FieldForm, HeaderLimit};

/// The inputs of a check. The check sets each slot when its input is
/// complete, and nothing changes it after that (INV-017).
#[derive(Debug)]
pub(super) struct Inputs {
    /// The envelope as the verifying caller passed it.
    envelope: WriteOnce<Envelope>,
    /// The fields that came one at a time, until the end of the header
    /// fields (STR-008).
    fields: Rebuilt,
    /// The header section, once complete.
    header: WriteOnce<HeaderInput>,
}

/// The header section of a check: its raw bytes, split, and the header limit
/// that stopped the splitter, if one did (HDR-001, SAF-002).
#[derive(Debug)]
pub(super) struct HeaderInput {
    raw: Vec<u8>,
    section: HeaderSection,
    limit: Option<HeaderLimit>,
}

impl HeaderInput {
    /// The header section `raw`, which `section` splits, with the limit that
    /// stopped the splitter, if one did.
    pub(super) fn new(
        raw: Vec<u8>,
        section: HeaderSection,
        limit: Option<HeaderLimit>,
    ) -> HeaderInput {
        HeaderInput {
            raw,
            section,
            limit,
        }
    }

    /// The raw bytes.
    pub(super) fn raw(&self) -> &[u8] {
        &self.raw
    }

    /// The lines of the raw bytes.
    pub(super) fn section(&self) -> &HeaderSection {
        &self.section
    }

    /// The header limit that stopped the splitter, if one did.
    pub(super) fn limit(&self) -> Option<HeaderLimit> {
        self.limit
    }

    /// The values of the fields named `name`, compared without regard to
    /// ASCII case, in header order, as the splitter gave them (HDR-002).
    pub(super) fn values(&self, name: &str) -> Vec<&[u8]> {
        let mut values = Vec::new();
        for line in self.section.lines() {
            if let LineKind::Field { value, .. } = &line.kind
                && line.has_name(&self.raw, name)
                && let Some(bytes) = self.raw.get(value.clone())
            {
                values.push(bytes);
            }
        }
        values
    }
}

impl Inputs {
    /// Inputs with every slot empty.
    pub(super) fn new() -> Inputs {
        Inputs {
            envelope: WriteOnce::empty(),
            fields: Rebuilt::new(),
            header: WriteOnce::empty(),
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
    /// check gives as `check.out_of_order` (CHK-004).
    pub(super) fn set_header(&mut self, header: HeaderInput) -> Result<(), CheckError> {
        match self.header.set(header) {
            Ok(()) => Ok(()),
            Err(_) => Err(CheckError::OutOfOrder),
        }
    }

    /// The header section, once complete.
    pub(super) fn header(&self) -> Option<&HeaderInput> {
        self.header.get()
    }

    /// The envelope, once the check has taken it.
    pub(super) fn envelope(&self) -> Option<&Envelope> {
        self.envelope.get()
    }
}

//! Writes the IDNA table of the `assaytrum` crate from the Unicode files in `ucd/` (ADR 0012).

use assaytrum_tables::{TABLE_PATH, UNICODE_VERSION, Ucd, UcdError};
use std::path::Path;

fn main() -> Result<(), UcdError> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let ucd = Ucd::load(&root.join("ucd").join(UNICODE_VERSION))?;
    match std::fs::write(root.join(TABLE_PATH), ucd.table()) {
        Ok(()) => Ok(()),
        Err(error) => Err(UcdError::Write(error)),
    }
}

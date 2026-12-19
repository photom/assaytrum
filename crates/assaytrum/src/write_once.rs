//! The write-once slot: one value or none, and the first value stays
//! ([ADR 0101](https://github.com/photom/assaytrum/blob/main/docs/adr/0101-checks-and-signings-fix-their-evaluations-when-created-keep-each-input-once-and-lend-it-to-each-call-that-reads-it.md)).

/// A slot that takes one value and keeps it (CHK-004, INV-003, INV-017).
///
/// `set` and `get` are its only methods, so nothing can take, replace or
/// change a value once it is set.
#[derive(Debug)]
pub(crate) struct WriteOnce<T> {
    value: Option<T>,
}

/// The error of [`WriteOnce::set`] on a slot that holds a value, which stays.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct AlreadySet;

impl<T> WriteOnce<T> {
    /// An empty slot.
    pub(crate) const fn empty() -> WriteOnce<T> {
        WriteOnce { value: None }
    }

    /// Stores `value` if the slot is empty, and otherwise gives [`AlreadySet`]
    /// and keeps the first value.
    pub(crate) fn set(&mut self, value: T) -> Result<(), AlreadySet> {
        if self.value.is_some() {
            return Err(AlreadySet);
        }
        self.value = Some(value);
        Ok(())
    }

    /// The value, once set.
    pub(crate) fn get(&self) -> Option<&T> {
        self.value.as_ref()
    }
}

//! DKIM2 signing: the tag values that the options fix, and in [`fields`] the fields to write.

#![cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "DKIM2 signing writes its fields in a later change"
    )
)]

pub(crate) mod fields;

use fields::OptionTags;

/// The DKIM2 signing of a message from its first state (ADR 0101).
#[derive(Debug)]
pub(crate) struct Signing {
    /// The tag values that the options fix, as `Signing::new` checked them.
    tags: OptionTags,
}

impl Signing {
    /// DKIM2 signing of a field with the tag values `tags`.
    pub(crate) fn new(tags: OptionTags) -> Signing {
        Signing { tags }
    }

    /// The tag values that the options fix.
    #[cfg(test)]
    pub(crate) fn tags(&self) -> &OptionTags {
        &self.tags
    }
}

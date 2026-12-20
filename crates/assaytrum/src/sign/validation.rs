//! The rules of the signing options that [`Signing::new`] checks.

#[cfg(doc)]
use crate::Signing;
use crate::trace::recorder::MESSAGE_ID_SIZE;
use crate::{SigningOptions, SigningOptionsError};

/// Checks the rules of `options` in the order of the validation table of
/// [`Signing::new`], and gives the error of the first one broken.
#[cfg_attr(not(test), expect(dead_code, reason = "public once VAL-228 is in"))]
pub(super) fn validate(options: &SigningOptions) -> Result<(), SigningOptionsError> {
    if let Err(error) = options.limits.validate() {
        return Err(SigningOptionsError::LimitsInvalid(error));
    }
    if options.dkim.is_empty() {
        return Err(SigningOptionsError::NoSignature);
    }
    if let Some(message_id) = &options.message_id
        && !(1..=MESSAGE_ID_SIZE).contains(&message_id.len())
    {
        return Err(SigningOptionsError::MessageIdInvalid);
    }
    Ok(())
}

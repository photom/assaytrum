//! The lookup form of domain names (ADS-002): Punycode, the Unicode data of the generated table,
//! the checks of RFC 5891 §5.4 on a label, the lookup form of a whole name, and the facts that a
//! trace step gives for a name without one.

pub(crate) mod facts;
pub(crate) mod label;
pub(crate) mod lookup;
pub(crate) mod nfc;
pub(crate) mod punycode;
pub(crate) mod unicode;

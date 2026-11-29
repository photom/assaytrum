//! The lookup form of domain names (ADS-002): Punycode, the Unicode data of the generated table,
//! the checks of RFC 5891 §5.4 on a label, and the lookup form of a whole name.

pub(crate) mod label;
pub(crate) mod lookup;
pub(crate) mod nfc;
pub(crate) mod punycode;
pub(crate) mod unicode;

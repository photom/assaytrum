//! The lookup form of domain names (ADS-002): Punycode, the Unicode data of the generated table,
//! and the checks of RFC 5891 §5.4 on a label, of which those that need more data come later.

pub(crate) mod label;
pub(crate) mod nfc;
pub(crate) mod punycode;
pub(crate) mod unicode;

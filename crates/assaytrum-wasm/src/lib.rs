//! WebAssembly bindings for assaytrum.
//!
//! This crate holds the code that only the browser needs. The `assaytrum` crate itself depends on
//! no browser crate.
//!
//! The demo calls [`check_message`] with a message, its envelope and pasted DNS records. The
//! [`CheckReport`] that comes back has the steps of the trace at two levels.

mod check;
mod page;

pub use page::{CheckFailure, CheckInput, CheckReport, Step, check_message};

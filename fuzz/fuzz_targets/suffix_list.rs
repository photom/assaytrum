//! DEMO-106: the reader of the demo's copy of the Public Suffix List, on any
//! list and any domain. The macro takes its input in the syntax of a closure,
//! the one exception to the rule of ADR 0064 against closures (ADR 0069).

#![no_main]

use assaytrum::{SuffixAnswer, lookup_form};
use assaytrum_wasm::suffix_list::SuffixList;

// The first line of the input is the domain, and the rest is the list.
libfuzzer_sys::fuzz_target!(|input: &str| {
    let Some((domain, list)) = input.split_once('\n') else {
        return;
    };
    let list = match SuffixList::parse(list.as_bytes()) {
        Ok(list) => list,
        Err(error) => {
            assert_eq!(error.code, "demo.suffix_list");
            return;
        }
    };
    // The domain of a question is in lookup form.
    let Ok(domain) = lookup_form(domain) else {
        return;
    };
    match list.answer(domain.as_bytes()) {
        SuffixAnswer::Suffix { labels, .. } => {
            // The library refuses any other number (DMC-011).
            assert!(labels >= 1);
            assert!(usize::from(labels) <= domain.split('.').count());
        }
        SuffixAnswer::Unavailable(_) => panic!("a list has a suffix for every domain"),
    }
});

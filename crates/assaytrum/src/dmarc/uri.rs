//! The reporting URIs of `rua` and `ruf` (RFC 9989 §4.8, RFC 7489 §6.4,
//! REC-033): the entries of a list, each checked on its own against the URI
//! grammar of RFC 3986 §3, with an optional obsolete size that assaytrum
//! ignores. assaytrum sends no reports.

use core::ops::Range;

/// One entry of a `rua` or `ruf` list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Entry {
    /// The entry in the value, without the white space around it, its size
    /// included (PAR-002).
    pub(crate) range: Range<usize>,
    /// Whether the entry is a URI of RFC 3986 §3, with no literal comma or
    /// exclamation mark, followed by an optional obsolete size.
    pub(crate) valid: bool,
}

/// The entries of `value`, the value of a `rua` or `ruf` tag, which commas
/// separate with optional white space around each (RFC 9989 §4.8).
pub(crate) fn entries(value: &[u8]) -> Vec<Entry> {
    let mut found = Vec::new();
    let mut start = 0;
    loop {
        let Some(rest) = value.get(start..) else {
            return found;
        };
        let end = match find(rest, b',') {
            Some(offset) => start + offset,
            None => value.len(),
        };
        let range = trim(value, start, end);
        let valid = match value.get(range.clone()) {
            Some(entry) => entry_valid(entry),
            None => false,
        };
        found.push(Entry { range, valid });
        if end >= value.len() {
            return found;
        }
        start = end + 1;
    }
}

/// The octets that sub-delims allows, without the comma and the exclamation
/// mark, which a DMARC URI must percent-encode, and the semicolon, which no
/// `dmarc-value` holds (RFC 3986 §2.2, RFC 9989 §4.8).
const SUB_DELIMS: &[u8] = b"$&'()*+=";

/// The range `start..end` of `value` without space and tab at either end.
fn trim(value: &[u8], start: usize, end: usize) -> Range<usize> {
    let (mut first, mut last) = (start, end);
    while first < last && matches!(value.get(first), Some(b' ' | b'\t')) {
        first += 1;
    }
    while last > first && matches!(value.get(last - 1), Some(b' ' | b'\t')) {
        last -= 1;
    }
    first..last
}

/// The offset of the first `target` in `bytes`.
fn find(bytes: &[u8], target: u8) -> Option<usize> {
    let mut index = 0;
    while let Some(&octet) = bytes.get(index) {
        if octet == target {
            return Some(index);
        }
        index += 1;
    }
    None
}

/// `bytes` split at the first `target`, which neither part holds, or all of
/// `bytes` and `None` when it has none.
fn split_at_first(bytes: &[u8], target: u8) -> (&[u8], Option<&[u8]>) {
    let Some(at) = find(bytes, target) else {
        return (bytes, None);
    };
    let Some((before, after)) = bytes.split_at_checked(at) else {
        return (bytes, None);
    };
    (before, after.get(1..))
}

/// Whether an entry is a URI with an optional obsolete size (RFC 9989
/// §4.8). A literal `!` can only start the size.
fn entry_valid(entry: &[u8]) -> bool {
    let (uri, size) = split_at_first(entry, b'!');
    if let Some(size) = size
        && !size_valid(size)
    {
        return false;
    }
    uri_valid(uri)
}

/// `obs-dmarc-report-size` after its `!`: digits and an optional unit, whose
/// case doesn't matter (RFC 9989 §4.8, RFC 5234 §2.3).
fn size_valid(size: &[u8]) -> bool {
    let digits = match size.split_last() {
        Some((b'k' | b'm' | b'g' | b't' | b'K' | b'M' | b'G' | b'T', digits)) => digits,
        _ => size,
    };
    !digits.is_empty() && all_digits(digits)
}

/// Whether `bytes` holds only ASCII digits.
fn all_digits(bytes: &[u8]) -> bool {
    for octet in bytes {
        if !octet.is_ascii_digit() {
            return false;
        }
    }
    true
}

/// `URI` of RFC 3986 §3: a scheme, a colon, the hierarchical part, and an
/// optional query and fragment.
fn uri_valid(uri: &[u8]) -> bool {
    let (scheme, Some(rest)) = split_at_first(uri, b':') else {
        return false;
    };
    let (rest, fragment) = split_at_first(rest, b'#');
    let (hier, query) = split_at_first(rest, b'?');
    let mut valid = scheme_valid(scheme) && hier_valid(hier);
    if let Some(query) = query {
        valid &= chars_valid(query, b":@/?");
    }
    if let Some(fragment) = fragment {
        valid &= chars_valid(fragment, b":@/?");
    }
    valid
}

/// `scheme`: a letter, then letters, digits, `+`, `-` and `.` (RFC 3986
/// §3.1).
fn scheme_valid(scheme: &[u8]) -> bool {
    let Some((first, rest)) = scheme.split_first() else {
        return false;
    };
    if !first.is_ascii_alphabetic() {
        return false;
    }
    for octet in rest {
        if !(octet.is_ascii_alphanumeric() || matches!(octet, b'+' | b'-' | b'.')) {
            return false;
        }
    }
    true
}

/// `hier-part`: an authority after `//` and a path, or a path alone (RFC
/// 3986 §3, §3.3).
fn hier_valid(hier: &[u8]) -> bool {
    let Some(after) = hier.strip_prefix(b"//") else {
        return chars_valid(hier, b":@/");
    };
    // The path starts at the first slash after the authority.
    let at = match find(after, b'/') {
        Some(at) => at,
        None => after.len(),
    };
    let Some((authority, path)) = after.split_at_checked(at) else {
        return false;
    };
    authority_valid(authority) && chars_valid(path, b":@/")
}

/// `authority`: an optional user and `@`, a host, and an optional port
/// (RFC 3986 §3.2).
fn authority_valid(authority: &[u8]) -> bool {
    let (host_port, userinfo) = match split_at_first(authority, b'@') {
        (userinfo, Some(host_port)) => (host_port, Some(userinfo)),
        (host_port, None) => (host_port, None),
    };
    if let Some(userinfo) = userinfo
        && !chars_valid(userinfo, b":")
    {
        return false;
    }
    let Some(literal) = host_port.strip_prefix(b"[") else {
        // A reg-name holds no colon, so the first colon starts the port.
        let (host, port) = split_at_first(host_port, b':');
        return chars_valid(host, b"") && port_valid(port);
    };
    let (address, Some(after)) = split_at_first(literal, b']') else {
        return false;
    };
    let port = match after.split_first() {
        None => None,
        Some((b':', port)) => Some(port),
        Some(_) => return false,
    };
    literal_valid(address) && port_valid(port)
}

/// `port`: digits, possibly none (RFC 3986 §3.2.3).
fn port_valid(port: Option<&[u8]>) -> bool {
    match port {
        Some(port) => all_digits(port),
        None => true,
    }
}

/// The inside of `IP-literal`: an `IPv6address` or an `IPvFuture` (RFC 3986
/// §3.2.2).
fn literal_valid(address: &[u8]) -> bool {
    if let Some(future) = address.strip_prefix(b"v").or(address.strip_prefix(b"V")) {
        let (version, Some(rest)) = split_at_first(future, b'.') else {
            return false;
        };
        let mut hex = !version.is_empty();
        for octet in version {
            hex &= octet.is_ascii_hexdigit();
        }
        return hex && !rest.is_empty() && !rest.contains(&b'%') && chars_valid(rest, b":");
    }
    // The standard parser takes the forms of `IPv6address`: `::` may stand for
    // one group, and a number of the dotted quad has no leading zero, as
    // `dec-octet` says. `crate::ip` allows such zeros for SMTP and SPF.
    match core::str::from_utf8(address) {
        Ok(text) => text.parse::<core::net::Ipv6Addr>().is_ok(),
        Err(_) => false,
    }
}

/// Whether `bytes` holds only unreserved characters, percent-encodings,
/// the sub-delims a DMARC URI allows, and the octets of `extra` (RFC 3986
/// §2.1 to §2.3).
fn chars_valid(bytes: &[u8], extra: &[u8]) -> bool {
    let mut index = 0;
    while let Some(&octet) = bytes.get(index) {
        if octet == b'%' {
            let (Some(high), Some(low)) = (bytes.get(index + 1), bytes.get(index + 2)) else {
                return false;
            };
            if !high.is_ascii_hexdigit() || !low.is_ascii_hexdigit() {
                return false;
            }
            index += 3;
            continue;
        }
        let unreserved =
            octet.is_ascii_alphanumeric() || matches!(octet, b'-' | b'.' | b'_' | b'~');
        if !(unreserved || SUB_DELIMS.contains(&octet) || extra.contains(&octet)) {
            return false;
        }
        index += 1;
    }
    true
}

#[cfg(test)]
mod tests {
    use super::{Entry, entries};

    /// Whether each entry of `list` is valid.
    fn validity(list: &str) -> Vec<bool> {
        let mut found = Vec::new();
        for entry in entries(list.as_bytes()) {
            found.push(entry.valid);
        }
        found
    }

    /// RFC 9989 §4.8, REC-033: the entries of a list, with white space
    /// around each comma and an obsolete size (DMR-053).
    #[test]
    fn dmr_053_the_entries_of_a_list() {
        let list = "mailto:a@void.test , mailto:b@void.test!10m";
        let expected = [
            Entry {
                range: 0..18,
                valid: true,
            },
            Entry {
                range: 21..43,
                valid: true,
            },
        ];
        assert_eq!(entries(list.as_bytes()), expected);
    }

    /// RFC 3986 §3, REC-033: an entry with spaces is no URI, and each entry
    /// stands on its own (DMR-053).
    #[test]
    fn dmr_053_entries_on_their_own() {
        assert_eq!(validity("not a uri"), [false]);
        assert_eq!(validity("not a uri, mailto:dmarc@void.test"), [false, true]);
    }

    /// RFC 3986 §3, RFC 9989 §4.8, REC-033: the URI grammar, the encoded
    /// comma and the obsolete size (DMR-053).
    #[test]
    fn dmr_053_the_uri_grammar() {
        let valid = [
            "mailto:dmarc@void.test",
            "https://void.test/report?d=1#x",
            "http://[2001:db8::1]:8080/r",
            "http://[1:2:3:4:5:6::8]/",
            "mailto:a%2Cb@void.test",
            "mailto:dmarc@void.test!10M",
        ];
        for uri in valid {
            assert_eq!(validity(uri), [true], "{uri}");
        }
        let invalid = [
            "mailto:dmarc@void.test!",
            "mailto:dmarc@void.test!10x",
            "1x:void.test",
            "mailto:a%zz@void.test",
            "http://[2001:db8::g]/",
            "http://[::1.02.3.4]/",
            "mailto:a;b@void.test",
            "mailto:a b@void.test",
        ];
        for uri in invalid {
            assert_eq!(validity(uri), [false], "{uri}");
        }
        assert_eq!(validity("mailto:dmarc@void.test,"), [true, false]);
    }
}

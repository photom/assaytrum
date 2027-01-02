//! The parser of Authentication-Results header fields (RFC 8601 §2.2, HDR-009). It reads the
//! ABNF as written and repairs nothing (ADR 0010).

use super::values::{after_sign, broken, digits, keyword, property_start, pvalue, skip, value};
use super::{AuthenticationResults, MethodResult, Property};
use crate::ParseError;
use crate::address::header::Rule;

/// Reads `input` as an `authres-payload` without its CRLF. `depth` is `comment_depth`.
pub(super) fn payload(input: &[u8], depth: usize) -> Result<AuthenticationResults, ParseError> {
    if let Err(error) = core::str::from_utf8(input) {
        return Err(broken(Rule::Utf8.name(), error.valid_up_to()));
    }
    let (authserv_id, version, end) = id_and_version(input, depth)?;
    let mut at = skip(input, end, depth)?;
    if input.get(at) != Some(&b';') {
        return Err(broken("authres-payload", at));
    }
    let mut results = Vec::new();
    if !no_result(input, at + 1, depth)? {
        while at < input.len() {
            // `at` is the `;` before the next result.
            let (result, after) = resinfo(input, at + 1, depth)?;
            results.push(result);
            at = after;
        }
    }
    Ok(AuthenticationResults {
        authserv_id,
        version,
        results,
    })
}

/// Reads `[CFWS] authserv-id [ CFWS authres-version ]` at the start of `input`, and gives the
/// authserv-id, the version and the offset after what it read. `depth` is `comment_depth`. It reads
/// nothing after the digits of the version, and gives no version when the input ends or printable
/// text comes next (ADR 0148).
pub(super) fn id_and_version(
    input: &[u8],
    depth: usize,
) -> Result<(Vec<u8>, Option<String>, usize), ParseError> {
    let (id, end) = authserv_id(input, depth)?;
    let at = skip(input, end, depth)?;
    match (digits(input, at), input.get(at)) {
        // The CFWS before the version is required.
        (Some((digits, end_of_digits)), _) if at > end => Ok((id, Some(digits), end_of_digits)),
        (None, None | Some(b'!'..=b'~')) => Ok((id, None, at)),
        // Another reader may still find a version here.
        _ => Err(broken("authres-payload", at)),
    }
}

/// Reads `[CFWS] authserv-id` at the start of `input`, and gives the authserv-id and the offset
/// after it. `depth` is `comment_depth`. It reads nothing after the authserv-id (ADR 0116).
pub(super) fn authserv_id(input: &[u8], depth: usize) -> Result<(Vec<u8>, usize), ParseError> {
    let start = skip(input, 0, depth)?;
    let Some((id, end)) = value(input, start)? else {
        return Err(broken("authserv-id", start));
    };
    if let Some(written) = input.get(start..end)
        && let Err(error) = core::str::from_utf8(written)
    {
        return Err(broken(Rule::Utf8.name(), start + error.valid_up_to()));
    }
    Ok((id, end))
}

/// Whether `none` alone follows the `;` before `at` (`no-result`).
fn no_result(input: &[u8], at: usize, depth: usize) -> Result<bool, ParseError> {
    let start = skip(input, at, depth)?;
    match input.get(start..start + 4) {
        Some(word) if word.eq_ignore_ascii_case(b"none") => {
            Ok(skip(input, start + 4, depth)? == input.len())
        }
        _ => Ok(false),
    }
}

/// Reads a `resinfo` after its `;`, and gives it and the offset of the next `;` or of the end.
fn resinfo(input: &[u8], at: usize, depth: usize) -> Result<(MethodResult, usize), ParseError> {
    let start = skip(input, at, depth)?;
    let (method, end) = keyword(input, start, "method")?;
    let mut index = skip(input, end, depth)?;
    let mut method_version = None;
    if input.get(index) == Some(&b'/') {
        let start = skip(input, index + 1, depth)?;
        let Some((digits, end)) = digits(input, start) else {
            return Err(broken("method-version", start));
        };
        method_version = Some(digits);
        index = skip(input, end, depth)?;
    }
    let start = after_sign(input, index, b'=', "methodspec", depth)?;
    let (result, end) = keyword(input, start, "result")?;
    let mut result = MethodResult {
        method,
        method_version,
        result,
        reason: None,
        properties: Vec::new(),
    };
    let end = details(input, end, depth, &mut result)?;
    Ok((result, end))
}

/// Reads `[ CFWS reasonspec ] [ CFWS 1*propspec ]` at `at` into `result`, and gives the offset
/// of the next `;` or of the end.
fn details(
    input: &[u8],
    at: usize,
    depth: usize,
    result: &mut MethodResult,
) -> Result<usize, ParseError> {
    let mut index = skip(input, at, depth)?;
    if let Some(start) = reason_start(input, index, depth)? {
        let Some((reason, end)) = value(input, start)? else {
            return Err(broken("value", start));
        };
        result.reason = Some(reason);
        index = skip(input, end, depth)?;
        // CFWS is required before the first property.
        if index == end && !matches!(input.get(index), None | Some(b';')) {
            return Err(broken("resinfo", index));
        }
    }
    // `1*propspec` needs nothing between two properties.
    loop {
        match input.get(index) {
            None | Some(b';') => return Ok(index),
            Some(octet) if octet.is_ascii_alphanumeric() || *octet == b'-' => {}
            Some(_) => return Err(broken("resinfo", index)),
        }
        let (ptype, property, start) = property_start(input, index, depth)?;
        let (value, end) = pvalue(input, start, depth)?;
        result.properties.push(Property {
            ptype,
            property,
            value,
        });
        index = end;
    }
}

/// The offset of the value of a `reasonspec`, when `"reason" "="` stands at `at`.
fn reason_start(input: &[u8], at: usize, depth: usize) -> Result<Option<usize>, ParseError> {
    match input.get(at..at + 6) {
        Some(word) if word.eq_ignore_ascii_case(b"reason") => {}
        _ => return Ok(None),
    }
    let equals = skip(input, at + 6, depth)?;
    if input.get(equals) != Some(&b'=') {
        return Ok(None);
    }
    Ok(Some(skip(input, equals + 1, depth)?))
}

#[cfg(test)]
mod tests {
    use super::super::AuthenticationResults;
    use super::super::values::broken;
    use super::payload;

    /// The default of `comment_depth`.
    const DEPTH: usize = 16;

    /// The field whose value is `value`.
    fn parse(value: &str) -> AuthenticationResults {
        match payload(value.as_bytes(), DEPTH) {
            Ok(results) => results,
            Err(error) => panic!("{value}: {error:?}"),
        }
    }

    /// The results of `value` as one line of text each: the method and its version, the result,
    /// the reason and the properties, each value in brackets.
    fn lines(value: &str) -> Vec<String> {
        let mut lines = Vec::new();
        for result in parse(value).results {
            let mut line = result.method;
            if let Some(version) = result.method_version {
                line = format!("{line}/{version}");
            }
            line = format!("{line}={}", result.result);
            if let Some(reason) = result.reason {
                line = format!("{line} reason=[{}]", String::from_utf8(reason).unwrap());
            }
            for property in result.properties {
                let text = String::from_utf8(property.value).unwrap();
                line = format!("{line} {}.{}=[{text}]", property.ptype, property.property);
            }
            lines.push(line);
        }
        lines
    }

    /// RFC 8601 §2.2 and Appendix B.2 to B.4 and B.7, HDR-009, ADS-013 (ADDR-045 too).
    #[test]
    fn arh_001_to_004_examples() {
        let none = parse(" void.test 1; none");
        assert_eq!(none.authserv_id, b"void.test");
        assert_eq!(
            (none.version.as_deref(), none.results.len()),
            (Some("1"), 0)
        );

        let spf = " void.test;\r\n spf=pass smtp.mailfrom=sender.test";
        assert_eq!(parse(spf).authserv_id, b"void.test");
        assert_eq!(parse(spf).version, None);
        assert_eq!(lines(spf), ["spf=pass smtp.mailfrom=[sender.test]"]);

        let two = concat!(
            " void.test;\r\n auth=pass (cram-md5) smtp.auth=sender@sender.test;",
            "\r\n spf=pass smtp.mailfrom=sender.test",
        );
        let expected = [
            "auth=pass smtp.auth=[sender@sender.test]",
            "spf=pass smtp.mailfrom=[sender.test]",
        ];
        assert_eq!(lines(two), expected);

        let comments = concat!(
            " foo.void.test (foobar) 1 (baz);",
            "\r\n dkim (Because I like it) / 1 (One yay) = (wait for it) fail",
            "\r\n policy (A dot can go here) . (like that) expired",
            "\r\n (this surprised me) = (as I wasn't expecting it) 1362471462",
        );
        assert_eq!(parse(comments).authserv_id, b"foo.void.test");
        assert_eq!(parse(comments).version.as_deref(), Some("1"));
        assert_eq!(lines(comments), ["dkim/1=fail policy.expired=[1362471462]"]);
    }

    /// RFC 8601 §2.2 with RFC 2045 §5.1 and RFC 6532 §3.2, and authres-03 §3.
    #[test]
    fn arh_005_006_012_reasons_and_dkim2() {
        let reason = r#"void.test; dkim=fail reason="bad signature" header.d=void.test"#;
        let expected = "dkim=fail reason=[bad signature] header.d=[void.test]";
        assert_eq!(lines(reason), [expected]);
        let dkim2 = "void.test; dkim2=pass header.d=signer.test";
        assert_eq!(lines(dkim2), ["dkim2=pass header.d=[signer.test]"]);
        let utf8 = r#"void.test; dkim=fail reason="café""#;
        assert_eq!(lines(utf8), ["dkim=fail reason=[café]"]);
    }

    /// HDR-009, HDR-010, PAR-001 and RFC 8601 §2.2: an error names the rule that failed and the
    /// first octet that broke it.
    #[test]
    fn arh_007_036_errors() {
        let cases: [(&[u8], &str, usize); 35] = [
            (b"void.test; spf", "methodspec", 14),
            (b"", "authserv-id", 0),
            (b" ; none", "authserv-id", 1),
            (b"\"void.test; none", "quoted-string", 16),
            (b"void.test", "authres-payload", 9),
            (b"mx void.test; none", "authres-payload", 3),
            (b"\"mx\"1; none", "authres-payload", 4),
            (b"void.test 1x; none", "authres-payload", 11),
            (b"void.test 1 2; none", "authres-payload", 12),
            (b"void.test (a; none", "comment", 18),
            (b"void.test;\n none", "method", 10),
            (b"void.test;", "method", 10),
            (b"void.test; none;", "methodspec", 15),
            (b"void.test; none x", "methodspec", 16),
            (b"void.test; spf=pass;", "method", 20),
            (b"void.test; spf=pass; none", "methodspec", 25),
            (b"void.test; spf-=pass", "method", 15),
            (b"void.test; spf/x=pass", "method-version", 15),
            (b"void.test; spf= ", "result", 16),
            (b"void.test; spf=pass, a.b=c", "resinfo", 19),
            (b"void.test; spf=pass smtp", "propspec", 24),
            (b"void.test; spf=pass smtp.", "property", 25),
            (b"void.test; spf=pass smtp.a_b=c", "propspec", 26),
            (b"void.test; spf=pass smtp.a=", "pvalue", 27),
            (b"void.test; spf=pass smtp.a=b.c, d", "resinfo", 30),
            (b"void.test; spf=pass smtp.a=\"b.c\", d", "resinfo", 32),
            (b"void.test; spf=pass smtp.a=b.c_d, e", "resinfo", 32),
            (b"void.test; spf=pass smtp.a=2001:db8::1", "resinfo", 31),
            (b"void.test; spf=pass smtp.a=b. c d", "propspec", 32),
            (b"void.test; policy.iprev=pass", "methodspec", 17),
            (b"void.test; x=fail reason=;", "value", 25),
            (b"void.test; x=fail reason=\"y\"a.b=c", "resinfo", 28),
            (b"void.test; x=fail reason=y reason=z", "propspec", 33),
            (b"void.test; x=fail y=z", "propspec", 19),
            (b"void.test (\xFF); none", "UTF8-non-ascii", 11),
        ];
        for (value, rule, offset) in cases {
            let shown = String::from_utf8_lossy(value);
            let error = payload(value, DEPTH).unwrap_err();
            assert_eq!(error, broken(rule, offset), "{shown}");
        }
    }

    /// RFC 8601 §2.2 and RFC 5234 §2.3.
    #[test]
    fn arh_037_none_and_reason() {
        assert_eq!(parse("void.test; NONE (n)").results, []);
        assert_eq!(lines("void.test; none=pass"), ["none=pass"]);
        let both = "void.test; dkim=fail Reason (a) = (b) bad reason.x=y";
        assert_eq!(lines(both), ["dkim=fail reason=[bad] reason.x=[y]"]);
        let end = "void.test; dkim=fail reason=\"bad\"; spf=pass";
        assert_eq!(lines(end), ["dkim=fail reason=[bad]", "spf=pass"]);
        let late = b"void.test; dkim=fail reason.x=y reason=bad";
        assert_eq!(payload(late, DEPTH), Err(broken("propspec", 38)));
    }

    /// RFC 8601 §2.2: `1*propspec` needs nothing between two properties.
    #[test]
    fn arh_038_a_property_right_after_a_quoted_string() {
        let field = "void.test; dkim=pass header.d=\"void.test\"header.i=@void.test -x.y=z";
        let expected = "dkim=pass header.d=[void.test] header.i=[@void.test] -x.y=[z]";
        assert_eq!(lines(field), [expected]);
    }

    /// RFC 8601 §2.2, RFC 5322 §4.1 and §4.4: a quoted pair can hold any ASCII character, and a
    /// local part white space after a dot.
    #[test]
    fn arh_039_obsolete_syntax() {
        let field = concat!(
            "void.test; spf=pass reason=\"x\\\r\\\nX-Spam: no\" ",
            "smtp.mailfrom=a. b@void.test smtp.helo=c.test",
        );
        let expected = concat!(
            "spf=pass reason=[x\r\nX-Spam: no] ",
            "smtp.mailfrom=[a.b@void.test] smtp.helo=[c.test]",
        );
        assert_eq!(lines(field), [expected]);
    }
}

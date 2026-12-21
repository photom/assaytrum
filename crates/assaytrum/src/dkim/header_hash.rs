//! The DKIM header hash input (RFC 6376 §3.7, as erratum 5252 corrects it): the fields that
//! the names in `h=` select, from the bottom of the header section up (§5.4), then the
//! DKIM-Signature field itself with its `b=` value deleted and no CRLF (HCN-003, HCN-004).

use std::collections::BTreeMap;

use crate::canonical::header::{HeaderMode, write_field};
use crate::header::section::{HeaderLine, LineKind, split};
use crate::tags::Tag;
use crate::tags::canon::Algorithm;

/// The DKIM-Signature field whose header hash input is built.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Signature<'a> {
    /// Its index among the lines of the header section.
    pub(crate) line: usize,
    /// The names of its `h=` tag, in order.
    pub(crate) names: &'a [&'a [u8]],
    /// Its `b=` tag, as ranges into the field value, from the tag-list parser (HDR-006).
    pub(crate) b_tag: &'a Tag,
    /// The header canonicalization of its `c=` tag (RFC 6376 §3.4).
    pub(crate) header: Algorithm,
}

/// What a name in `h=` selected (DKV-011).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Pick {
    /// A field, by its index among the lines of the header section.
    Field(usize),
    /// The signature's own field, which counts as an instance like any other (HCN-004).
    OwnField,
    /// No field of that name is left, so the name adds nothing (RFC 6376 §5.4).
    NoneLeft,
}

/// Appends the header hash input of `signature` to `output`, and gives what each name in
/// `h=` selected, in `h=` order. `lines` come from splitting `input`. Gives `None` and appends
/// nothing when the input can't be built: the name of any field, or any part of a field that
/// `h=` selects, lies outside `input`, the signature's line is no header field, or its `b=` tag
/// doesn't fit its value.
pub(crate) fn hash_input(
    input: &[u8],
    lines: &[HeaderLine],
    signature: &Signature<'_>,
    output: &mut Vec<u8>,
) -> Option<Vec<Pick>> {
    let mode = header_mode(signature.header);
    // The input is built apart and appended at the end, so a failure appends nothing.
    let mut hashed = Vec::new();
    let own = Some(signature.line);
    let picks = write_selected((input, lines), (signature.names, own), mode, &mut hashed)?;
    let emptied = emptied_field(input, lines.get(signature.line)?, signature.b_tag)?;
    write_signature_field(&emptied, mode, &mut hashed)?;
    output.extend_from_slice(&hashed);
    Some(picks)
}

/// The header hash input of a DKIM-Signature field being created: the fields that `names`
/// select in `input`, split into `lines`, then `created`, the raw field with `b=` empty and its
/// CRLF, all in the canonicalization `header` (RFC 6376 §3.7), with what each name selected,
/// in order. The field is in no line of `input`, so no name selects it. `None` when the input
/// can't be built: the name or a part of a selected field lies outside `input`, or `created`
/// starts with no header field.
pub(crate) fn created_input(
    (input, lines): (&[u8], &[HeaderLine]),
    names: &[&[u8]],
    created: &[u8],
    header: Algorithm,
) -> Option<(Vec<u8>, Vec<Pick>)> {
    let mode = header_mode(header);
    let mut hashed = Vec::new();
    let picks = write_selected((input, lines), (names, None), mode, &mut hashed)?;
    write_signature_field(created, mode, &mut hashed)?;
    Some((hashed, picks))
}

/// The header canonicalization of `algorithm`.
fn header_mode(algorithm: Algorithm) -> HeaderMode {
    match algorithm {
        Algorithm::Simple => HeaderMode::Simple,
        Algorithm::Relaxed => HeaderMode::Relaxed,
    }
}

/// Appends to `hashed` the fields that `names` select in `input`, split into `lines`, each in
/// `mode`, and gives what each name selected. `own` is the line of the signature's own field,
/// which a name can select (HCN-004), or `None` for a field being created.
fn write_selected(
    (input, lines): (&[u8], &[HeaderLine]),
    (names, own): (&[&[u8]], Option<usize>),
    mode: HeaderMode,
    hashed: &mut Vec<u8>,
) -> Option<Vec<Pick>> {
    let mut fields = fields_by_name(input, lines)?;
    let mut picks = Vec::with_capacity(names.len());
    for name in names {
        // RFC 6376 §5.4: each name takes the lowest field of that name not yet taken.
        let lowest = match fields.get_mut(name.to_ascii_lowercase().as_slice()) {
            Some(indices) => indices.pop(),
            None => None,
        };
        let pick = match lowest {
            Some(index) if Some(index) == own => Pick::OwnField,
            Some(index) => Pick::Field(index),
            None => Pick::NoneLeft,
        };
        if let Some(line) = picked_line(lines, own, pick)
            && !write_field(input, line, mode, hashed)
        {
            return None;
        }
        picks.push(pick);
    }
    Some(picks)
}

/// Appends the signature field that starts `field`, raw with its CRLF, in `mode` and without
/// the CRLF (RFC 6376 §3.7). `None` when `field` starts with no header field.
fn write_signature_field(field: &[u8], mode: HeaderMode, hashed: &mut Vec<u8>) -> Option<()> {
    let section = split(field);
    let mut form = Vec::new();
    if !write_field(field, section.lines().first()?, mode, &mut form) {
        return None;
    }
    hashed.extend_from_slice(form.strip_suffix(b"\r\n")?);
    Some(())
}

/// The lines of each field name, lowercased (HDR-002), in header order, so the last index of a
/// name is its lowest field. A malformed line has no name, so it is in no list (HCN-006).
/// `None` when a name lies outside `input`, because a name in `h=` could select that field.
pub(super) fn fields_by_name(
    input: &[u8],
    lines: &[HeaderLine],
) -> Option<BTreeMap<Vec<u8>, Vec<usize>>> {
    let mut fields: BTreeMap<Vec<u8>, Vec<usize>> = BTreeMap::new();
    for (index, line) in lines.iter().enumerate() {
        let LineKind::Field { name, .. } = &line.kind else {
            continue;
        };
        let key = input.get(name.clone())?.to_ascii_lowercase();
        match fields.get_mut(&key) {
            Some(indices) => indices.push(index),
            None => {
                fields.insert(key, vec![index]);
            }
        }
    }
    Some(fields)
}

/// The line that `pick` selected, the signature's own line being `own`.
fn picked_line(lines: &[HeaderLine], own: Option<usize>, pick: Pick) -> Option<&HeaderLine> {
    match pick {
        Pick::Field(index) => lines.get(index),
        Pick::OwnField => lines.get(own?),
        Pick::NoneLeft => None,
    }
}

/// The raw bytes of the signature field `line` with the value of its `b=` tag and the white
/// space around that value deleted (RFC 6376 §3.7). The deletion runs from the octet after the
/// equals sign over the value and the FWS after it, up to the semicolon or the end of the field
/// value. A bare CR or LF is no white space (HDR-012), so it stays.
fn emptied_field(input: &[u8], line: &HeaderLine, b_tag: &Tag) -> Option<Vec<u8>> {
    let LineKind::Field { value, .. } = &line.kind else {
        return None;
    };
    let field_value = input.get(value.clone())?;
    // The ranges come from parsing this value, folds included, so the name reads `b`.
    if field_value.get(b_tag.name.clone())? != b"b" {
        return None;
    }
    // Only FWS comes between the tag name and the equals sign (RFC 6376 §3.2).
    let mut start = b_tag.name.end;
    while *field_value.get(start)? != b'=' {
        start += 1;
    }
    start += 1;
    let mut end = b_tag.value.end;
    loop {
        match field_value.get(end..) {
            Some([b' ' | b'\t', ..]) => end += 1,
            Some([b'\r', b'\n', b' ' | b'\t', ..]) => end += 3,
            _ => break,
        }
    }
    let mut emptied = Vec::new();
    emptied.extend_from_slice(input.get(line.raw.start..value.start + start)?);
    emptied.extend_from_slice(input.get(value.start + end..line.raw.end)?);
    Some(emptied)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::Pick::{Field, NoneLeft, OwnField};
    use super::{Pick, Signature, hash_input};
    use crate::base64;
    use crate::crypto::ed25519::PublicKey;
    use crate::crypto::rsa;
    use crate::crypto::{HashAlgorithm, HashState};
    use crate::header::section::{LineKind, split};
    use crate::tags::canon::canonicalization;
    use crate::tags::fields::names;
    use crate::tags::{Grammar, TagList};

    /// The fields below S in the DKIM header hash section.
    const REST: &str = "From: a@void.test\r\nTo: b@void.test\r\nSubject: Hi\r\n";
    const BH: &str = "frcCV1k9oG9oKj3dpUqdJg1PxRT2RSN/XKdLCPjaYaY=";
    const S_HEAD: &str = "DKIM-Signature: v=1; a=ed25519-sha256; c=";
    const S_TAGS: &str = "; d=void.test; s=s;\r\n h=";
    const S_END: &str = ";\r\n b=AAAA\r\n";
    const SIG_HEAD: &str = "DKIM-Signature: v=1; a=ed25519-sha256; c=relaxed; d=void.test; s=";
    const SIG_H: &str = ";\r\n h=";
    const SIG_BH: &str = "; bh=frcCV1k9oG9oKj3dpUqdJg1PxRT2RSN/XKdLCPjaYaY=; b=";
    const RELAXED_HEAD: &str = "dkim-signature:v=1; a=ed25519-sha256; c=relaxed; d=void.test; s=";
    const FROM: &str = "from:a@void.test\r\n";

    /// S of the DKIM header hash section, with `c=`, `h=`, and `z_tag` before `bh=`, then
    /// `after`.
    fn section_s(c_tag: &str, h_tag: &str, z_tag: &str, after: &str) -> Vec<u8> {
        let parts = [
            S_HEAD, c_tag, S_TAGS, h_tag, "; ", z_tag, "bh=", BH, S_END, after,
        ];
        parts.concat().into_bytes()
    }

    /// A signature of the section on DKIM-Signature fields in `h=`.
    fn sig(selector: &str, h_tag: &str, b_tag: &str) -> String {
        let parts = [SIG_HEAD, selector, SIG_H, h_tag, SIG_BH, b_tag, "\r\n"];
        parts.concat()
    }

    /// The `relaxed` form of [`sig`] with an empty `b=` and no CRLF.
    fn relaxed(selector: &str, h_tag: &str) -> String {
        let parts = [RELAXED_HEAD, selector, "; h=", h_tag, SIG_BH];
        parts.concat()
    }

    /// S2, S1 and From, top to bottom, with `h_tag` in S2.
    fn s2_s1_from(h_tag: &str) -> Vec<u8> {
        let s2 = sig("new", h_tag, "BBBB");
        let s1 = sig("old", "From", "AAAA");
        let parts = [s2.as_str(), &s1, "From: a@void.test\r\n"];
        parts.concat().into_bytes()
    }

    /// The header hash input of the signature on line `own` of `input` as text, and the picks.
    fn text(input: &[u8], own: usize) -> (String, Vec<Pick>) {
        let mut output = Vec::new();
        let picks = run(input, own, input.len(), &mut output).unwrap();
        (String::from_utf8(output).unwrap(), picks)
    }

    /// Runs `hash_input` for the signature on line `own` of `input`, with the lines of `input`
    /// and only its first `cut` octets.
    pub(crate) fn run(
        input: &[u8],
        own: usize,
        cut: usize,
        output: &mut Vec<u8>,
    ) -> Option<Vec<Pick>> {
        let section = split(input);
        let lines = section.lines();
        let LineKind::Field { value, .. } = &lines[own].kind else {
            panic!("line {own} is malformed");
        };
        let field = &input[value.clone()];
        // The grammar of every DKIM-Signature field at verification (HDR-006).
        let list = TagList::parse(field, Grammar::DkimUtf8).unwrap();
        let (mut h_value, mut b_tag, mut c_value) = (None, None, None);
        for tag in list.tags() {
            match &field[tag.name.clone()] {
                b"h" => h_value = Some(&field[tag.value.clone()]),
                b"b" => b_tag = Some(tag),
                b"c" => c_value = Some(&field[tag.value.clone()]),
                _ => {}
            }
        }
        let h_value = h_value.unwrap();
        let mut selected = Vec::new();
        for range in names(h_value).unwrap() {
            selected.push(&h_value[range]);
        }
        let signature = Signature {
            line: own,
            names: &selected,
            b_tag: b_tag.unwrap(),
            header: canonicalization(c_value).unwrap().header,
        };
        hash_input(&input[..cut], lines, &signature, output)
    }

    #[test]
    fn can_180_the_named_fields_then_the_signature_with_b_empty() {
        let input = section_s("relaxed", "From:Subject", "", REST);
        let expected = concat!(
            "from:a@void.test\r\nsubject:Hi\r\ndkim-signature:v=1; a=ed25519-sha256; ",
            "c=relaxed; d=void.test; s=s; h=From:Subject; ",
            "bh=frcCV1k9oG9oKj3dpUqdJg1PxRT2RSN/XKdLCPjaYaY=; b=",
        );
        let (bytes, picks) = text(&input, 0);
        assert_eq!(bytes, expected);
        assert_eq!(picks, [Field(1), Field(3)]);
        let mut state = HashState::new(HashAlgorithm::Sha256);
        state.update(bytes.as_bytes());
        let hash = base64::decode(b"w4hua3XgOJtCawwuWXVZDypIn8m7jqhEeG/EgD2y/OI=").unwrap();
        assert_eq!(state.finish().as_bytes(), hash);
    }

    /// The header section of RFC 8463 Appendix A.3, which published data keeps with its own
    /// names (ADR 0039).
    pub(crate) const RFC_8463: &str = concat!(
        "DKIM-Signature: v=1; a=ed25519-sha256; c=relaxed/relaxed;\r\n",
        " d=football.example.com; i=@football.example.com;\r\n",
        " q=dns/txt; s=brisbane; t=1528637909; h=from : to :\r\n",
        " subject : date : message-id : from : subject : date;\r\n",
        " bh=2jUSOH9NhtVGCQWNr9BrIAPreKQjO6Sn7XIkfJVOzv8=;\r\n",
        " b=/gCrinpcQOoIfuHNQIbq4pgh9kyIK3AQUdt9OdqQehSwhEIug4D11Bus\r\n",
        " Fa3bT3FY5OsU7ZbnKELq+eXdp1Q1Dw==\r\n",
        "DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed;\r\n",
        " d=football.example.com; i=@football.example.com;\r\n",
        " q=dns/txt; s=test; t=1528637909; h=from : to : subject :\r\n",
        " date : message-id : from : subject : date;\r\n",
        " bh=2jUSOH9NhtVGCQWNr9BrIAPreKQjO6Sn7XIkfJVOzv8=;\r\n",
        " b=F45dVWDfMbQDGHJFlXUNB2HKfbCeLRyhDXgFpEL8GwpsRe0IeIixNTe3\r\n",
        " DhCVlUrSjV4BwcVcOF6+FF3Zo9Rpo1tFOeS9mPYQTnGdaSGsgeefOsk2Jz\r\n",
        " dA+L10TeYt9BgDfQNZtKdN1WO//KgIqXP7OdEFE4LjFYNcUxZQ4FADY+8=\r\n",
        "From: Joe SixPack <joe@football.example.com>\r\n",
        "To: Suzie Q <suzie@shopping.example.net>\r\n",
        "Subject: Is dinner ready?\r\n",
        "Date: Fri, 11 Jul 2003 21:00:37 -0700 (PDT)\r\n",
        "Message-ID: <20030712040037.46341.5F8J@football.example.com>\r\n",
    );

    /// The body of RFC 8463 Appendix A.3, whose last line a blank line follows.
    pub(crate) const RFC_8463_BODY: &str =
        "Hi.\r\n\r\nWe lost the game.  Are you hungry yet?\r\n\r\nJoe.\r\n\r\n";

    /// The `b=` value of the RSA signature of RFC 8463 Appendix A.3.
    pub(crate) const RFC_8463_RSA_B: &str = concat!(
        "F45dVWDfMbQDGHJFlXUNB2HKfbCeLRyhDXgFpEL8GwpsRe0IeIixNTe3",
        "DhCVlUrSjV4BwcVcOF6+FF3Zo9Rpo1tFOeS9mPYQTnGdaSGsgeefOsk2Jz",
        "dA+L10TeYt9BgDfQNZtKdN1WO//KgIqXP7OdEFE4LjFYNcUxZQ4FADY+8=",
    );

    /// The SHA-256 hash of the header hash input of the signature on line `own` of the header
    /// section of RFC 8463 Appendix A.3.
    pub(crate) fn rfc_8463_digest(own: usize) -> [u8; 32] {
        let mut input = Vec::new();
        run(RFC_8463.as_bytes(), own, RFC_8463.len(), &mut input).unwrap();
        let mut state = HashState::new(HashAlgorithm::Sha256);
        state.update(&input);
        state.finish().as_bytes().try_into().unwrap()
    }

    /// RFC 8463 §3 and Appendix A: the Ed25519 signature of A.3 is the signature of the
    /// SHA-256 hash of its header hash input, under the public key of A.2.
    #[test]
    fn key_037_the_ed25519_signature_of_rfc_8463_verifies() {
        let digest = rfc_8463_digest(0);
        let public = base64::decode(b"11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo=").unwrap();
        let key = PublicKey::from_bytes(&public).unwrap();
        let b_value = concat!(
            "/gCrinpcQOoIfuHNQIbq4pgh9kyIK3AQUdt9OdqQehSwhEIug4D11Bus",
            "Fa3bT3FY5OsU7ZbnKELq+eXdp1Q1Dw==",
        );
        let signature = base64::decode(b_value.as_bytes()).unwrap();
        assert!(key.verify(&digest, &signature));
    }

    /// RFC 6376 §3.3.1, RFC 8017 §8.2.2 and RFC 8463 Appendix A: the RSA signature of A.3 is
    /// the RSASSA-PKCS1-v1_5 signature of the SHA-256 hash of its header hash input, under the
    /// RSA key of A.2. No signature with a bit of one octet changed, or cut short, verifies.
    #[test]
    fn key_048_the_rsa_signature_of_rfc_8463_verifies() {
        let digest = rfc_8463_digest(1);
        let der = base64::decode(rsa::tests::RFC_8463.as_bytes()).unwrap();
        let key = rsa::PublicKey::new(&rsa::KeyData::decode(&der).unwrap()).unwrap();
        let signature = base64::decode(RFC_8463_RSA_B.as_bytes()).unwrap();
        assert!(key.verify_sha256(&digest, &signature));
        for at in 0..signature.len() {
            let mut changed = signature.clone();
            changed[at] ^= 1 << (at % 8);
            assert!(!key.verify_sha256(&digest, &changed), "octet {at}");
        }
        assert!(!key.verify_sha256(&digest, &signature[1..]));
        let mut other = digest;
        other[0] ^= 1;
        assert!(!key.verify_sha256(&other, &signature));
    }

    #[test]
    fn can_181_simple_deletes_the_b_value_and_the_white_space_around_it() {
        let field = concat!(
            "DKIM-Signature: v=1; a=ed25519-sha256; d=void.test; s=s; h=From;\r\n",
            " bh=frcCV1k9oG9oKj3dpUqdJg1PxRT2RSN/XKdLCPjaYaY=; b= AAAA\r\n BBBB ; t=1\r\n",
        );
        let expected = concat!(
            "From: a@void.test\r\nDKIM-Signature: v=1; a=ed25519-sha256; d=void.test; s=s; ",
            "h=From;\r\n bh=frcCV1k9oG9oKj3dpUqdJg1PxRT2RSN/XKdLCPjaYaY=; b=; t=1",
        );
        let input = [field, REST].concat();
        assert_eq!(text(input.as_bytes(), 0).0, expected);
    }

    #[test]
    fn can_182_a_b_inside_another_value_stays() {
        let input = section_s("relaxed", "From:Subject", "z=Subject:b=3D1; ", REST);
        let end = ["z=Subject:b=3D1; bh=", BH, "; b="].concat();
        assert!(text(&input, 0).0.ends_with(&end));
    }

    #[test]
    fn can_183_a_name_with_no_field_left_adds_nothing() {
        let h_tag = "From:Subject:Subject:Reply-To";
        let (bytes, picks) = text(&section_s("relaxed", h_tag, "", REST), 0);
        let start = "from:a@void.test\r\nsubject:Hi\r\ndkim-signature:";
        let end = ["h=", h_tag, "; bh=", BH, "; b="].concat();
        assert!(bytes.starts_with(start));
        assert!(bytes.ends_with(&end));
        assert_eq!(picks, [Field(1), Field(3), NoneLeft, NoneLeft]);
    }

    #[test]
    fn can_184_instances_go_from_the_bottom_up() {
        let received = "Received: <A>\r\nReceived: <B>\r\nReceived: <C>\r\nFrom: a@void.test\r\n";
        let (bytes, picks) = text(
            &section_s("relaxed", "From:Received:Received", "", received),
            0,
        );
        let start = "from:a@void.test\r\nreceived:<C>\r\nreceived:<B>\r\n";
        assert!(bytes.starts_with(start));
        assert!(!bytes.contains("<A>"));
        assert_eq!(picks, [Field(4), Field(3), Field(2)]);
    }

    #[test]
    fn can_185_names_match_without_regard_to_case() {
        let (bytes, picks) = text(
            &section_s("simple/simple", "FROM", "", "fROM: a@void.test\r\n"),
            0,
        );
        let start = "fROM: a@void.test\r\nDKIM-Signature: v=1;";
        assert!(bytes.starts_with(start));
        assert_eq!(picks, [Field(1)]);
    }

    #[test]
    fn can_188_simple_keeps_the_white_space_before_the_equals_sign() {
        let field = concat!(
            "DKIM-Signature: v=1; a=ed25519-sha256; d=void.test; s=s; h=From;\r\n",
            " bh=frcCV1k9oG9oKj3dpUqdJg1PxRT2RSN/XKdLCPjaYaY=; b =\r\n AAAA ",
        );
        let expected = concat!(
            "From: a@void.test\r\nDKIM-Signature: v=1; a=ed25519-sha256; d=void.test; s=s; ",
            "h=From;\r\n bh=frcCV1k9oG9oKj3dpUqdJg1PxRT2RSN/XKdLCPjaYaY=; b =",
        );
        let input = [REST, field].concat();
        let (bytes, picks) = text(input.as_bytes(), 3);
        assert_eq!(bytes, expected);
        assert_eq!(picks, [Field(0)]);
    }

    /// RFC 6376 §3.7 (HCN-003) and ADR 0004. A name outside the input gives `None`, and the
    /// output keeps what it held.
    #[test]
    fn can_189_a_name_outside_the_input_gives_nothing() {
        let input = section_s("relaxed", "From", "", REST);
        let cut = input.len() - "ject: Hi\r\n".len();
        let mut output = b"kept".to_vec();
        assert_eq!(run(&input, 0, cut, &mut output), None);
        assert_eq!(output, b"kept");
    }

    #[test]
    fn can_200_an_older_signature_is_a_field_like_any_other() {
        let h_tag = "From:DKIM-Signature";
        let (bytes, picks) = text(&s2_s1_from(h_tag), 0);
        let s1 = relaxed("old", "From") + "AAAA\r\n";
        let parts = [FROM, &s1, &relaxed("new", h_tag)];
        assert_eq!(bytes, parts.concat());
        assert_eq!(picks, [Field(2), Field(1)]);
    }

    #[test]
    fn can_201_a_name_beyond_the_older_signatures_selects_the_own_field() {
        let h_tag = "From:DKIM-Signature:DKIM-Signature";
        let (bytes, picks) = text(&s2_s1_from(h_tag), 0);
        let s1 = relaxed("old", "From") + "AAAA\r\n";
        let s2 = relaxed("new", h_tag) + "BBBB\r\n";
        let parts = [FROM, &s1, &s2, &relaxed("new", h_tag)];
        assert_eq!(bytes, parts.concat());
        assert_eq!(picks, [Field(2), Field(1), OwnField]);
    }

    #[test]
    fn can_202_a_moved_signature_leaves_the_own_field_lowest() {
        let h_tag = "From:DKIM-Signature";
        let s1 = sig("old", "From", "AAAA");
        let s2 = sig("new", h_tag, "BBBB");
        let input = [s1.as_str(), &s2, "From: a@void.test\r\n"].concat();
        let (bytes, picks) = text(input.as_bytes(), 1);
        let s2 = relaxed("new", h_tag) + "BBBB\r\n";
        let parts = [FROM, &s2, &relaxed("new", h_tag)];
        assert_eq!(bytes, parts.concat());
        assert_eq!(picks, [Field(2), OwnField]);
    }

    #[test]
    fn can_262_no_name_selects_a_malformed_line() {
        let fields = "Subject: Hi\r\nnot a field\r\nFrom: a@void.test\r\n";
        let (bytes, picks) = text(&section_s("relaxed", "From:Subject", "", fields), 0);
        let start = "from:a@void.test\r\nsubject:Hi\r\ndkim-signature:";
        assert!(bytes.starts_with(start));
        assert_eq!(picks, [Field(3), Field(1)]);
    }

    #[test]
    fn can_266_a_signature_at_the_end_of_the_input_gets_no_crlf() {
        let field = section_s("relaxed", "From:Subject", "", "");
        let unterminated = &field[..field.len() - 2];
        let at_end = text(&[REST.as_bytes(), unterminated].concat(), 3);
        let on_top = text(&section_s("relaxed", "From:Subject", "", REST), 0);
        assert_eq!(at_end.0, on_top.0);
        assert_eq!(at_end.1, [Field(0), Field(2)]);
    }
}

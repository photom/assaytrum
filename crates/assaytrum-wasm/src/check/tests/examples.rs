//! The examples of the page (DEM-011) and the messages of its tests, signed here and written to
//! `demo/src/examples.json` and `demo/test/messages.json`.

use std::path::PathBuf;

use assaytrum::{
    BodyRevision, Dkim2Signer, Dkim2Signing, DkimSigning, FieldRevision, MemorySigner, Revision,
    SignerStatement, Signing, SigningOptions, SigningOutcome, VerificationTime,
};

use super::CheckInput;

/// The private keys of RFC 8032 §7.1, Test 1 and Test 2. Test 1 is also the key of RFC 8463
/// Appendix A.
const KEYS: [&str; 2] = [
    "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
    "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
];
/// The SPF record of `void.test`.
const VOID_SPF: &str = "void.test. TXT \"v=spf1 ip4:192.0.2.1 -all\"\n";
/// The key record of `void.test`, with the public key of Test 1, and its DMARC record.
const VOID: &str = "lunch._domainkey.void.test. TXT \"k=ed25519; p=11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo=\"\n\
    _dmarc.void.test. TXT \"v=DMARC1; p=reject\"\n";
/// The SPF record of `lists.test`.
const LISTS_SPF: &str = "lists.test. TXT \"v=spf1 ip4:198.51.100.7 -all\"\n";
/// The key record of `lists.test`, with the public key of Test 2.
const LISTS_KEY: &str = "list._domainkey.lists.test. TXT \"k=ed25519; p=PUAXw+hDiVqStwqnTRt+vJyYLM8uxJaMwM1V8Sr0Zgw=\"\n";
/// The records of `one.test` and of `news.void.test`, whose keys are that of `void.test`.
const OTHERS: &str = "lunch._domainkey.one.test. TXT \"k=ed25519; p=11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo=\"\n\
    lunch._domainkey.news.void.test. TXT \"k=ed25519; p=11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo=\"\n";
/// The envelope of the messages that the list sends: the client IP address, the HELO name, MAIL
/// FROM and RCPT TO.
const FROM_LIST: [&str; 4] = [
    "198.51.100.7",
    "mx.lists.test",
    "lunch-bounces@lists.test",
    "bob@next.test",
];
/// The envelope of the message that Alice sends to Bob.
const FROM_ALICE: [&str; 4] = [
    "192.0.2.1",
    "mail.void.test",
    "alice@void.test",
    "bob@next.test",
];
/// The message that Alice sends to the list.
const TO_LIST: &str = "From: Alice <alice@void.test>\r\nTo: lunch@lists.test\r\n\
    Subject: Lunch on Friday\r\nDate: Fri, 15 Jan 2027 08:00:00 +0000\r\n\
    Message-ID: <1@void.test>\r\n\r\nSee you at noon.\r\n";
/// The time of signing. The page checks the examples as of a minute later.
const SIGNED_AT: u64 = 1_800_000_000;

/// One example of the page.
pub struct Example {
    /// The name that the page knows it by.
    pub id: &'static str,
    /// The message.
    pub message: String,
    envelope: [&'static str; 4],
    records: String,
}

impl Example {
    /// The input that the page makes from the example.
    pub fn input(&self) -> CheckInput {
        let [client_ip, helo, mail_from, rcpt_to] = self.envelope;
        let mut input = CheckInput::new(SIGNED_AT + 60);
        input.client_ip = Some(client_ip.to_owned());
        input.helo = Some(helo.to_owned());
        input.mail_from = Some(mail_from.to_owned());
        input.rcpt_to = vec![rcpt_to.to_owned()];
        input.records = self.records.clone();
        input
    }

    /// The example as a JSON object. Its texts are printable ASCII with tabs, CR and LF, which
    /// Rust escapes as JSON does.
    fn json(&self) -> String {
        let [client_ip, helo, mail_from, rcpt_to] = self.envelope;
        let members = [
            format!("\"id\": {:?}", self.id),
            format!("\"message\": {:?}", self.message),
            format!("\"clientIp\": {client_ip:?}"),
            format!("\"helo\": {helo:?}"),
            format!("\"mailFrom\": {mail_from:?}"),
            format!("\"rcptTo\": {rcpt_to:?}"),
            format!("\"records\": {:?}", self.records),
            format!("\"time\": {}", SIGNED_AT + 60),
        ];
        format!("  {{\n    {}\n  }}", members.join(",\n    "))
    }
}

/// `message` below the fields that signing adds to it.
fn signed(
    keys: &MemorySigner,
    dkim: Vec<DkimSigning>,
    dkim2: Option<Dkim2Signing>,
    message: &str,
) -> String {
    let mut options = SigningOptions::new(VerificationTime::from_unix_seconds(SIGNED_AT).unwrap());
    options.dkim = dkim;
    options.dkim2 = dkim2;
    let mut signing = Signing::new(options).unwrap();
    signing.whole_message(message.as_bytes()).unwrap();
    for request in signing.take_requests() {
        let signature = keys.sign_now(&request, None);
        signing.answer(request.id, signature).unwrap();
    }
    let results = signing.take_results().unwrap();
    let mut signed = String::new();
    for outcome in [results.dkim2, results.dkim] {
        match outcome {
            Some(SigningOutcome::Written(fields)) => {
                for field in fields {
                    let value = str::from_utf8(field.value()).unwrap();
                    signed.push_str(&format!("{}:{value}\r\n", field.name()));
                }
            }
            Some(SigningOutcome::Stopped(error)) => panic!("{error}"),
            None => {}
        }
    }
    signed + message
}

/// DKIM2 signing for `domain`, which sends the message with MAIL FROM and RCPT TO of `envelope`.
fn hop(domain: &str, signer: Dkim2Signer, [.., mail_from, rcpt_to]: [&str; 4]) -> Dkim2Signing {
    let mut signing = Dkim2Signing::new(domain.to_owned(), vec![vec![signer]]);
    signing.mail_from = Some(format!("<{mail_from}>").into_bytes());
    signing.rcpt_to = vec![format!("<{rcpt_to}>").into_bytes()];
    signing
}

/// The octets that `hex` writes.
fn key(hex: &str) -> [u8; 32] {
    let mut key = [0; 32];
    for (place, octet) in key.iter_mut().enumerate() {
        *octet = u8::from_str_radix(hex.get(2 * place..2 * place + 2).unwrap(), 16).unwrap();
    }
    key
}

/// A signer with the keys of `void.test` and `lists.test`.
fn signer() -> (MemorySigner, SignerStatement, SignerStatement) {
    let mut keys = MemorySigner::new();
    let void = keys.add_ed25519_key(&key(KEYS[0])).unwrap();
    let lists = keys.add_ed25519_key(&key(KEYS[1])).unwrap();
    (keys, void, lists)
}

/// The three examples, in the order of their buttons.
pub fn examples() -> Vec<Example> {
    let (keys, void, lists) = signer();
    let dkim = vec![DkimSigning::new(
        "void.test".to_owned(),
        b"lunch".to_vec(),
        void.clone(),
    )];
    let author = Dkim2Signer::new(b"lunch".to_vec(), void);
    let list = Dkim2Signer::new(b"list".to_vec(), lists);
    let changed = signed(&keys, dkim.clone(), None, TO_LIST) + "-- \r\nLunch list, lists.test\r\n";

    let to_bob = TO_LIST.replace("lunch@lists.test", "Bob <bob@next.test>");
    let direct = hop("void.test", author.clone(), FROM_ALICE);
    let direct = signed(&keys, dkim.clone(), Some(direct), &to_bob);

    let [client_ip, helo, mail_from, _] = FROM_ALICE;
    let sent = hop(
        "void.test",
        author,
        [client_ip, helo, mail_from, "lunch@lists.test"],
    );
    let sent = signed(&keys, dkim, Some(sent), TO_LIST);
    let subject = FieldRevision::new("Subject".to_owned(), vec![b" Lunch on Friday".to_vec()]);
    let mut revision = Revision::default();
    revision.header_fields = vec![subject];
    let mut forwarded = hop("lists.test", list, FROM_LIST);
    forwarded.revision = Some(revision);
    let sent = sent.replace("Subject: Lunch", "Subject: [Lunch] Lunch");
    let forwarded = signed(&keys, Vec::new(), Some(forwarded), &sent);

    vec![
        Example {
            id: "mailing-list",
            message: changed,
            envelope: FROM_LIST,
            records: format!("{LISTS_SPF}{VOID}"),
        },
        Example {
            id: "passes",
            message: direct,
            envelope: FROM_ALICE,
            records: format!("{VOID_SPF}{VOID}"),
        },
        Example {
            id: "dkim2-forwarder",
            message: forwarded,
            envelope: FROM_LIST,
            records: format!("{LISTS_SPF}{LISTS_KEY}{VOID}"),
        },
    ]
}

/// The messages of the page's tests. One has three DKIM signatures: the first passes for another
/// domain, the second fails, and the third passes for the domain in From (DEMO-020). The other has
/// two null recipes (DEMO-022).
fn test_messages() -> Vec<Example> {
    let (keys, void, lists) = signer();
    let changed = examples().remove(0).message;
    let list = DkimSigning::new("lists.test".to_owned(), b"list".to_vec(), lists.clone());
    let news = DkimSigning::new("news.void.test".to_owned(), b"lunch".to_vec(), void.clone());
    let first = signed(&keys, vec![list], None, &changed);
    let third = signed(&keys, vec![news], None, &changed);
    let third = third.strip_suffix(&changed).unwrap();
    let several = first.replacen("From: ", &format!("{third}From: "), 1);

    let author = Dkim2Signer::new(b"lunch".to_vec(), void.clone());
    let mut sent = ["", "", "alice@void.test", "lunch@lists.test"];
    let sent_to_list = signed(
        &keys,
        Vec::new(),
        Some(hop("void.test", author, sent)),
        TO_LIST,
    );
    let mut replaced = sent_to_list.replace("See you at noon.", "Please pay for lunch.");
    let forwarders = [
        ("lists.test", b"list".to_vec(), lists, "team@one.test"),
        ("one.test", b"lunch".to_vec(), void, "bob@next.test"),
    ];
    for (domain, selector, statement, recipient) in forwarders {
        let [.., sender] = sent;
        sent = ["", "", sender, recipient];
        let mut revision = Revision::default();
        revision.body = Some(BodyRevision::NullRecipe);
        let mut signing = hop(domain, Dkim2Signer::new(selector, statement), sent);
        signing.revision = Some(revision);
        replaced = signed(&keys, Vec::new(), Some(signing), &replaced);
    }
    let [client_ip, helo, _, rcpt_to] = FROM_LIST;
    let records = format!("{LISTS_SPF}{LISTS_KEY}{VOID}{OTHERS}");
    vec![
        Example {
            id: "three-signatures",
            message: several,
            envelope: FROM_LIST,
            records: records.clone(),
        },
        Example {
            id: "two-null-recipes",
            message: replaced,
            envelope: [client_ip, helo, "team@one.test", rcpt_to],
            records,
        },
    ]
}

/// The text of a file with `examples`.
fn file(examples: &[Example]) -> String {
    let mut objects = Vec::new();
    for example in examples {
        objects.push(example.json());
    }
    format!("[\n{}\n]\n", objects.join(",\n"))
}

/// The files of the page that this module writes, with their texts.
fn files() -> [(PathBuf, String); 2] {
    let demo = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../demo");
    [
        (demo.join("src/examples.json"), file(&examples())),
        (demo.join("test/messages.json"), file(&test_messages())),
    ]
}

/// DEMO-015, DEM-011: the page has the messages that this module signs. After a change here, run
/// `cargo test -p assaytrum-wasm write_the_examples -- --ignored`.
#[test]
fn demo_015_the_page_has_the_signed_examples() {
    for (path, text) in files() {
        assert_eq!(std::fs::read_to_string(path).unwrap(), text);
    }
}

/// Writes the messages for the page and its tests.
#[test]
#[ignore = "writes demo/src/examples.json and demo/test/messages.json"]
fn write_the_examples() {
    for (path, text) in files() {
        std::fs::write(path, text).unwrap();
    }
}

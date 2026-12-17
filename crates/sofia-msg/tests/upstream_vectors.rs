//! Test vectors ported from upstream `test_msg.c`.
//!
//! Upstream `test_inlined.c` only re-includes generated test prototypes with
//! inline expansion disabled and adds no independent behavioral vectors, so
//! the behavioral coverage is concentrated here.

use std::sync::Arc;

use sofia_msg::mime::{self, AcceptCharset};
use sofia_msg::parser_util::{
    msg_commalist_d, msg_commalist_tokens_d, msg_comment_d, msg_hash_string, msg_header_name_hash,
    msg_hostport_d, msg_numeric_d, msg_params_add, msg_params_cmp, msg_params_d, msg_params_e,
    msg_params_find, msg_params_remove, msg_params_replace, msg_quote, msg_quoted_d,
    msg_random_token, msg_random_token_from_bytes, msg_token_d, msg_uint32_d, msg_uint64_d,
    msg_unquote, ParamReplaceOutcome,
};
use sofia_msg::{
    mime_compact_header_name, msg_auth_d, msg_date_d, msg_date_e, Accept, AcceptEncoding,
    AcceptLanguage, BodyFraming, CompactHeaderExpander, ContentDisposition, ContentEncoding,
    ContentLanguage, ContentType, MessageParser, Multipart, ProtocolMode, RawMessage, StartLine,
};

fn bytes(text: &str) -> sofia_msg::MsgParam {
    sofia_msg::MsgParam::from_slice(text.as_bytes())
}

#[test]
fn upstream_unquote_vector() {
    let quoted = b"\"foo \\b\\a\\r\\\"\\\\\"extra";
    let (unquoted, consumed) = msg_unquote(quoted).unwrap();
    assert_eq!(unquoted, b"foo bar\"\\");
    assert_eq!(consumed, "\"foo \\b\\a\\r\\\"\\\\\"".len());
}

#[test]
fn upstream_parameter_vector() {
    let input = b";uffe;duffe = \"entten\" ; doo = [::1]  ";
    let (mut params, consumed) = msg_params_d(input).unwrap();
    assert_eq!(consumed, input.len());
    assert_eq!(
        params,
        vec![bytes("uffe"), bytes("duffe=\"entten\""), bytes("doo=[::1]")]
    );
    assert_eq!(msg_params_e(&params), b";uffe;duffe=\"entten\";doo=[::1]");

    assert_eq!(msg_params_find(&params, b"uffe"), Some(&b""[..]));
    assert_eq!(msg_params_find(&params, b"uffe="), Some(&b""[..]));
    assert_eq!(msg_params_find(&params, b"duffe"), Some(&b"\"entten\""[..]));
    assert_eq!(
        msg_params_find(&params, b"duffe="),
        Some(&b"\"entten\""[..])
    );
    assert_eq!(msg_params_find(&params, b"doo"), Some(&b"[::1]"[..]));

    assert!(msg_params_remove(&mut params, b"uffe").unwrap());
    assert_eq!(params[0].as_slice(), b"duffe=\"entten\"");
    assert!(msg_params_remove(&mut params, b"doo").unwrap());
    assert_eq!(params.len(), 1);
    assert!(!msg_params_remove(&mut params, b"doo").unwrap());
}

#[test]
fn upstream_parameter_list_boundaries_and_long_lists() {
    for input in [
        ";one;two;three;four;five;six;seven",
        ";one;two;three;four;five;six;seven;eight",
        ";one;two;three;four;five;six;seven;eight;nine;ten;eleven;twelve;thirteen;fourteen;fiveteen",
        ";one;two;three;four;five;six;seven;eight;nine;ten;eleven;twelve;thirteen;fourteen;fiveteen;sixteen",
        ";one;two;three;four;five;six;seven;eight;nine;ten;eleven;twelve;thirteen;fourteen;fiveteen;sixteen;seventeen",
    ] {
        let (params, consumed) = msg_params_d(input.as_bytes()).unwrap();
        assert_eq!(consumed, input.len());
        assert!(!params.is_empty());
    }

    for count in 1..256usize {
        let mut input = String::from(";0");
        for index in 1..=count {
            input.push_str(&format!("; {index}"));
        }
        let (params, consumed) = msg_params_d(input.as_bytes()).unwrap();
        assert_eq!(consumed, input.len());
        assert_eq!(params.len(), count + 1);
        for (index, param) in params.iter().enumerate() {
            assert_eq!(param.as_slice(), index.to_string().as_bytes());
        }
    }

    let input = b";one;two;three;four;five;six;seven, humppaa";
    let comma = input.iter().position(|&b| b == b',').unwrap();
    let (params, consumed) = msg_params_d(input).unwrap();
    assert_eq!(params.len(), 7);
    assert_eq!(consumed, comma);
}

#[test]
fn upstream_comma_list_vectors() {
    let (items, consumed) = msg_commalist_d(b"foo, bar, baz  zi  \"baz\"").unwrap();
    assert_eq!(consumed, "foo, bar, baz  zi  \"baz\"".len());
    assert_eq!(
        items,
        vec![bytes("foo"), bytes("bar"), bytes("baz zi\"baz\"")]
    );

    let (items, _) = msg_commalist_d(b"one, two, three, four, five, six, seven, eight").unwrap();
    assert_eq!(items.len(), 8);

    let (items, _) =
        msg_commalist_d(b"one, two, three, four, five, six, seven, eight, nine").unwrap();
    assert_eq!(items.len(), 9);

    for count in 1..256usize {
        let mut input = String::from("0");
        for index in 1..=count {
            input.push_str(&format!(", {index}"));
        }
        let (items, consumed) = msg_commalist_tokens_d(input.as_bytes()).unwrap();
        assert_eq!(consumed, input.len());
        assert_eq!(items.len(), count + 1);
    }

    assert!(msg_commalist_d(b"one, two, three, four, five, six, seven, foo=\"eight").is_err());
    assert!(msg_commalist_tokens_d(b"one, two, three,,@,$ four, five, six, seven, eight").is_err());

    let (empty, consumed) = msg_commalist_d(b", ,\t,\r\n\t,  ,   ").unwrap();
    assert!(empty.is_empty());
    assert_eq!(consumed, ", ,\t,\r\n\t,  ,   ".len());
}

#[test]
fn upstream_auth_vector() {
    let input =
        b"Basic foo = \"bar==\" ,, bar=baari,baz=\"bof,\\\\ \\\" baff\", base\t64/ - is== ,,";
    let (auth, consumed) = msg_auth_d(input).unwrap();
    assert_eq!(consumed, input.len());
    assert_eq!(auth.scheme, b"Basic");
    assert_eq!(
        auth.params,
        vec![
            bytes("foo=\"bar==\""),
            bytes("bar=baari"),
            bytes("baz=\"bof,\\\\ \\\" baff\""),
            bytes("base 64/- is=="),
        ]
    );
}

#[test]
fn upstream_parameter_mutation_semantics() {
    let mut params = vec![
        bytes("zip"),
        bytes("zap"),
        bytes("zup"),
        bytes("lz"),
        bytes("zl"),
        bytes("zz"),
        bytes("ll"),
    ];
    assert_eq!(msg_params_find(&params, b"zz"), Some(&b""[..]));
    assert_eq!(msg_params_find(&params, b"k"), None);

    msg_params_add(&mut params, bytes("zip")).unwrap();
    assert!(msg_params_remove(&mut params, b"zip").unwrap());
    assert_eq!(msg_params_find(&params, b"zip"), Some(&b""[..]));
    assert!(msg_params_remove(&mut params, b"zip").unwrap());
    assert_eq!(msg_params_find(&params, b"zip"), None);
    assert!(!msg_params_remove(&mut params, b"zip").unwrap());

    assert_eq!(
        msg_params_replace(&mut params, bytes("zip=zap")).unwrap(),
        ParamReplaceOutcome::Added
    );
    assert_eq!(msg_params_find(&params, b"zip=1"), Some(&b"zap"[..]));
    assert_eq!(
        msg_params_replace(&mut params, bytes("zip=zup")).unwrap(),
        ParamReplaceOutcome::Replaced
    );
    assert_eq!(msg_params_find(&params, b"zip"), Some(&b"zup"[..]));

    // Unlike replace/remove, upstream msg_params_add() does not validate
    // the non-null parameter contents.
    msg_params_add(&mut params, sofia_msg::MsgParam::new()).unwrap();
    msg_params_add(&mut params, bytes("=malformed")).unwrap();
    assert!(params.contains(&sofia_msg::MsgParam::new()));
    assert!(params.contains(&bytes("=malformed")));
    assert!(msg_params_replace(&mut params, sofia_msg::MsgParam::new()).is_err());
    assert!(msg_params_replace(&mut params, bytes("=malformed")).is_err());
}

#[test]
fn upstream_quoting_encoder_vectors() {
    assert_eq!(msg_quote(b"\"\""), b"\"\\\"\\\"\"");
    assert_eq!(msg_quote(b"\"kuik"), b"\"\\\"kuik\"");
    assert_eq!(msg_quote(b"plain"), b"\"plain\"");
    assert_eq!(msg_quote(b"a\\b"), b"\"a\\\\b\"");
}

#[test]
fn upstream_date_vectors_and_formatting() {
    let cases = [
        ("Mon,  1 Jan 1900 00:00:00 GMT", 0),
        ("Mon, 01 Jan 1900 00:00:01 GMT", 1),
        ("Thursday, 01-Jan-70 00:00:01 GMT", 2_208_988_801),
        ("Wednesday, 09-Nov-99 23:12:40 GMT", 3_151_177_960),
        ("Wednesday, 01-Sep-04 23:12:40 GMT", 3_303_069_160),
        ("Monday, 01-Jan-1900 00:00:01 GMT", 1),
        ("Mon Jan  1 00:00:01 1900", 1),
        ("Mon,  1 Jan 1899 24:00:00 GMT", 0),
        ("Mon, 29 Feb 1896 23:59:59 GMT", 0),
    ];
    for (input, expected) in cases {
        assert_eq!(msg_date_d(input.as_bytes()).unwrap().0, expected, "{input}");
    }
    assert_eq!(msg_date_e(1), b"Mon, 01 Jan 1900 00:00:01 GMT");

    for invalid in [
        "Mo",
        "Mon,  1 Jan 19100 00:00:00 GMT",
        "Mon,  1 Jan 1900 00:00:",
        "Mon,  1 Jan 1900 25:00:00 GMT",
        "Mon, 30 Feb 1896 23:59:59 GMT",
        "Mon, 32 Jan 1900 24:00:00 GMT",
        "Mon, 27 Fev 1900 24:00:00 GMT",
    ] {
        assert!(msg_date_d(invalid.as_bytes()).is_err(), "{invalid}");
    }
}

#[test]
fn upstream_accept_and_mime_header_vectors() {
    let accept = Accept::parse(b"text / plain;q=0.9").unwrap();
    assert_eq!(accept.entries[0].media_type.as_slice(), b"text/plain");
    assert_eq!(accept.entries[0].q.as_deref(), Some(&b"0.9"[..]));

    let accept = Accept::parse(b"text/html;level=4;q=1").unwrap();
    assert_eq!(
        accept.entries[0].params,
        vec![bytes("level=4"), bytes("q=1")]
    );

    let charset = AcceptCharset::parse(b"*;q=0.1, iso-latin-1, utf-8;q=0.9").unwrap();
    assert_eq!(charset.entries.len(), 3);
    assert_eq!(charset.entries[0].token.as_slice(), b"*");
    assert_eq!(charset.entries[0].q.as_deref(), Some(&b"0.1"[..]));

    let encoding = AcceptEncoding::parse(b", identity ,").unwrap();
    assert_eq!(encoding.entries.len(), 1);
    assert_eq!(encoding.entries[0].token.as_slice(), b"identity");

    let language = AcceptLanguage::parse(b"en;q=0.5, es;q=0.2, fr;q=0.9, fi, x-pig-latin").unwrap();
    assert_eq!(language.entries.len(), 5);
    assert_eq!(language.entries[4].token.as_slice(), b"x-pig-latin");

    let content_language = ContentLanguage::parse(b"se-FI, fi-FI, sv-FI").unwrap();
    assert_eq!(
        content_language.items,
        vec![bytes("se-FI"), bytes("fi-FI"), bytes("sv-FI")]
    );
    assert_eq!(content_language.encode(), b"se-FI, fi-FI, sv-FI");

    let disposition = ContentDisposition::parse(b"render; required").unwrap();
    assert_eq!(disposition.disposition_type.as_slice(), b"render");
    assert_eq!(disposition.params, vec![bytes("required")]);
    assert!(!disposition.required);

    let content_encoding = ContentEncoding::parse(b"gzip, deflate").unwrap();
    assert_eq!(
        content_encoding.items,
        vec![bytes("gzip"), bytes("deflate")]
    );

    let content_type =
        ContentType::parse(b"multipart/alternative ; boundary=\"LaGqGt4BI6Ho\"").unwrap();
    assert_eq!(content_type.media_type.as_slice(), b"multipart/alternative");
    assert_eq!(
        content_type.boundary().as_deref(),
        Some(&b"LaGqGt4BI6Ho"[..])
    );
}

const UPSTREAM_MULTIPART: &str = concat!(
    "test\r\n",
    "\r\n",
    "--LaGqGt4BI6Ho  \r\n",
    "\r\n",
    "part 1\r\n",
    "\r\n",
    "--LaGqGt4BI6Ho\r\n",
    "Content-Type: text/plain ; charset = iso-8859-1\r\n",
    "Content-ID: <m7ZvEEm49xdTT0WCDUgnww@localhost>\r\n",
    "Content-Transfer-Encoding: quoted-unreadable\r\n",
    "\r\n",
    "part 2",
    "\r\n--LaGqGt4BI6Ho\r\n",
    "Content-Type: text/html\r\n",
    "Content-ID: <4SP77aQZ9z6Top2dvLqKPQ@localhost>\r\n",
    "\r\n",
    "<html><body>part 3</body></html>\r\n",
    "\r\n--LaGqGt4BI6Ho\r\n",
    "c: text/html\r\n",
    "l: 9\r\n",
    "e: identity\r\n",
    "\r\n",
    "<html/>\r\n",
    "\r\n--LaGqGt4BI6Ho--\r\n",
);

#[test]
fn upstream_multipart_vector_with_preamble_and_compact_headers() {
    let expander: CompactHeaderExpander = Arc::new(mime_compact_header_name);
    let mp = Multipart::parse_with_header_expander(
        UPSTREAM_MULTIPART.as_bytes(),
        Some(b"LaGqGt4BI6Ho"),
        Some(&expander),
    )
    .unwrap();

    assert_eq!(mp.preamble.as_ref(), b"test\r\n");
    assert_eq!(mp.parts.len(), 4);
    assert_eq!(mp.parts[0].headers.len(), 0);
    assert_eq!(mp.parts[0].body.as_ref(), b"part 1\r\n");
    assert_eq!(mp.parts[1].body.as_ref(), b"part 2");
    assert_eq!(
        mp.parts[2].body.as_ref(),
        b"<html><body>part 3</body></html>\r\n"
    );
    assert_eq!(mp.parts[3].body.as_ref(), b"<html/>\r\n");

    let content_type = mp.parts[1]
        .headers
        .iter()
        .find(|header| header.name.eq_ignore_ascii_case(b"Content-Type"))
        .unwrap();
    let content_type = ContentType::parse(&content_type.value).unwrap();
    assert_eq!(content_type.media_type, b"text/plain");
    assert_eq!(content_type.params, vec![bytes("charset=iso-8859-1")]);

    assert!(mp.parts[3]
        .headers
        .iter()
        .any(|h| h.name == b"Content-Type" && h.wire_name == b"c"));
    assert!(mp.parts[3]
        .headers
        .iter()
        .any(|h| h.name == b"Content-Length" && h.wire_name == b"l"));
    assert!(mp.parts[3]
        .headers
        .iter()
        .any(|h| h.name == b"Content-Encoding" && h.wire_name == b"e"));

    let encoded = mp.encode();
    let reparsed = Multipart::parse_with_header_expander(
        encoded.as_ref(),
        Some(b"LaGqGt4BI6Ho"),
        Some(&expander),
    )
    .unwrap();
    assert_eq!(reparsed.preamble, mp.preamble);
    assert_eq!(reparsed.parts.len(), 4);
    assert_eq!(reparsed.parts[3].body, mp.parts[3].body);
}

#[test]
fn upstream_multipart_boundary_inference_no_preamble_and_bare_lf() {
    let inferred = Multipart::parse(UPSTREAM_MULTIPART.as_bytes(), None).unwrap();
    assert_eq!(inferred.boundary, b"LaGqGt4BI6Ho");
    assert_eq!(inferred.parts.len(), 4);

    let first_delimiter = UPSTREAM_MULTIPART.find("--LaGqGt4BI6Ho").unwrap();
    let no_preamble = &UPSTREAM_MULTIPART[first_delimiter..];
    let mp = Multipart::parse(no_preamble.as_bytes(), None).unwrap();
    assert!(mp.preamble.is_empty());
    assert_eq!(mp.parts.len(), 4);

    let bare_lf = UPSTREAM_MULTIPART.replace('\r', "");
    let mp = Multipart::parse(bare_lf.as_bytes(), None).unwrap();
    assert_eq!(mp.parts.len(), 4);
    assert_eq!(mp.parts[0].body.as_ref(), b"part 1\n");
}

#[test]
fn upstream_multipart_bounds_vectors() {
    let head = "--b\r\n\r\npart\r\n--b";
    let padded = format!("{head}  \r\n\r\nx\r\n--b--\r\n");
    let closing = format!("{head}--\r\n");
    let header = "--b\r\nX: y\r\n\r\npart\r\n--b--\r\n";
    let nul_header = b"--b\r\n\0X\r\n\r\npart\r\n--b--\r\n".as_slice();

    let mp = Multipart::parse(padded.as_bytes(), Some(b"b")).unwrap();
    assert_eq!(mp.parts.len(), 2);
    assert!(Multipart::parse(&padded.as_bytes()[..head.len()], Some(b"b")).is_err());

    let mp = Multipart::parse(closing.as_bytes(), Some(b"b")).unwrap();
    assert_eq!(mp.parts.len(), 1);
    assert!(Multipart::parse(&closing.as_bytes()[..head.len()], Some(b"b")).is_err());

    assert!(Multipart::parse(header.as_bytes(), Some(b"b")).is_ok());
    assert!(Multipart::parse(nul_header, Some(b"b")).is_err());
}

#[test]
fn streaming_framing_one_byte_at_a_time() {
    let wire = b"INVITE sip:alice@example.com SIP/2.0\r\nContent-Length: 11\r\nX-Folded: one\r\n\ttwo\r\n\r\nhello world";
    let mut parser = MessageParser::sip();
    let mut messages = Vec::new();
    for byte in wire {
        messages.extend(parser.feed(&[*byte]).unwrap());
    }
    assert_eq!(messages.len(), 1);
    assert_eq!(messages[0].body.as_ref(), b"hello world");
    assert_eq!(messages[0].header(b"X-Folded").unwrap().value, b"one two");
    assert!(parser.finish().unwrap().is_empty());
}

#[test]
fn message_round_trip_and_unknown_headers() {
    let wire = b"GET /a-life HTTP/1.1\r\nFoo: bar\r\nContent-Length: 6\r\n\r\ntest\r\nextra";
    let mut parser = MessageParser::http();
    let messages = parser.feed(&wire[..wire.len() - 5]).unwrap();
    assert_eq!(messages.len(), 1);
    assert_eq!(messages[0].body.as_ref(), b"test\r\n");
    assert_eq!(messages[0].header(b"Foo").unwrap().value, b"bar");

    let encoded = messages[0].encode();
    let reparsed = RawMessage::parse_http(encoded.as_ref()).unwrap();
    assert_eq!(reparsed.body, messages[0].body);
}

#[test]
fn mime_q_value_scale_matches_upstream() {
    assert_eq!(mime::msg_q_value(None), 500);
    assert_eq!(mime::msg_q_value(Some(b"garbage")), 500);
    assert_eq!(mime::msg_q_value(Some(b"1")), 1000);
    assert_eq!(mime::msg_q_value(Some(b"0")), 0);
    assert_eq!(mime::msg_q_value(Some(b"0.8")), 800);
    assert_eq!(mime::msg_q_value(Some(b".875")), 875);
    assert_eq!(mime::msg_q_value(Some(b".8765")), 876);
    assert_eq!(mime::msg_q_value(Some(b".8755")), 876);
}

#[test]
fn token_numeric_comment_quoted_and_hostport_primitives() {
    assert_eq!(msg_token_d(b"token \r\n\trest").unwrap().0, b"token");
    assert!(msg_token_d(b" not-a-token-start").is_err());

    assert_eq!(msg_uint32_d(b"4294967295").unwrap(), (u32::MAX, 10));
    assert!(msg_uint32_d(b"4294967296").is_err());
    assert_eq!(
        msg_uint64_d(b"18446744073709551615").unwrap(),
        (u64::MAX, 20)
    );
    assert!(msg_uint64_d(b"18446744073709551616").is_err());
    assert_eq!(msg_numeric_d(b"42 ").unwrap(), (42, 3));
    assert!(msg_numeric_d(b"42 x").is_err());

    let (comment, consumed) = msg_comment_d(b"(outer(inner)still)  rest").unwrap();
    assert_eq!(comment, b"outer(inner)still");
    assert_eq!(
        &b"(outer(inner)still)  rest"[..consumed],
        b"(outer(inner)still)  "
    );
    assert!(msg_comment_d(b"(unterminated").is_err());

    let (quoted, consumed) = msg_quoted_d(b"\"a \\\"quoted\\\" value\"  rest").unwrap();
    assert_eq!(quoted, b"\"a \\\"quoted\\\" value\"");
    assert!(consumed < b"\"a \\\"quoted\\\" value\"  rest".len());
    assert!(msg_quoted_d(b"\"unterminated").is_err());

    let (host, port, consumed) = msg_hostport_d(b"example.com:5060 ").unwrap();
    assert_eq!(host, b"example.com");
    assert_eq!(port.as_deref(), Some(&b"5060"[..]));
    assert_eq!(consumed, "example.com:5060 ".len());

    let (host, port, _) = msg_hostport_d(b"[2001:db8::1]:65535").unwrap();
    assert_eq!(host, b"[2001:db8::1]");
    assert_eq!(port.as_deref(), Some(&b"65535"[..]));
    assert!(msg_hostport_d(b"example.com:65536").is_err());
    assert!(msg_hostport_d(b"[not-an-ip]:1").is_err());
}

#[test]
fn upstream_hash_vectors() {
    assert_eq!(msg_header_name_hash(b"Content-Length"), (8402, 14));
    assert_eq!(msg_header_name_hash(b"Content-Type"), (51226, 12));
    assert_eq!(msg_header_name_hash(b"WWW-Authenticate"), (16217, 16));
    assert_eq!(msg_header_name_hash(b"c"), (10511, 1));
    assert_eq!(msg_header_name_hash(b"X-Test: value"), (17741, 6));

    assert_eq!(msg_hash_string(Some(b"")), u64::MAX);
    assert_eq!(msg_hash_string(Some(b"a")), 3_734_597);
    assert_eq!(msg_hash_string(Some(b"abc")), 5_536_039_242_811_294);
    assert_eq!(msg_hash_string(None), u64::MAX);
}

#[test]
fn random_tokens_have_requested_length_and_alphabet() {
    for len in [0, 1, 2, 16, 21, 64] {
        let token = msg_random_token(len);
        assert_eq!(token.len(), len);
        assert!(token
            .iter()
            .all(|byte| b"aBcDeFgHjKmNpQrStUvXyZ0123456789".contains(byte)));
    }
}

#[test]
fn nested_multipart_parts_are_parseable() {
    let inner = "--in\r\nX-Part: one\r\n\r\nbody\r\n--in--\r\n";
    let outer = format!(
        "--out\r\nContent-Type: multipart/mixed; boundary=in\r\n\r\n{inner}\r\n--out--\r\n"
    );
    let outer = Multipart::parse(outer.as_bytes(), Some(b"out")).unwrap();
    let nested = outer.parts[0].nested_multipart().unwrap().unwrap();
    assert_eq!(nested.boundary, b"in");
    assert_eq!(nested.parts.len(), 1);
    assert_eq!(nested.parts[0].body.as_ref(), b"body");
}

#[test]
fn multipart_builder_serializes_parseable_body() {
    let mut mp = Multipart::new();
    assert_eq!(mp.boundary.len(), 21);
    mp.boundary = b"boundary".to_vec();
    mp.add_part(Vec::new(), "text");
    mp.add_part(
        vec![sofia_msg::RawHeader::new(
            b"Content-Type".to_vec(),
            b"text/plain".to_vec(),
        )],
        "plain",
    );
    let encoded = mp.encode();
    let parsed = Multipart::parse(encoded.as_ref(), Some(b"boundary")).unwrap();
    assert_eq!(parsed.parts.len(), 2);
    assert_eq!(parsed.parts[1].body.as_ref(), b"plain");
}

#[test]
fn leading_lws_before_start_line_is_skipped_like_upstream() {
    let wire = b"\r\n \t\r\nOPTIONS * SIP/2.0\r\nContent-Length: 0\r\n\r\n";
    let message = MessageParser::parse_datagram(ProtocolMode::Sip, wire).unwrap();
    match message.start_line {
        StartLine::Request {
            method,
            target,
            version,
        } => {
            assert_eq!(method, b"OPTIONS");
            assert_eq!(target, b"*");
            assert_eq!(version, b"SIP/2.0");
        }
        other => panic!("expected request, got {other:?}"),
    }
}

#[test]
fn duplicate_content_length_is_a_framing_error() {
    let wire = b"OPTIONS * SIP/2.0\r\nContent-Length: 0\r\nContent-Length: 0\r\n\r\n";
    assert!(MessageParser::parse_datagram(ProtocolMode::Sip, wire).is_err());
}

#[test]
fn simple_sip_target_shortcut_still_validates_urls() {
    for target in [
        &b"sip:alice@example.com:abc"[..],
        &b"sip:alice@example.com:50x"[..],
        &b"sip:alice@example.com:1:2"[..],
        &b"sip:alice@example.com\xff"[..],
    ] {
        let mut wire = b"OPTIONS ".to_vec();
        wire.extend_from_slice(target);
        wire.extend_from_slice(b" SIP/2.0\r\n\r\n");
        assert!(
            MessageParser::parse_datagram(ProtocolMode::Sip, &wire).is_err(),
            "target {target:?} must remain invalid"
        );
    }

    for target in [
        &b"sip:alice@example.com:"[..],
        &b"sip:alice@example.com:*"[..],
        &b"sip:alice@example.com:5061"[..],
    ] {
        let mut wire = b"OPTIONS ".to_vec();
        wire.extend_from_slice(target);
        wire.extend_from_slice(b" SIP/2.0\r\n\r\n");
        assert!(
            MessageParser::parse_datagram(ProtocolMode::Sip, &wire).is_ok(),
            "target {target:?} must remain valid"
        );
    }
}

#[test]
fn multipart_close_delimiter_may_end_at_body_eof() {
    let mp = Multipart::parse(b"--b\r\n\r\npart\r\n--b--", Some(b"b")).unwrap();
    assert_eq!(mp.parts.len(), 1);
    assert_eq!(mp.parts[0].body.as_ref(), b"part");
    assert!(mp.epilogue.is_empty());
}

#[test]
fn params_cmp_uses_upstream_name_then_value_ordering() {
    use std::cmp::Ordering;
    assert_eq!(
        msg_params_cmp(&[b"foo=bar".to_vec().into()], &[b"FOO=bar".to_vec().into()]),
        Ordering::Equal
    );
    assert_eq!(
        msg_params_cmp(&[b"foo=bar".to_vec().into()], &[b"foo=Bar".to_vec().into()]),
        Ordering::Greater
    );
    assert_eq!(
        msg_params_cmp(&[b"foo".to_vec().into()], &[b"foo=".to_vec().into()]),
        Ordering::Less
    );
    assert_eq!(
        msg_params_cmp(
            &[b"a".to_vec().into()],
            &[b"a".to_vec().into(), b"b".to_vec().into()]
        ),
        Ordering::Less
    );
}

#[test]
fn upstream_random_token_memory_vectors() {
    assert_eq!(msg_random_token_from_bytes(32, &[0; 24]), vec![b'a'; 32]);
    assert_eq!(msg_random_token_from_bytes(32, &[0; 4]), vec![b'a'; 7]);
    assert_eq!(msg_random_token_from_bytes(32, &[0; 8]), vec![b'a'; 13]);
    assert_eq!(msg_random_token_from_bytes(32, &[0; 12]), vec![b'a'; 20]);

    let ones = msg_random_token_from_bytes(32, &[0xff; 4]);
    assert_eq!(ones.len(), 7);
    assert_eq!(&ones[..6], b"999999");
    assert_eq!(msg_random_token_from_bytes(32, &[]), b"+");
}

#[test]
fn chunked_framing_works_across_every_two_part_split() {
    let wire = b"POST /upload HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n4;ext=yes\r\nWiki\r\n5\r\npedia\r\n0\r\nX-Trailer: done\r\n\r\n";
    for split in 0..=wire.len() {
        let mut parser = MessageParser::http();
        let mut messages = parser
            .feed(&wire[..split])
            .unwrap_or_else(|error| panic!("first split {split}: {error:?}"));
        messages.extend(
            parser
                .feed(&wire[split..])
                .unwrap_or_else(|error| panic!("second split {split}: {error:?}")),
        );
        assert_eq!(messages.len(), 1, "split {split}");
        assert_eq!(messages[0].body.as_ref(), b"Wikipedia");
        assert_eq!(messages[0].trailers[0].value, b"done");
    }
}

#[test]
fn whitespace_only_chunk_size_line_is_rejected() {
    let wire = b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n  \r\n4\r\nWiki\r\n0\r\n\r\n";
    assert!(MessageParser::parse_datagram(ProtocolMode::Http, wire).is_err());
}

#[test]
fn sip_datagram_without_content_length_uses_remaining_input_as_body() {
    let msg = MessageParser::parse_datagram(
        ProtocolMode::Sip,
        b"MESSAGE sip:a SIP/2.0\r\nX-Test: yes\r\n\r\npayload",
    )
    .unwrap();
    assert_eq!(msg.body.as_ref(), b"payload");
    assert_eq!(msg.framing, sofia_msg::BodyFraming::CloseDelimited);
}

#[test]
fn version_syntax_is_validated_and_compacted() {
    let msg = MessageParser::parse_datagram(
        ProtocolMode::Sip,
        b"INVITE sip:a SIP / 2.0\r\nContent-Length: 0\r\n\r\n",
    )
    .unwrap();
    match msg.start_line {
        StartLine::Request { version, .. } => assert_eq!(version, b"SIP/2.0"),
        other => panic!("expected request, got {other:?}"),
    }

    assert!(MessageParser::parse_datagram(
        ProtocolMode::Sip,
        b"INVITE sip:a SIP/2.0 extra\r\nContent-Length: 0\r\n\r\n",
    )
    .is_err());
    assert!(MessageParser::parse_datagram(
        ProtocolMode::Sip,
        b"INVITE sip:a SIP\r\nContent-Length: 0\r\n\r\n",
    )
    .is_err());

    let lowercase_compacted = MessageParser::parse_datagram(
        ProtocolMode::Sip,
        b"INVITE sip:a sip / 2.0\r\nContent-Length: 0\r\n\r\n",
    )
    .unwrap();
    match lowercase_compacted.start_line {
        // Upstream's fast path canonicalizes case only when the unspaced
        // input already matches; whitespace-compacted custom text is kept.
        StartLine::Request { version, .. } => assert_eq!(version, b"sip/2.0"),
        other => panic!("expected request, got {other:?}"),
    }

    let http09 = MessageParser::parse_datagram(ProtocolMode::Http, b"GET /\r\n\r\n").unwrap();
    match http09.start_line {
        StartLine::Request { version, .. } => assert!(version.is_empty()),
        other => panic!("expected request, got {other:?}"),
    }
}

#[test]
fn upstream_warning_vector() {
    let warning =
        sofia_msg::mime::Warning::parse(b"399 host:5060 \"Ok\", 399 [::1]:39999 \"foo\\\" bar\"")
            .unwrap();
    assert_eq!(warning.entries.len(), 2);
    assert_eq!(warning.entries[0].code, 399);
    assert_eq!(warning.entries[0].host, b"host");
    assert_eq!(warning.entries[0].port.as_deref(), Some(&b"5060"[..]));
    assert_eq!(warning.entries[0].text, b"Ok");
    assert_eq!(warning.entries[1].host, b"[::1]");
    assert_eq!(warning.entries[1].port.as_deref(), Some(&b"39999"[..]));
    assert_eq!(warning.entries[1].text, b"foo\" bar");
    let second = sofia_msg::mime::Warning::parse(b"399 [::1]:39999 \"foo\\\" bar\"").unwrap();
    assert_eq!(second.encode(), b"399 [::1]:39999 \"foo\\\" bar\"");
}

#[test]
fn indented_first_header_is_accepted_like_upstream() {
    let msg = MessageParser::parse_datagram(
        ProtocolMode::Sip,
        b"OPTIONS * SIP/2.0\r\n  Content-Length: 0\r\n\r\n",
    )
    .unwrap();
    assert_eq!(msg.header(b"Content-Length").unwrap().value, b"0");

    assert!(MessageParser::parse_datagram(
        ProtocolMode::Sip,
        b"OPTIONS * SIP/2.0\r\nX-A: 1\r\n X-B: 2\r\nContent-Length: 0\r\n\r\n",
    )
    .is_ok());
}

#[test]
fn request_target_is_canonized_like_upstream_url_d() {
    let msg = MessageParser::parse_datagram(
        ProtocolMode::Sip,
        b"OPTIONS sip:alice@%65xample.com SIP/2.0\r\nContent-Length: 0\r\n\r\n",
    )
    .unwrap();
    match msg.start_line {
        StartLine::Request { ref target, .. } => assert_eq!(target, b"sip:alice@example.com"),
        other => panic!("expected request, got {other:?}"),
    }
}

#[test]
fn standard_versions_and_http_methods_are_canonicalized() {
    let sip = MessageParser::parse_datagram(
        ProtocolMode::Sip,
        b"INVITE sip:a sip/2.0\r\nContent-Length: 0\r\n\r\n",
    )
    .unwrap();
    match sip.start_line {
        StartLine::Request { version, .. } => assert_eq!(version, b"SIP/2.0"),
        other => panic!("expected request, got {other:?}"),
    }

    let http = MessageParser::parse_datagram(
        ProtocolMode::Http,
        b"get / http/1.1\r\nContent-Length: 0\r\n\r\n",
    )
    .unwrap();
    match http.start_line {
        StartLine::Request {
            method, version, ..
        } => {
            assert_eq!(method, b"GET");
            assert_eq!(version, b"HTTP/1.1");
        }
        other => panic!("expected request, got {other:?}"),
    }
}

#[test]
fn upstream_content_encoding_list_vector() {
    let encoding = sofia_msg::mime::ContentEncoding::parse(b"identity;q=0.5").unwrap();
    assert_eq!(encoding.items, vec![b"identity;q=0.5".to_vec()]);

    let language = sofia_msg::mime::ContentLanguage::parse(b"en, fi").unwrap();
    assert_eq!(language.items, vec![b"en".to_vec(), b"fi".to_vec()]);
}

#[test]
fn upstream_message_parsing_vector() {
    let msg = MessageParser::parse_datagram(
        ProtocolMode::Http,
        b"GET a-life HTTP/1.1\r\nContent-Length: 6\r\nAccept-Language: en;q=0.8, fi, se ; q = 0.6\r\nFoo: bar\r\n\r\ntest\r\n",
    )
    .unwrap();
    match msg.start_line {
        StartLine::Request {
            ref method,
            ref target,
            ref version,
        } => {
            assert_eq!(method, b"GET");
            assert_eq!(target, b"a-life");
            assert_eq!(version, b"HTTP/1.1");
        }
        other => panic!("expected request, got {other:?}"),
    }
    assert_eq!(msg.body.as_ref(), b"test\r\n");
    assert_eq!(msg.header(b"Foo").unwrap().value, b"bar");
    let accept_language =
        sofia_msg::mime::AcceptLanguage::parse(&msg.header(b"Accept-Language").unwrap().value)
            .unwrap();
    assert_eq!(accept_language.entries.len(), 3);
    assert_eq!(accept_language.entries[0].token, b"en");
    assert_eq!(accept_language.entries[0].q.as_deref(), Some(&b"0.8"[..]));
    assert_eq!(accept_language.entries[1].token, b"fi");
    assert_eq!(accept_language.entries[2].token, b"se");
    assert_eq!(accept_language.entries[2].q.as_deref(), Some(&b"0.6"[..]));
}

#[test]
fn constructed_multipart_round_trips_binary_parts() {
    let boundary = b"fixed-boundary";
    let headers = |value: &[u8]| {
        vec![sofia_msg::RawHeader {
            name: b"Content-Type".to_vec().into(),
            value: value.to_vec().into(),
            wire_name: b"Content-Type".to_vec().into(),
        }]
    };
    let mp = sofia_msg::Multipart {
        boundary: boundary.to_vec(),
        preamble: bytes::Bytes::new(),
        parts: vec![
            sofia_msg::MultipartPart {
                headers: headers(b"text/plain"),
                body: bytes::Bytes::from_static(b"This is text\n"),
            },
            sofia_msg::MultipartPart {
                headers: headers(b"text/html"),
                body: bytes::Bytes::from_static(b"<html><body>This is html</body></html>"),
            },
            sofia_msg::MultipartPart {
                headers: headers(b"application/octet-stream"),
                body: bytes::Bytes::from_static(&[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10]),
            },
        ],
        epilogue: bytes::Bytes::new(),
    };

    let encoded = mp.encode();
    let reparsed = sofia_msg::Multipart::parse(encoded.as_ref(), Some(boundary)).unwrap();
    assert_eq!(reparsed, mp);
}

#[test]
fn empty_transfer_encoding_does_not_select_chunked() {
    let msg = MessageParser::parse_datagram(
        ProtocolMode::Http,
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding:\r\nContent-Length: 2\r\n\r\nhi",
    )
    .unwrap();
    assert_eq!(msg.body.as_ref(), b"hi");
    assert_eq!(msg.framing, sofia_msg::BodyFraming::ContentLength(2));
}

#[test]
fn random_token_generates_requested_length() {
    for len in 1..64 {
        assert_eq!(
            sofia_msg::parser_util::msg_random_token(len).len(),
            len,
            "len {len}"
        );
    }
    assert!(sofia_msg::parser_util::msg_random_token(0).is_empty());
}

#[test]
fn repeated_parameter_shortcut_uses_last_value() {
    let accept = Accept::parse(b"text/plain;q=0.1;q=0.9").unwrap();
    assert_eq!(accept.entries[0].q.as_deref(), Some(&b"0.9"[..]));
    let disposition =
        ContentDisposition::parse(b"render;handling=optional;handling=required").unwrap();
    assert_eq!(disposition.handling.as_deref(), Some(&b"required"[..]));
    assert!(disposition.required);
}

#[test]
fn status_encoding_matches_upstream_padding_rules() {
    let http = MessageParser::parse_datagram(
        ProtocolMode::Http,
        b"HTTP/1.1 99 Odd\r\nContent-Length: 0\r\n\r\n",
    )
    .unwrap();
    assert!(http.encode().starts_with(b"HTTP/1.1 099 Odd\r\n"));

    let sip = MessageParser::parse_datagram(
        ProtocolMode::Sip,
        b"SIP/2.0 99 Odd\r\nContent-Length: 0\r\n\r\n",
    )
    .unwrap();
    assert!(sip.encode().starts_with(b"SIP/2.0 000 Odd\r\n"));
}

#[test]
fn wide_status_values_match_upstream() {
    let http = MessageParser::parse_datagram(
        ProtocolMode::Http,
        b"HTTP/1.1 1000 Odd\r\nContent-Length: 0\r\n\r\n",
    )
    .unwrap();
    match http.start_line {
        StartLine::Status { status, .. } => assert_eq!(status, 1000),
        other => panic!("expected status, got {other:?}"),
    }
    assert!(http.encode().starts_with(b"HTTP/1.1 1000 Odd\r\n"));

    assert!(MessageParser::parse_datagram(
        ProtocolMode::Http,
        b"HTTP/1.1 4294967296 Odd\r\nContent-Length: 0\r\n\r\n",
    )
    .is_err());
}

#[test]
fn header_section_requires_empty_separator() {
    assert!(
        MessageParser::parse_datagram(ProtocolMode::Http, b"GET / HTTP/1.1\r\nFoo: bar",).is_err()
    );
    assert!(
        MessageParser::parse_datagram(ProtocolMode::Http, b"GET / HTTP/1.1\r\nFoo: bar\r\n",)
            .is_err()
    );
    assert!(MessageParser::parse_datagram(
        ProtocolMode::Http,
        b"GET / HTTP/1.1\r\nFoo: bar\r\n\r\n",
    )
    .is_ok());
}

#[test]
fn max_size_limits_only_incomplete_buffered_messages() {
    let mut parser = MessageParser::sip().with_max_size(8);
    let error = parser.feed(b"INVITE sip:a SIP/2.0\r\n").unwrap_err();
    assert!(matches!(
        error.error,
        sofia_msg::MsgError::MessageTooLarge { .. }
    ));
    assert!(error.messages.is_empty());

    let wire = b"INVITE sip:a SIP/2.0\r\nContent-Length: 0\r\n\r\n";
    let mut parser = MessageParser::sip().with_max_size(8);
    let messages = parser.feed(wire).unwrap();
    assert_eq!(messages.len(), 1);
}

#[test]
fn duplicate_transfer_encoding_is_rejected() {
    assert!(MessageParser::parse_datagram(
        ProtocolMode::Http,
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
    )
    .is_err());
}

#[test]
fn malformed_transfer_encoding_is_rejected() {
    assert!(MessageParser::parse_datagram(
        ProtocolMode::Http,
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: \"unterminated\r\n\r\n0\r\n\r\n",
    )
    .is_err());
}

#[test]
fn uppercase_compact_mime_names_expand() {
    assert_eq!(
        sofia_msg::mime::mime_compact_header_name(b"C").as_deref(),
        Some(&b"Content-Type"[..])
    );
    assert_eq!(
        sofia_msg::mime::mime_compact_header_name(b"L").as_deref(),
        Some(&b"Content-Length"[..])
    );
}

#[test]
fn pipelined_messages_are_extracted_from_one_stream_chunk() {
    let wire = b"INVITE sip:a SIP/2.0\r\nContent-Length: 2\r\n\r\nhiINVITE sip:b SIP/2.0\r\nContent-Length: 0\r\n\r\n";
    let mut parser = MessageParser::sip();
    let messages = parser.feed(wire).unwrap();
    assert_eq!(messages.len(), 2);
    assert_eq!(messages[0].body.as_ref(), b"hi");
    assert_eq!(messages[1].body.as_ref(), b"");
    assert!(parser.finish().unwrap().is_empty());
}

#[test]
fn upstream_serialize_wire_vector_round_trip() {
    let wire = b"GET /a-life HTTP/1.1\r\nAccept-Language: fi\r\nAccept-Encoding: z0\r\nAccept-Language: se, de\r\nAccept-Encoding: z1, z2\r\nAccept-Language: en, sv\r\nAccept-Encoding: z3, z4\r\nContent-Length: 6\r\n\r\ntest\r\n";
    let msg = MessageParser::parse_datagram(ProtocolMode::Http, wire).unwrap();
    assert_eq!(msg.header_values(b"accept-language").count(), 3);
    assert_eq!(msg.header_values(b"accept-encoding").count(), 3);
    assert_eq!(msg.body.as_ref(), b"test\r\n");
    assert_eq!(msg.encode().as_ref(), wire);
}

#[test]
fn chunked_pipelined_message_consumes_exactly_final_blank_line() {
    let wire = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nhi\r\n0\r\nX-T: v\r\n\r\nHTTP/1.1 204 No Content\r\n\r\n";
    let mut parser = MessageParser::http();
    let messages = parser.feed(wire).unwrap();
    assert_eq!(messages.len(), 2);
    assert_eq!(messages[0].body.as_ref(), b"hi");
    assert_eq!(messages[0].trailers[0].name, b"X-T");
    assert!(messages[1].body.is_empty());
}

#[test]
fn asterisk_options_target_is_accepted() {
    let msg = MessageParser::parse_datagram(
        ProtocolMode::Http,
        b"OPTIONS * HTTP/1.1\r\nContent-Length: 0\r\n\r\n",
    )
    .unwrap();
    match msg.start_line {
        StartLine::Request { ref target, .. } => assert_eq!(target, b"*"),
        other => panic!("expected request, got {other:?}"),
    }
}

#[test]
fn folded_accept_list_lws_is_accepted() {
    let accept = Accept::parse(b"text/plain,\r\n\t text/html").unwrap();
    assert_eq!(accept.entries.len(), 2);
    assert_eq!(accept.entries[1].media_type, b"text/html");
    let encoding = AcceptEncoding::parse(b"gzip,\r\n\t br").unwrap();
    assert_eq!(encoding.entries.len(), 2);
}

#[test]
fn fragment_mode_defaults_to_bodiless_messages() {
    let msg = MessageParser::parse_datagram(
        ProtocolMode::Fragment,
        b"GET a-life HTTP/1.1\r\nX-F: v\r\n\r\n",
    )
    .unwrap();
    assert_eq!(msg.framing, BodyFraming::None);
    assert!(msg.body.is_empty());
}

#[test]
fn date_saturation_bounds_match_upstream() {
    let (year2035, _) = msg_date_d(b"Mon, 01 Jan 2035 00:00:00 GMT").unwrap();
    assert_ne!(year2035, 0xfdee_fb80);
    assert_eq!(
        msg_date_d(b"Mon, 01 Jan 2036 00:00:00 GMT").unwrap().0,
        0xfdee_fb80
    );
    assert_eq!(msg_date_d(b"Mon, 01 Jan 1899 00:00:00 GMT").unwrap().0, 0);
}

#[test]
fn fuzzed_wire_inputs_do_not_panic() {
    let alphabet =
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789 \t\r\n:;/=,\";-+*?";
    let mut state = 0x9e37_79b9_7f4a_7c15u64;
    for step in 0..4096usize {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        let len = (state as usize) % 160;
        let mut input = Vec::with_capacity(len);
        for index in 0..len {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            input.push(alphabet[(state as usize + index + step) % alphabet.len()]);
        }

        let _ = MessageParser::parse_datagram(ProtocolMode::Sip, &input);
        let _ = MessageParser::parse_datagram(ProtocolMode::Http, &input);
        let _ = Multipart::parse(&input, Some(b"b"));
        let _ = ContentType::parse(&input);
        let _ = Accept::parse(&input);
        let _ = msg_date_d(&input);
    }
}

#[test]
fn date_format_parse_round_trips_representable_range() {
    let mut value = 0u64;
    for step in 0..128u64 {
        let encoded = msg_date_e(value);
        let (decoded, consumed) = msg_date_d(&encoded).unwrap();
        assert_eq!(decoded, value, "step {step}");
        assert_eq!(consumed, encoded.len());
        value = value.saturating_mul(17).saturating_add(86_399) % 4_263_033_600;
        // start of 2036, the first saturated year
    }
}

#[test]
fn first_transfer_encoding_entry_alone_controls_framing() {
    let msg = MessageParser::parse_datagram(
        ProtocolMode::Http,
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: identity, chunked\r\nContent-Length: 2\r\n\r\nhi",
    )
    .unwrap();
    assert_eq!(msg.framing, BodyFraming::ContentLength(2));
    assert_eq!(msg.body.as_ref(), b"hi");
}

#[test]
fn multipart_byteranges_without_length_is_rejected() {
    assert!(MessageParser::parse_datagram(
        ProtocolMode::Http,
        b"HTTP/1.1 206 Partial\r\nContent-Type: multipart/byteranges; boundary=x\r\n\r\n",
    )
    .is_err());
}

#[test]
fn empty_reason_phrase_is_preserved() {
    let msg = MessageParser::parse_datagram(
        ProtocolMode::Http,
        b"HTTP/1.1 200\r\nContent-Length: 0\r\n\r\n",
    )
    .unwrap();
    match msg.start_line {
        StartLine::Status { ref reason, .. } => assert!(reason.is_empty()),
        other => panic!("expected status, got {other:?}"),
    }
    assert!(msg.encode().starts_with(b"HTTP/1.1 200 \r\n"));
}

#[test]
fn whitespace_before_header_colon_matches_upstream() {
    let msg = MessageParser::parse_datagram(
        ProtocolMode::Sip,
        b"OPTIONS * SIP/2.0\r\nX-Name \t: value\r\nContent-Length: 0\r\n\r\n",
    )
    .unwrap();
    assert_eq!(msg.header(b"X-Name").unwrap().value, b"value");
    assert!(MessageParser::parse_datagram(
        ProtocolMode::Sip,
        b"OPTIONS * SIP/2.0\r\n: value\r\nContent-Length: 0\r\n\r\n",
    )
    .is_err());
}

#[test]
fn malformed_content_length_is_critical() {
    assert!(MessageParser::parse_datagram(
        ProtocolMode::Http,
        b"GET a-life HTTP/1.1\r\nContent-Length: 6bytes\r\nContent-Type: *\r\nFoo: bar\r\n\r\ntest\r\n",
    )
    .is_err());
}

#[test]
fn malformed_noncritical_content_type_does_not_invalidate_raw_message() {
    let msg = MessageParser::parse_datagram(
        ProtocolMode::Http,
        b"GET a-life HTTP/1.1\r\nContent-Length: 6\r\nContent-Type: *\r\nFoo: bar\r\n\r\ntest\r\n",
    )
    .unwrap();
    assert_eq!(msg.body.as_ref(), b"test\r\n");
    assert!(msg.content_type().is_err());
}

#[test]
fn empty_content_encoding_list_is_valid_but_empty() {
    let encoding = ContentEncoding::parse(b"").unwrap();
    assert!(encoding.items.is_empty());
}

#[test]
fn upstream_copy_message_wire_vector_round_trip() {
    let wire = b"GET /a-life HTTP/1.1\r\nContent-Length: 6\r\nContent-Type: *\r\nFoo: bar\r\nContent-Language: \r\n\r\ntest\r\n";
    let msg = MessageParser::parse_datagram(ProtocolMode::Http, wire).unwrap();
    let cloned = msg.clone();
    assert_eq!(cloned, msg);
    assert_eq!(cloned.encode().as_ref(), wire);
    match cloned.start_line {
        StartLine::Request { ref target, .. } => assert_eq!(target, b"/a-life"),
        other => panic!("expected request, got {other:?}"),
    }
}

#[test]
fn upstream_numeric_overflow_vector() {
    assert!(msg_numeric_d(b"4294967297").is_err());
}

#[test]
fn compact_expander_builder_applies_to_incremental_parser() {
    let mut parser = MessageParser::sip().with_compact_header_expander(mime_compact_header_name);
    let messages = parser.feed(b"OPTIONS * SIP/2.0\r\nl: 0\r\n\r\n").unwrap();
    assert_eq!(messages.len(), 1);
    assert_eq!(messages[0].header(b"Content-Length").unwrap().value, b"0");
}

#[test]
fn http_single_token_version_is_accepted_but_sip_requires_slash() {
    let http = MessageParser::parse_datagram(
        ProtocolMode::Http,
        b"GET / X-TEST\r\nContent-Length: 0\r\n\r\n",
    )
    .unwrap();
    match http.start_line {
        StartLine::Request { version, .. } => assert_eq!(version, b"X-TEST"),
        other => panic!("expected request, got {other:?}"),
    }
    assert!(MessageParser::parse_datagram(
        ProtocolMode::Sip,
        b"OPTIONS * X-TEST\r\nContent-Length: 0\r\n\r\n",
    )
    .is_err());
}

#[test]
fn malformed_transfer_encoding_is_critical_even_without_body() {
    assert!(MessageParser::parse_datagram(
        ProtocolMode::Http,
        b"HTTP/1.1 204 No Content\r\nTransfer-Encoding: \"unterminated\r\n\r\n",
    )
    .is_err());
    assert!(MessageParser::parse_datagram(
        ProtocolMode::Http,
        b"HTTP/1.1 204 No Content\r\nTransfer-Encoding: identity\r\n\r\n",
    )
    .is_ok());
}

#[test]
fn adjacent_multipart_delimiters_are_rejected_without_panicking() {
    assert!(Multipart::parse(b"--b\r\n--b--\r\n", Some(b"b")).is_err());
    assert!(Multipart::parse(b"--b\r\n\r\npart\r\n--b\r\n--b--\r\n", Some(b"b")).is_err());
}

#[test]
fn sip_compact_content_length_frames_body_by_default() {
    let msg = MessageParser::parse_datagram(
        ProtocolMode::Sip,
        b"MESSAGE sip:a@example.com SIP/2.0\r\nl: 5\r\n\r\nhello",
    )
    .unwrap();
    assert_eq!(msg.body.as_ref(), b"hello");
    assert_eq!(msg.framing, BodyFraming::ContentLength(5));

    assert!(MessageParser::parse_datagram(
        ProtocolMode::Sip,
        b"MESSAGE sip:a@example.com SIP/2.0\r\nl: 5\r\n\r\nhe",
    )
    .is_err());

    let msg = MessageParser::parse_datagram(
        ProtocolMode::Sip,
        b"OPTIONS sip:a@example.com SIP/2.0\r\nF: <sip:a@example.com>\r\nl: 0\r\n\r\n",
    )
    .unwrap();
    assert!(msg.header(b"From").is_some());
}

#[test]
fn pipeline_error_preserves_completed_messages() {
    let valid = b"OPTIONS sip:a SIP/2.0\r\nContent-Length: 0\r\n\r\n";
    let mut wire = valid.to_vec();
    wire.extend_from_slice(b"GARBAGE\r\n");
    let mut parser = MessageParser::sip();
    let error = parser.feed(&wire).unwrap_err();
    assert_eq!(error.messages.len(), 1);
    assert!(error.messages[0].start_line.is_request());
    assert!(matches!(error.error, sofia_msg::MsgError::InvalidStartLine));
}

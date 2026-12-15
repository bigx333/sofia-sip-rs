//! Test vectors ported from upstream `libsofia-sip-ua/http/test_http.c` and
//! protocol round-trip coverage for the Rust typed API.

use bytes::Bytes;
use sofia_http::{
    http_query_parse, http_strip_hostport, http_url_cmp, Authorization, Connection,
    ContentRangeBytes, Cookie, Host, HttpHeader, HttpMessage, HttpMethod, HttpVersion, IfRange,
    ProxyAuthorization, RangeSpec, RetryAfter, SecWebSocketAccept, SecWebSocketKey,
    SecWebSocketProtocol, SecWebSocketVersion, SetCookie, TransferEncoding, Upgrade,
};
use sofia_msg::{BodyFraming, ContentLength, RawMessage};
use sofia_url::UrlScheme;

const UPSTREAM_PUT: &[u8] = b"PUT /Foo HTTP/1.1\r\n\
Host: [::1]:8080\r\n\
From: webmaster@w3.org\r\n\
Via: 1.0 fred, 1.1 nowhere.com (Apache/1.1)\r\n\
Referer: http://www.w3.org/hypertext/DataSources/Overview.html\r\n\
Connection: close\r\n\
Accept: audio/*; q=0.2, audio/basic\r\n\
Accept-Charset: iso-8859-5, unicode-1-1;q=0.8\r\n\
Accept-Encoding: gzip;q=1.0, identity; q=0.5, *;q=0\r\n\
Accept-Language: da, en-gb;q=0.8, en;q=0.7\r\n\
Accept-Ranges: bytes\r\n\
Age: 212\r\n\
Allow: GET, HEAD, PUT\r\n\
Cache-Control: private, community=\"UCI\"\r\n\
Content-Encoding: identity\r\n\
Content-Language: da\r\n\
Content-Type: text/html\r\n\
Content-Location: http://localhost/Foo\r\n\
Content-Length: 28\r\n\
Content-MD5: f48BLMCjkX5M5PgWoelogA==\r\n\
Content-Range: bytes 0-27/*\r\n\
\r\n\
<html><body></body></html>\r\n";

const UPSTREAM_CHUNKED: &[u8] = b"HTTP/1.1 200\r\n\
Server: Apache/1.3.11 (Unix) tomcat/1.0\r\n\
Transfer-Encoding: chunked, gzip\r\n\
Transfer-Encoding: deflate\r\n\
TE: chunked, gzip\r\n\
TE: deflate\r\n\
Content-Encoding: identity, gzip\r\n\
Content-Type: text/html\r\n\
Content-Encoding: deflate\r\n\
Set-Cookie: PREF=ID=1eab07c269cd7e5a:LD=fi:TM=1094601448:LM=1094601448:S=Ik6IEs3W3vamd8Xu; expires=Sun, 17-Jan-2038 19:14:07 GMT ; path=/; domain=.google.fi\r\n\
Set-Cookie: CUSTOMER=WILE_E_COYOTE; path=/; expires=Wednesday, 09-Nov-99 23:12:40 GMT\r\n\
\r\n\
4c\r\n\
<!DOCTYPE HTML PUBLIC \"-//W3C//DTD HTML 4.0 Transitional//EN\">\r\n\
\r\n\
<html>\r\n\
\r\n\
\r\n9\r\n\
</html>\r\n\
\r\n0\r\n\
Date: Mon, 21 Oct 2002 13:10:41 GMT\r\n\
\n";

const UPSTREAM_RESPONSE: &[u8] = b"HTTP/1.1 200 Ok\r\n\
Accept-Ranges: none\r\n\
Age: 2147483648\r\n\
ETag: \"b38b9-17dd-367c5dcd\"\r\n\
Location: http://localhost/redirecttarget.asp\r\n\
Proxy-Authenticate: Basic realm=\"Nokia Internet Proxy\"\r\n\
Retry-After: Tue, 11 Jul 2000 18:23:51 GMT\r\n\
Server: Microsoft-IIS/5.0\r\n\
Vary: Date\r\n\
WWW-Authenticate: Digest realm=\"Nokia Intranet\", nonce=\"3wWGOvaWn3n+hFv8PK2ABQ==\", opaque=\"+GNywA==\", algorithm=MD5, qop=\"auth-int\"\r\n\
Set-Cookie: user=\"WILE_E_COYOTE\";Version=\"1\";Path=\"/acme\"\r\n\
Allow: GET, HEAD\r\n\
If-Range: \"tag02\"\r\n\
Content-Encoding: gzip\r\n\
Content-Language: en\r\n\
Content-Length: 70\r\n\
Content-Location: http://localhost/page.asp\r\n\
Content-MD5: LLO7gLaGqGt4BI6HouiWng==\r\n\
Content-Range: bytes 2543-4532/7898\r\n\
Content-Type: text/html\r\n\
Expires: Tue, 11 Jul 2000 18:23:51 GMT\r\n\
Last-Modified: Tue, 11 Jul 2000 18:23:51 GMT\r\n\
\r\n\
<html><head><title>Heippa!</title></head><body>Heippa!</body></html>\r\n";

fn typed<'a, T>(message: &'a HttpMessage, matches: impl Fn(&'a HttpHeader) -> Option<T>) -> T {
    message
        .headers
        .iter()
        .find_map(matches)
        .expect("expected typed header")
}

#[test]
fn upstream_put_message_headers_and_body_are_typed() {
    let message = HttpMessage::parse(UPSTREAM_PUT).unwrap();
    let request = message.start_line.request().unwrap();
    assert_eq!(request.method, HttpMethod::Put);
    assert_eq!(request.url.to_string(), "/Foo");
    assert_eq!(request.version, HttpVersion::Http11);

    let host = typed(&message, |header| match header {
        HttpHeader::Host(host) => Some(host),
        _ => None,
    });
    assert_eq!(host.host, b"[::1]");
    assert_eq!(host.port.as_deref(), Some(&b"8080"[..]));

    let via = typed(&message, |header| match header {
        HttpHeader::Via(via) => Some(via),
        _ => None,
    });
    assert_eq!(via.entries.len(), 2);
    assert_eq!(via.entries[0].version, b"1.0");
    assert_eq!(via.entries[0].host, b"fred");
    assert_eq!(via.entries[1].host, b"nowhere.com");
    assert_eq!(via.entries[1].comment.as_deref(), Some(&b"Apache/1.1"[..]));

    let connection = message.connection().unwrap();
    assert!(connection.contains_token(b"close"));

    let accept = typed(&message, |header| match header {
        HttpHeader::Accept(accept) => Some(accept),
        _ => None,
    });
    assert_eq!(accept.entries.len(), 2);
    assert_eq!(accept.entries[0].media_type, b"audio/*");
    assert_eq!(accept.entries[0].q.as_deref(), Some(&b"0.2"[..]));

    let age = typed(&message, |header| match header {
        HttpHeader::Age(age) => Some(*age),
        _ => None,
    });
    assert_eq!(age.seconds, 212);

    let allow = typed(&message, |header| match header {
        HttpHeader::Allow(allow) => Some(allow),
        _ => None,
    });
    assert_eq!(
        allow.items,
        vec![b"GET".to_vec(), b"HEAD".to_vec(), b"PUT".to_vec()]
    );

    let cache_control = typed(&message, |header| match header {
        HttpHeader::CacheControl(cache_control) => Some(cache_control),
        _ => None,
    });
    assert_eq!(
        cache_control.items,
        vec![b"private".to_vec(), b"community=\"UCI\"".to_vec()]
    );

    assert_eq!(message.content_length().unwrap().0, 28);
    assert_eq!(message.content_type().unwrap().media_type, b"text/html");
    assert_eq!(message.body.len(), 28);
    assert_eq!(message.body.as_ref(), b"<html><body></body></html>\r\n");

    let content_range = typed(&message, |header| match header {
        HttpHeader::ContentRange(range) => Some(*range),
        _ => None,
    });
    assert_eq!(
        content_range.bytes,
        ContentRangeBytes::Range { first: 0, last: 27 }
    );
    assert_eq!(content_range.instance_length, None);

    let reparsed = HttpMessage::parse(message.encode()).unwrap();
    assert_eq!(reparsed.body, message.body);
    assert_eq!(reparsed.headers.len(), message.headers.len());
}

#[test]
fn upstream_request_header_encoding_vectors_are_typed() {
    let vectors: &[(&[u8], &[u8])] = &[
        (b"Accept", b"text/html"),
        (b"Accept-Charset", b"iso-8859-1"),
        (b"Accept-Encoding", b"gzip"),
        (b"Accept-Language", b"fi"),
        (b"Authorization", b"Basic dXNlcjE6c2VjcmV0"),
        (b"Expect", b"100-continue"),
        (b"From", b"user@nokia.com"),
        (b"Host", b"www.nokia.com:80"),
        (b"If-Match", b"\"entity_tag001\""),
        (b"If-Modified-Since", b"Tue, 11 Jul 2000 18:23:51 GMT"),
        (b"If-None-Match", b"\"entity_tag001\", \"tag02\""),
        (b"If-Range", b"Tue, 11 Jul 2000 18:23:51 GMT"),
        (b"If-Unmodified-Since", b"Tue, 11 Jul 2000 18:23:51 GMT"),
        (b"Location", b"a+a+://"),
        (b"Max-Forwards", b"3"),
        (b"Proxy-Authorization", b"Basic dXNlcjE6c2VjcmV0"),
        (b"Range", b"bytes=100-599"),
        (b"Referer", b"http://www.microsoft.com/resources.asp"),
        (b"TE", b"trailers"),
        (
            b"User-Agent",
            b"Mozilla/4.0 (compatible; MSIE 5.5; Windows NT 5.0)",
        ),
        (
            b"Cookie",
            b"$Version=\"1\";user=\"WILE_E_COYOTE\";$Path=\"/acme\"",
        ),
        (b"Cache-Control", b"max-age=10"),
        (b"Pragma", b"no-cache"),
        (b"Transfer-Encoding", b"chunked, deflate"),
        (b"Upgrade", b"SHTTP/1.3, TLS/1.0"),
        (b"Via", b"HTTP/1.1 Proxy1"),
        (b"Proxy-Connection", b"keep-alive"),
        (b"Connection", b"close"),
        (b"Date", b"Tue, 11 Jul 2000 18:23:51 GMT"),
        (b"Trailer", b"Date, Connection"),
        (b"Warning", b"2112 www.nokia.com \"Disconnected Operation\""),
        (b"Retry-After", b"60"),
    ];

    for (name, value) in vectors {
        let header = HttpHeader::parse(name, value).unwrap_or_else(|error| {
            panic!(
                "{} failed for {}: {error}",
                String::from_utf8_lossy(name),
                String::from_utf8_lossy(value)
            )
        });
        assert!(
            !matches!(header, HttpHeader::Unknown(_)),
            "{} was not typed",
            String::from_utf8_lossy(name)
        );
        assert_eq!(
            header.encode_value().as_slice(),
            *value,
            "{} did not preserve its upstream encoding",
            String::from_utf8_lossy(name)
        );
        let reparsed = HttpHeader::parse(header.name(), &header.encode_value()).unwrap();
        assert_eq!(reparsed.encode_value(), header.encode_value());
    }
}

#[test]
fn upstream_chunked_parser_vector_merges_repeated_transfer_encoding() {
    let message = HttpMessage::parse(UPSTREAM_CHUNKED).unwrap();
    assert!(message.start_line.is_status());
    assert_eq!(message.framing, BodyFraming::Chunked);
    assert_eq!(message.body.len(), 85);
    assert!(message.body.starts_with(b"<!DOCTYPE HTML PUBLIC"));
    assert!(message.body.ends_with(b"</html>\r\n"));

    let transfer_encoding = message.transfer_encoding().unwrap();
    assert_eq!(
        transfer_encoding.items,
        vec![b"chunked".to_vec(), b"gzip".to_vec(), b"deflate".to_vec()]
    );

    let content_encoding_items = message
        .headers
        .iter()
        .filter_map(|header| match header {
            HttpHeader::ContentEncoding(encoding) => Some(&encoding.items),
            _ => None,
        })
        .flatten()
        .cloned()
        .collect::<Vec<_>>();
    assert_eq!(
        content_encoding_items,
        vec![b"identity".to_vec(), b"gzip".to_vec(), b"deflate".to_vec()]
    );

    let set_cookies = message
        .headers
        .iter()
        .filter_map(|header| match header {
            HttpHeader::SetCookie(cookie) => Some(cookie),
            _ => None,
        })
        .count();
    assert_eq!(set_cookies, 2);

    assert!(message
        .trailers
        .iter()
        .any(|header| matches!(header, HttpHeader::Date(_))));
}

#[test]
fn repeated_transfer_encoding_compatibility_handles_folding_and_empty_fields() {
    let wire = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked,\r\n gzip\r\nServer: test\r\nTransfer-Encoding: deflate\r\n\r\n0\r\n\r\n";
    let message = HttpMessage::parse(wire).unwrap();
    assert_eq!(
        message.transfer_encoding().unwrap().items,
        vec![b"chunked".to_vec(), b"gzip".to_vec(), b"deflate".to_vec()]
    );

    let empty_first =
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding:\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n";
    let message = HttpMessage::parse(empty_first).unwrap();
    assert_eq!(
        message.transfer_encoding().unwrap().items,
        vec![b"chunked".to_vec()]
    );
    assert_eq!(message.framing, BodyFraming::Chunked);
}

#[test]
fn upstream_custom_version_response_parses() {
    let message =
        HttpMessage::parse(b"HTTP/2.0 401 Unauthorized\r\nContent-Length: 0\r\n\r\n").unwrap();
    let status = message.start_line.status().unwrap();
    assert_eq!(status.version, HttpVersion::Custom("HTTP/2.0".into()));
    assert_eq!(status.status, 401);
    assert_eq!(status.reason, b"Unauthorized");
}

#[test]
fn upstream_response_vector_round_trip() {
    let message = HttpMessage::parse(UPSTREAM_RESPONSE).unwrap();
    let status = message.start_line.status().unwrap();
    assert_eq!(status.status, 200);
    assert_eq!(status.reason, b"Ok");
    assert_eq!(message.content_length().unwrap().0, 70);
    assert_eq!(message.body.len(), 70);

    let age = typed(&message, |header| match header {
        HttpHeader::Age(age) => Some(*age),
        _ => None,
    });
    assert_eq!(age.seconds, 2_147_483_648);

    let retry_after = typed(&message, |header| match header {
        HttpHeader::RetryAfter(retry_after) => Some(*retry_after),
        _ => None,
    });
    assert!(matches!(retry_after, RetryAfter::Date(_)));

    let if_range = typed(&message, |header| match header {
        HttpHeader::IfRange(if_range) => Some(if_range),
        _ => None,
    });
    assert_eq!(if_range, &IfRange::Tag(b"\"tag02\"".to_vec()));

    let content_range = typed(&message, |header| match header {
        HttpHeader::ContentRange(range) => Some(*range),
        _ => None,
    });
    assert_eq!(
        content_range.bytes,
        ContentRangeBytes::Range {
            first: 2543,
            last: 4532
        }
    );
    assert_eq!(content_range.instance_length, Some(7898));

    let auth = typed(&message, |header| match header {
        HttpHeader::WwwAuthenticate(auth) => Some(auth),
        _ => None,
    });
    assert_eq!(auth.scheme, b"Digest");
    assert!(auth.params.iter().any(|param| param == b"algorithm=MD5"));

    let encoded = message.encode();
    assert_eq!(encoded.as_ref(), UPSTREAM_RESPONSE);
    let reparsed = HttpMessage::parse(encoded).unwrap();
    assert_eq!(reparsed.body, message.body);
    assert_eq!(reparsed.content_length(), message.content_length());
}

#[test]
fn upstream_date_retry_after_and_location_vectors() {
    const NTP_UNIX_DELTA: u64 = 2_208_988_800;
    let vectors = [
        (
            "Wed, 15 Nov 1995 06:25:24 GMT",
            NTP_UNIX_DELTA + 816_416_724,
        ),
        (
            "Wed, 15 Nov 1995 04:58:08 GMT",
            NTP_UNIX_DELTA + 816_411_488,
        ),
        (
            "Tue, 15 Nov 1994 08:12:31 GMT",
            NTP_UNIX_DELTA + 784_887_151,
        ),
        ("Fri Jan 30 12:21:09 2004", NTP_UNIX_DELTA + 1_075_465_269),
        ("Fri Jan  1 12:21:09 2004", NTP_UNIX_DELTA + 1_072_959_669),
        (
            "Tuesday, 15-Nov-94 08:12:31 GMT",
            NTP_UNIX_DELTA + 784_887_151,
        ),
    ];

    for (wire, expected) in vectors {
        let date = match HttpHeader::parse(b"Date", wire.as_bytes()).unwrap() {
            HttpHeader::Date(date) => date,
            _ => unreachable!(),
        };
        assert_eq!(date.time, expected, "{wire}");

        let retry_after = match HttpHeader::parse(b"Retry-After", wire.as_bytes()).unwrap() {
            HttpHeader::RetryAfter(retry_after) => retry_after,
            _ => unreachable!(),
        };
        assert_eq!(retry_after, RetryAfter::Date(expected), "{wire}");
    }

    let retry_after = match HttpHeader::parse(b"Retry-After", b"121").unwrap() {
        HttpHeader::RetryAfter(retry_after) => retry_after,
        _ => unreachable!(),
    };
    assert_eq!(retry_after, RetryAfter::Delta(121));

    let location = match HttpHeader::parse(
        b"Location",
        b"http://www.google.fi/cxfer?c=PREF%3D:TM%3D1105378671:S%3DfoewuOwfszMIFJbP&prev=/",
    )
    .unwrap()
    {
        HttpHeader::Location(location) => location,
        _ => unreachable!(),
    };
    assert_eq!(location.url.host.as_deref(), Some("www.google.fi"));
    assert!(location.url.root);
    assert_eq!(location.url.path.as_deref(), Some("cxfer"));
    assert_eq!(
        location.url.headers.as_deref(),
        Some("c=PREF%3D:TM%3D1105378671:S%3DfoewuOwfszMIFJbP&prev=/")
    );
}

#[test]
fn upstream_range_and_query_vectors() {
    for (input, encoded) in [
        ("bytes = 0 - 499", "bytes=0-499"),
        ("bytes=,500 - 999", "bytes=500-999"),
        ("bytes= - 500", "bytes=-500"),
        ("bytes=9500-", "bytes=9500-"),
        ("bytes=0- 0 , -  1", "bytes=0-0, -1"),
        ("bytes=500-600 , 601 - 999 ,,", "bytes=500-600, 601-999"),
        ("bytes=500-700,601-999", "bytes=500-700, 601-999"),
        ("bytes=0001-000002", "bytes=0001-000002"),
        (
            "bytes=999999999999999999999999999999-1000000000000000000000000000000",
            "bytes=999999999999999999999999999999-1000000000000000000000000000000",
        ),
    ] {
        let header = match HttpHeader::parse(b"Range", input.as_bytes()).unwrap() {
            HttpHeader::Range(range) => range,
            _ => panic!("Range did not parse as typed header"),
        };
        assert_eq!(header.encode(), encoded.as_bytes());
    }

    let header = match HttpHeader::parse(b"Range", b"bytes=0- 0 , -  1").unwrap() {
        HttpHeader::Range(range) => range,
        _ => unreachable!(),
    };
    assert_eq!(
        header.specs,
        vec![
            RangeSpec::Range {
                first: b"0".to_vec(),
                last: Some(b"0".to_vec())
            },
            RangeSpec::Suffix(b"1".to_vec())
        ]
    );

    let (count, values) = http_query_parse("foo=bar&bar=baz", &["foo=", "bar=", "baz="]);
    assert_eq!(count, 2);
    assert_eq!(values[0].as_deref(), Some(&b"bar"[..]));
    assert_eq!(values[1].as_deref(), Some(&b"baz"[..]));
    assert_eq!(values[2], None);

    let (count, values) =
        http_query_parse("f%6fo=b%61r&bar=baz&bazibazuki", &["foo=", "bar=", "baz"]);
    assert_eq!(count, 3);
    assert_eq!(values[0].as_deref(), Some(&b"bar"[..]));
    assert_eq!(values[1].as_deref(), Some(&b"baz"[..]));
    assert_eq!(values[2].as_deref(), Some(&b"ibazuki"[..]));
}

#[test]
fn http09_empty_version_request_round_trip() {
    let wire = b"GET /foo \r\n\r\n";
    let message = HttpMessage::parse(wire).unwrap();
    assert_eq!(
        message.start_line.request().unwrap().version,
        HttpVersion::Http09
    );
    assert_eq!(message.encode().as_ref(), wire);

    for wire in [b"GET /foo\r\n".as_slice(), b"GET /foo\n\t ".as_slice()] {
        let simple = HttpMessage::parse(wire).unwrap();
        let request = simple.start_line.request().unwrap();
        assert_eq!(request.version, HttpVersion::Http09);
        assert_eq!(request.url.to_string(), "/foo");
        assert_eq!(simple.framing, BodyFraming::None);
        assert!(simple.headers.is_empty());
        assert!(simple.body.is_empty());
    }

    assert!(HttpMessage::parse(b"GET /foo HTTP/1.0\r\n").is_err());
    assert!(HttpMessage::parse(b"GET /foo\0HTTP/1.1\r\n").is_err());
}

#[test]
fn http10_fixed_body_round_trip() {
    let wire = b"POST /submit HTTP/1.0\r\nHost: example.test\r\nContent-Length: 4\r\n\r\ntest";
    let message = HttpMessage::parse(wire).unwrap();
    assert_eq!(
        message.start_line.request().unwrap().version,
        HttpVersion::Http10
    );
    assert_eq!(message.body.as_ref(), b"test");
    assert_eq!(message.encode().as_ref(), wire);

    let reparsed = HttpMessage::parse(message.encode()).unwrap();
    assert_eq!(reparsed, message);
}

#[test]
fn http11_fixed_length_request_round_trip_and_utf8_serialization() {
    let wire = b"PUT /upload HTTP/1.1\r\nHost: example.test\r\nContent-Type: text/plain\r\nContent-Length: 11\r\n\r\nhello world";
    let message = HttpMessage::parse(wire).unwrap();
    assert_eq!(
        message.start_line.request().unwrap().version,
        HttpVersion::Http11
    );
    assert_eq!(message.body.as_ref(), b"hello world");
    assert_eq!(message.encode().as_ref(), wire);
    assert_eq!(
        message.encode_string().unwrap(),
        String::from_utf8_lossy(wire)
    );

    let mut completed = message.clone();
    completed.complete_request().unwrap();
    assert_eq!(completed.content_length().unwrap().0, 11);

    let mut mismatched = message.clone();
    let content_length = mismatched
        .headers
        .iter_mut()
        .find_map(|header| match header {
            HttpHeader::ContentLength(length) => Some(length),
            _ => None,
        })
        .unwrap();
    *content_length = sofia_msg::ContentLength(999);
    mismatched.complete_request().unwrap();
    assert_eq!(mismatched.content_length().unwrap().0, 11);

    let mut message_complete = message.clone();
    message_complete.headers.iter_mut().for_each(|header| {
        if let HttpHeader::ContentLength(length) = header {
            *length = sofia_msg::ContentLength(999);
        }
    });
    message_complete.complete().unwrap();
    assert_eq!(message_complete.content_length().unwrap().0, 999);
}

#[test]
fn http11_close_delimited_response_round_trip() {
    let wire = b"HTTP/1.1 200 OK\r\nServer: sofia-rs\r\n\r\nclose-delimited-body";
    let message = HttpMessage::parse(wire).unwrap();
    assert_eq!(message.framing, BodyFraming::CloseDelimited);
    assert_eq!(message.body.as_ref(), b"close-delimited-body");
    assert_eq!(message.encode().as_ref(), wire);
}

#[test]
fn chunked_message_with_trailer_round_trip() {
    let wire = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTrailer: Date\r\n\r\n5\r\nhello\r\n0\r\nDate: Wed, 15 Nov 1995 06:25:24 GMT\r\n\r\n";
    let message = HttpMessage::parse(wire).unwrap();
    assert_eq!(message.framing, BodyFraming::Chunked);
    assert_eq!(message.body.as_ref(), b"hello");
    assert_eq!(message.trailers.len(), 1);

    let encoded = message.encode();
    let reparsed = HttpMessage::parse(encoded).unwrap();
    assert_eq!(reparsed.body, b"hello".as_slice());
    assert_eq!(reparsed.trailers.len(), 1);
    assert_eq!(reparsed.framing, BodyFraming::Chunked);

    let mut leading_lws = b"\n".to_vec();
    leading_lws.extend_from_slice(wire);
    assert!(HttpMessage::parse(leading_lws).is_ok());
}

#[test]
fn builder_transfer_encoding_updates_chunked_framing() {
    let message = HttpMessage::response(200)
        .unwrap()
        .with_header(HttpHeader::TransferEncoding(TransferEncoding::new(vec![
            b"chunked".to_vec(),
        ])));
    assert_eq!(message.framing, BodyFraming::Chunked);

    let encoded = message.encode();
    assert!(encoded.ends_with(b"\r\n0\r\n\r\n"));
    let reparsed = HttpMessage::parse(encoded).unwrap();
    assert_eq!(reparsed.framing, BodyFraming::Chunked);
    assert!(reparsed.body.is_empty());

    let chunked = || HttpHeader::TransferEncoding(TransferEncoding::new(vec![b"chunked".to_vec()]));
    let fixed_then_chunked = HttpMessage::response(200)
        .unwrap()
        .with_body(Bytes::from_static(b"hello"))
        .unwrap()
        .with_header(chunked());
    assert_eq!(fixed_then_chunked.framing, BodyFraming::Chunked);
    assert!(fixed_then_chunked.content_length().is_none());

    let chunked_then_length = HttpMessage::response(200)
        .unwrap()
        .with_header(chunked())
        .with_header(HttpHeader::ContentLength(ContentLength(0)));
    assert_eq!(chunked_then_length.framing, BodyFraming::Chunked);
    assert!(chunked_then_length.content_length().is_none());

    let mut no_body = HttpMessage::response(204).unwrap().with_header(chunked());
    no_body.complete().unwrap();
    assert_eq!(no_body.framing, BodyFraming::None);
}

#[test]
fn completion_preserves_chunked_transfer_codings() {
    let response_wire = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked, gzip\r\n\r\n0\r\n\r\n";

    let mut edited = HttpMessage::parse(response_wire).unwrap();
    edited.set_body(Bytes::from_static(b"hello")).unwrap();
    assert!(edited.transfer_encoding().is_some());
    assert_eq!(
        edited.transfer_encoding_items().collect::<Vec<_>>(),
        vec![b"chunked".as_slice(), b"gzip".as_slice()]
    );
    assert!(edited.content_length().is_none());
    assert_eq!(edited.framing, BodyFraming::Chunked);
    let encoded = edited.encode();
    let reparsed = HttpMessage::parse(encoded).unwrap();
    assert_eq!(reparsed.body, b"hello".as_slice());
    assert_eq!(reparsed.framing, BodyFraming::Chunked);
    assert_eq!(
        reparsed.transfer_encoding_items().collect::<Vec<_>>(),
        vec![b"chunked".as_slice(), b"gzip".as_slice()]
    );

    let mut completed = HttpMessage::parse(response_wire).unwrap();
    completed.complete().unwrap();
    assert!(completed.transfer_encoding().is_some());
    assert!(completed.content_length().is_none());
    assert_eq!(completed.framing, BodyFraming::Chunked);

    let mut request = HttpMessage::parse(
        b"POST / HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
    )
    .unwrap();
    request.complete_request().unwrap();
    assert!(request.transfer_encoding().is_some());
    assert!(request.content_length().is_none());
    assert_eq!(request.framing, BodyFraming::Chunked);
}

#[test]
fn lf_and_cr_only_chunked_vectors_parse() {
    for (line, size1, size2) in [("\n", "48", "8"), ("\r", "48", "8")] {
        let wire = format!(
            "HTTP/1.1 200 OK{line}Server: Apache/1.3.11 (Unix) tomcat/1.0{line}Transfer-Encoding: chunked{line}Content-Type: text/html{line}{line}{size1}{line}<!DOCTYPE HTML PUBLIC \"-//W3C//DTD HTML 4.0 Transitional//EN\">{line}{line}<html>{line}{line}{line}{size2}{line}</html>{line}{line}0{line}Date: Mon, 21 Oct 2002 13:10:41 GMT{line}{line}"
        );
        let message = HttpMessage::parse(wire.as_bytes()).unwrap();
        assert_eq!(message.body.len(), 72 + 8);
        assert!(message
            .trailers
            .iter()
            .any(|header| matches!(header, HttpHeader::Date(_))));
    }
}

#[test]
fn auth_and_cookie_round_trips() {
    let authorization = match HttpHeader::parse(
        b"Authorization",
        b"Digest username=\"user\", realm=\"example\", nonce=\"abc\", uri=\"/\", response=\"def\"",
    )
    .unwrap()
    {
        HttpHeader::Authorization(auth) => auth,
        _ => unreachable!(),
    };
    assert_eq!(authorization.scheme, b"Digest");
    assert!(authorization
        .params
        .iter()
        .any(|param| param == b"realm=\"example\""));
    let header = HttpHeader::Authorization(Authorization::new(
        authorization.scheme.clone(),
        authorization.params.clone(),
    ));
    let reparsed = HttpHeader::parse(b"Authorization", &header.encode_value()).unwrap();
    assert_eq!(reparsed.encode_value(), header.encode_value());

    let proxy = match HttpHeader::parse(b"Proxy-Authorization", b"Basic dXNlcjE6c2VjcmV0").unwrap()
    {
        HttpHeader::ProxyAuthorization(auth) => auth,
        _ => unreachable!(),
    };
    assert_eq!(proxy.scheme, b"Basic");
    let header =
        HttpHeader::ProxyAuthorization(ProxyAuthorization::new(proxy.scheme, proxy.params));
    assert_eq!(
        header.encode(),
        b"Proxy-Authorization: Basic dXNlcjE6c2VjcmV0\r\n"
    );

    let cookie = match HttpHeader::parse(
        b"Cookie",
        b"$Version=1;foo=bar;$Domain=.nokia.com;$Path=\"\",  , bar=bazzz;$Domain=.research.nokia.com;$Path=\"\";hum=ham;$Domain=.nokia.fi;$Path=\"/sofia\"",
    )
    .unwrap()
    {
        HttpHeader::Cookie(cookie) => cookie,
        _ => unreachable!(),
    };
    assert_eq!(cookie.version.as_deref(), Some(&b"1"[..]));
    assert_eq!(cookie.name.as_deref(), Some(&b"foo=bar"[..]));
    let reparsed = match HttpHeader::parse(b"Cookie", &cookie.encode()).unwrap() {
        HttpHeader::Cookie(cookie) => cookie,
        _ => unreachable!(),
    };
    assert_eq!(reparsed.params, cookie.params);

    let set_cookie = match HttpHeader::parse(
        b"Set-Cookie",
        b"user=\"WILE_E_COYOTE\";Version=\"1\";Path=\"/acme\"",
    )
    .unwrap()
    {
        HttpHeader::SetCookie(set_cookie) => set_cookie,
        _ => unreachable!(),
    };
    let first = set_cookie.first().unwrap();
    assert_eq!(first.name, b"user=\"WILE_E_COYOTE\"");
    assert_eq!(first.version.as_deref(), Some(&b"\"1\""[..]));
    assert_eq!(first.path.as_deref(), Some(&b"\"/acme\""[..]));
    let header = HttpHeader::SetCookie(SetCookie::new(set_cookie.cookies));
    let reparsed = HttpHeader::parse(b"Set-Cookie", &header.encode_value()).unwrap();
    assert_eq!(reparsed.encode_value(), header.encode_value());
}

#[test]
fn websocket_upgrade_request_and_response_are_typed() {
    let request_wire = b"GET /chat HTTP/1.1\r\nHost: example.com\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Protocol: sip\r\nSec-WebSocket-Version: 13\r\n\r\n";
    let request = HttpMessage::parse(request_wire).unwrap();
    assert!(request.connection_requests_upgrade());
    assert!(request.upgrades_to_websocket());
    assert_eq!(
        request.sec_websocket_key().unwrap(),
        &SecWebSocketKey::new(b"dGhlIHNhbXBsZSBub25jZQ==".to_vec())
    );
    assert_eq!(
        request.sec_websocket_protocol().unwrap(),
        &SecWebSocketProtocol::new(b"sip".to_vec())
    );
    assert_eq!(
        request.sec_websocket_version().unwrap(),
        &SecWebSocketVersion::new(b"13".to_vec())
    );

    let response_wire = b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\nSec-WebSocket-Protocol: sip\r\n\r\n";
    let response = HttpMessage::parse(response_wire).unwrap();
    assert_eq!(response.start_line.status().unwrap().status, 101);
    assert_eq!(
        response.sec_websocket_accept().unwrap(),
        &SecWebSocketAccept::new(b"s3pPLMBiTxaQ9kYGzzhZRbK+xOo=".to_vec())
    );
    assert!(response.connection_requests_upgrade());
    assert!(response.upgrades_to_websocket());

    let reparsed = HttpMessage::parse(response.encode()).unwrap();
    assert_eq!(reparsed.start_line.status().unwrap().status, 101);
}

#[test]
fn raw_message_conversion_and_unknown_headers() {
    let raw = RawMessage::parse_http(b"GET / HTTP/1.1\r\nX-Extension: abc\r\n\r\n").unwrap();
    let typed = HttpMessage::from_raw_message(&raw).unwrap();
    assert!(typed
        .headers
        .iter()
        .any(|header| matches!(header, HttpHeader::Unknown(unknown) if unknown.name == b"X-Extension" && unknown.value == b"abc")));

    let raw_round_trip = typed.to_raw_message();
    let typed_round_trip = HttpMessage::from_raw_message(&raw_round_trip).unwrap();
    assert_eq!(typed_round_trip, typed);
}

#[test]
fn http_url_cmp_adds_path_and_query_after_url_cmp() {
    use std::cmp::Ordering;

    let base = sofia_url::Url::parse("http://example.com/root?a=1").unwrap();
    let same = sofia_url::Url::parse("http://example.com/root?a=1").unwrap();
    let other_path = sofia_url::Url::parse("http://example.com/root2?a=1").unwrap();
    let other_query = sofia_url::Url::parse("http://example.com/root?a=2").unwrap();
    assert_eq!(http_url_cmp(&base, &same), Ordering::Equal);
    assert_eq!(http_url_cmp(&base, &other_path), Ordering::Less);
    assert_eq!(http_url_cmp(&base, &other_query), Ordering::Less);
}

#[test]
fn strip_hostport_and_builder_helpers() {
    let mut url = sofia_url::Url::parse("https://user:pass@example.com:443#fragment").unwrap();
    http_strip_hostport(&mut url);
    assert_eq!(url.scheme, UrlScheme::Unknown);
    assert_eq!(url.to_string(), "/");

    let message = HttpMessage::request(HttpMethod::Get, "http://example.com/ws")
        .unwrap()
        .with_header(HttpHeader::Host(Host::new(b"example.com".to_vec(), None)))
        .with_header(HttpHeader::Connection(Connection::new(vec![
            b"upgrade".to_vec()
        ])))
        .with_header(HttpHeader::Upgrade(Upgrade::new(vec![
            b"websocket".to_vec()
        ])))
        .with_body(Bytes::from_static(b"body"))
        .unwrap();
    assert_eq!(message.content_length().unwrap().0, 4);
    assert_eq!(message.body.as_ref(), b"body");
    assert!(message.connection_requests_upgrade());
    assert!(message.upgrades_to_websocket());

    let response = HttpMessage::response(101).unwrap();
    assert_eq!(
        response.start_line.status().unwrap().reason,
        b"Switching Protocols"
    );
}

#[test]
fn cookie_and_set_cookie_upstream_edge_vectors() {
    let cookie = match HttpHeader::parse(b"Cookie", b"foo=bar=baz1").unwrap() {
        HttpHeader::Cookie(Cookie { params, .. }) => params,
        _ => unreachable!(),
    };
    assert_eq!(cookie, vec![b"foo=bar=baz1".to_vec()]);

    let set_cookie = match HttpHeader::parse(
        b"Set-Cookie",
        b"foo=bar;Domain=.nokia.com;Path=\"\";Foo=bar;Version=1",
    )
    .unwrap()
    {
        HttpHeader::SetCookie(set_cookie) => set_cookie,
        _ => unreachable!(),
    };
    let first = set_cookie.first().unwrap();
    assert_eq!(first.name, b"foo=bar");
    assert_eq!(first.version.as_deref(), Some(&b"1"[..]));
    assert_eq!(first.max_age, None);
    assert!(!first.secure);
}

#[test]
fn websocket_key_headers_encode_as_generic_values() {
    for (name, value) in [
        (
            b"Sec-WebSocket-Key".as_slice(),
            b"dGhlIHNhbXBsZSBub25jZQ==".as_slice(),
        ),
        (
            b"Sec-WebSocket-Accept".as_slice(),
            b"s3pPLMBiTxaQ9kYGzzhZRbK+xOo=".as_slice(),
        ),
        (b"Sec-WebSocket-Protocol".as_slice(), b"sip".as_slice()),
        (b"Sec-WebSocket-Version".as_slice(), b"13".as_slice()),
    ] {
        let header = HttpHeader::parse(name, value).unwrap();
        assert!(!matches!(header, HttpHeader::Unknown(_)));
        assert_eq!(header.encode_value(), value);
    }
}

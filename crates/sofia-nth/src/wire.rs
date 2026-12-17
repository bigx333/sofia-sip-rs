//! Method-aware incremental HTTP/1.x wire framing.
//!
//! `sofia-msg` intentionally implements protocol-neutral framing. HTTP
//! responses to `HEAD` are the one important place where correct framing also
//! depends on the outbound request method: a `Content-Length` describes the
//! body a corresponding `GET` would have had, but no body bytes follow. This
//! module performs the small amount of method-aware frame-boundary scanning
//! required for that case, then delegates typed start-line, header, chunk,
//! and body validation to `sofia-http`/`sofia-msg`.

use bytes::{Bytes, BytesMut};
use sofia_http::{HttpHeader, HttpMessage};
use sofia_msg::{BodyFraming, MsgError, RawHeader, RawMessage, StartLine};

use crate::error::{NthError, Result};

const MAX_HEAD_SIZE: usize = 64 * 1024;

fn invalid_header() -> NthError {
    NthError::Message(MsgError::InvalidHeader)
}

fn invalid_chunked() -> NthError {
    NthError::Message(MsgError::InvalidChunkedBody)
}

fn is_lws(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t' | b'\r' | b'\n')
}

/// Returns true when `value` can be emitted as one HTTP field value without
/// splitting headers or embedding control bytes.
pub(crate) fn valid_http_field_value(value: &str) -> bool {
    value
        .bytes()
        .all(|byte| byte == b'\t' || (0x20..0x7f).contains(&byte) || byte >= 0x80)
}

/// Validates that typed headers serialize to exactly one header line each.
///
/// Header construction helpers in `sofia-http` intentionally preserve raw
/// wire values for compatibility. The transaction layer is the point where
/// those values become wire bytes, so reject embedded CR/LF here instead of
/// allowing response-splitting or request-smuggling bytes to escape.
pub(crate) fn validate_encoded_headers(headers: &[HttpHeader]) -> Result<()> {
    for header in headers {
        let encoded = header.encode();
        let interior = encoded
            .strip_suffix(b"\r\n")
            .ok_or_else(|| NthError::InvalidHeaderValue(header_name_text(header)))?;
        if interior.iter().any(|byte| {
            matches!(byte, b'\r' | b'\n') || (*byte < 0x20 && *byte != b'\t') || *byte == 0x7f
        }) {
            return Err(NthError::InvalidHeaderValue(header_name_text(header)));
        }
    }
    Ok(())
}

fn header_name_text(header: &HttpHeader) -> String {
    String::from_utf8_lossy(header.name()).into_owned()
}

fn trim_lws(mut value: &[u8]) -> &[u8] {
    while matches!(value.first(), Some(byte) if is_lws(*byte)) {
        value = &value[1..];
    }
    while matches!(value.last(), Some(byte) if is_lws(*byte)) {
        value = &value[..value.len() - 1];
    }
    value
}

/// Returns `(line_end, line_ending_len)`. CR, LF, and CRLF are accepted in
/// the same permissive style as Sofia's parser. At a non-EOF buffer boundary
/// a trailing CR is not yet a complete line ending because an LF may follow.
fn find_line_end(data: &[u8], pos: usize, eof: bool) -> Option<(usize, usize)> {
    if pos > data.len() {
        return None;
    }
    let mut index = pos;
    while index < data.len() {
        match data[index] {
            b'\n' => return Some((index, 1)),
            b'\r' => {
                if index + 1 < data.len() {
                    return Some((index, if data[index + 1] == b'\n' { 2 } else { 1 }));
                }
                if eof {
                    return Some((index, 1));
                }
                return None;
            }
            _ => index += 1,
        }
    }
    eof.then_some((data.len(), 0))
}

fn split_first_line(line: &[u8]) -> Option<(&[u8], &[u8], &[u8])> {
    let first_end = line.iter().position(|byte| matches!(byte, b' ' | b'\t'))?;
    let first = &line[..first_end];
    if first.is_empty() {
        return None;
    }

    let mut second_start = first_end;
    while matches!(line.get(second_start), Some(b' ' | b'\t')) {
        second_start += 1;
    }
    if second_start >= line.len() {
        return None;
    }
    let second_end = line[second_start..]
        .iter()
        .position(|byte| matches!(byte, b' ' | b'\t'))
        .map(|pos| second_start + pos)
        .unwrap_or(line.len());
    let second = &line[second_start..second_end];
    if second.is_empty() {
        return None;
    }

    let mut third_start = second_end;
    while matches!(line.get(third_start), Some(b' ' | b'\t')) {
        third_start += 1;
    }
    let third = if third_start < line.len() {
        trim_lws(&line[third_start..])
    } else {
        &line[line.len()..line.len()]
    };
    Some((first, second, third))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BodyKind {
    None,
    Fixed(usize),
    Chunked,
    CloseDelimited,
}

#[derive(Clone, Debug)]
struct HeadScan {
    start: usize,
    end: usize,
    first_line: Vec<u8>,
    headers: Vec<RawHeader>,
    is_status: bool,
    status: Option<u32>,
}

fn scan_header_lines(
    data: &[u8],
    mut pos: usize,
    eof: bool,
) -> Result<Option<(Vec<RawHeader>, usize)>> {
    let mut headers: Vec<RawHeader> = Vec::new();

    loop {
        let Some((line_end, ending_len)) = find_line_end(data, pos, eof) else {
            return Ok(None);
        };
        if ending_len == 0 && line_end == data.len() {
            // HTTP header blocks must end in an empty line. EOF after a
            // partial header is a truncated message rather than a complete
            // header section.
            return Ok(None);
        }
        let line = &data[pos..line_end];
        let next = line_end + ending_len;
        if line.is_empty() {
            return Ok(Some((headers, next)));
        }

        if matches!(line.first(), Some(b' ' | b'\t')) {
            let Some(last) = headers.last_mut() else {
                return Err(invalid_header());
            };
            let continuation = trim_lws(line);
            if !continuation.is_empty() {
                let mut value = last.value.to_vec();
                if !value.is_empty() {
                    value.push(b' ');
                }
                value.extend_from_slice(continuation);
                last.value = Bytes::from(value).into();
            }
        } else {
            let Some(colon) = line.iter().position(|byte| *byte == b':') else {
                return Err(invalid_header());
            };
            let name = trim_lws(&line[..colon]);
            let mut value_start = colon + 1;
            while matches!(line.get(value_start), Some(b' ' | b'\t')) {
                value_start += 1;
            }
            let value = trim_lws(&line[value_start..]);
            let header =
                RawHeader::try_new(name.to_vec(), value.to_vec()).map_err(NthError::Message)?;
            headers.push(header);
        }
        pos = next;
    }
}

fn scan_head(data: &[u8], eof: bool) -> Result<Option<HeadScan>> {
    let mut start = 0usize;
    while start < data.len() && is_lws(data[start]) {
        start += 1;
    }
    if start == data.len() {
        return Ok(None);
    }

    let Some((first_end, first_ending)) = find_line_end(data, start, eof) else {
        return Ok(None);
    };
    if first_end == start {
        return Err(NthError::Message(MsgError::InvalidStartLine));
    }
    let first_line = data[start..first_end].to_vec();
    let mut pos = first_end + first_ending;
    while matches!(data.get(pos), Some(b' ' | b'\t')) {
        pos += 1;
    }

    let Some((headers, end)) = scan_header_lines(data, pos, eof)? else {
        return Ok(None);
    };

    let (is_status, status) = match split_first_line(&first_line) {
        Some((first, second, _)) => {
            let numeric_status = !second.is_empty() && second.iter().all(u8::is_ascii_digit);
            let status = if first.contains(&b'/') && numeric_status {
                std::str::from_utf8(second)
                    .ok()
                    .and_then(|text| text.parse().ok())
            } else {
                None
            };
            (first.contains(&b'/') && numeric_status, status)
        }
        None => (false, None),
    };

    Ok(Some(HeadScan {
        start,
        end,
        first_line,
        headers,
        is_status,
        status,
    }))
}

fn header_values<'a>(
    headers: &'a [RawHeader],
    name: &'a [u8],
) -> impl Iterator<Item = &'a [u8]> + 'a {
    headers
        .iter()
        .filter(move |header| header.name.eq_ignore_ascii_case(name))
        .map(|header| header.value.as_ref())
}

fn transfer_encoding_items(headers: &[RawHeader]) -> Vec<Vec<u8>> {
    let mut items = Vec::new();
    for value in header_values(headers, b"Transfer-Encoding") {
        for item in value.split(|byte| *byte == b',') {
            items.push(trim_lws(item).to_vec());
        }
    }
    items
}

fn expect_continue_requested(head: &HeadScan) -> bool {
    if head.is_status {
        return false;
    }
    let Some((_, _, version)) = split_first_line(&head.first_line) else {
        return false;
    };
    if !version.eq_ignore_ascii_case(b"HTTP/1.1") {
        return false;
    }
    header_values(&head.headers, b"Expect").any(|value| {
        value
            .split(|byte| *byte == b',')
            .map(trim_lws)
            .any(|item| item.eq_ignore_ascii_case(b"100-continue"))
    })
}

fn first_transfer_coding_is_identity(items: &[Vec<u8>]) -> bool {
    match items.first() {
        Some(first) => first.eq_ignore_ascii_case(b"identity"),
        None => true,
    }
}

fn content_length(headers: &[RawHeader]) -> Result<Option<usize>> {
    let Some(value) = header_values(headers, b"Content-Length").next() else {
        return Ok(None);
    };
    let text = std::str::from_utf8(trim_lws(value))
        .map_err(|_| NthError::Message(MsgError::InvalidNumber))?;
    let length = text
        .parse::<usize>()
        .map_err(|_| NthError::Message(MsgError::InvalidNumber))?;
    Ok(Some(length))
}

fn body_kind(head: &HeadScan, head_response: bool, max_body_size: usize) -> Result<BodyKind> {
    let no_body_status = head
        .status
        .is_some_and(|status| status < 200 || status == 204 || status == 304);
    if head_response || no_body_status {
        return Ok(BodyKind::None);
    }

    let transfer_items = transfer_encoding_items(&head.headers);
    if !first_transfer_coding_is_identity(&transfer_items) {
        return Ok(BodyKind::Chunked);
    }

    if let Some(length) = content_length(&head.headers)? {
        if length > max_body_size {
            return Err(NthError::BodyTooLarge {
                size: length,
                max: max_body_size,
            });
        }
        return Ok(BodyKind::Fixed(length));
    }

    if head.is_status {
        Ok(BodyKind::CloseDelimited)
    } else {
        Ok(BodyKind::None)
    }
}

fn scan_trailer_end(data: &[u8], mut pos: usize, eof: bool) -> Result<Option<usize>> {
    loop {
        let Some((line_end, ending_len)) = find_line_end(data, pos, eof) else {
            return Ok(None);
        };
        if ending_len == 0 {
            return Err(invalid_chunked());
        }
        let next = line_end + ending_len;
        if line_end == pos {
            return Ok(Some(next));
        }
        pos = next;
    }
}

fn scan_chunked_end(
    data: &[u8],
    mut pos: usize,
    eof: bool,
    max_body_size: usize,
) -> Result<Option<usize>> {
    let mut decoded_size = 0usize;

    loop {
        let Some((line_end, ending_len)) = find_line_end(data, pos, eof) else {
            return Ok(None);
        };
        if ending_len == 0 {
            return Err(invalid_chunked());
        }
        let line = &data[pos..line_end];
        let next = line_end + ending_len;

        // Sofia skips empty physical lines before a chunk header.
        if line.is_empty() {
            pos = next;
            continue;
        }

        let mut cursor = 0usize;
        while matches!(line.get(cursor), Some(b' ' | b'\t')) {
            cursor += 1;
        }
        let hex_start = cursor;
        let mut size = 0usize;
        while cursor < line.len() {
            let digit = match line[cursor] {
                b'0'..=b'9' => line[cursor] - b'0',
                b'a'..=b'f' => line[cursor] - b'a' + 10,
                b'A'..=b'F' => line[cursor] - b'A' + 10,
                _ => break,
            };
            size = size
                .checked_mul(16)
                .and_then(|value| value.checked_add(usize::from(digit)))
                .ok_or_else(invalid_chunked)?;
            cursor += 1;
        }
        if cursor == hex_start {
            return Err(invalid_chunked());
        }
        while matches!(line.get(cursor), Some(b' ' | b'\t')) {
            cursor += 1;
        }
        if cursor < line.len() && line[cursor] != b';' {
            return Err(invalid_chunked());
        }
        pos = next;

        if size == 0 {
            return scan_trailer_end(data, pos, eof);
        }

        decoded_size = decoded_size.checked_add(size).ok_or_else(invalid_chunked)?;
        if decoded_size > max_body_size {
            return Err(NthError::BodyTooLarge {
                size: decoded_size,
                max: max_body_size,
            });
        }

        let available = data.len().saturating_sub(pos);
        if available < size {
            if eof {
                return Err(NthError::Message(MsgError::TruncatedMessage {
                    expected: size,
                    available,
                }));
            }
            return Ok(None);
        }
        pos += size;

        match data.get(pos) {
            Some(b'\r') if pos + 1 < data.len() && data[pos + 1] == b'\n' => pos += 2,
            Some(b'\r') if pos + 1 == data.len() && !eof => return Ok(None),
            Some(b'\r') => pos += 1,
            Some(b'\n') => pos += 1,
            None if !eof => return Ok(None),
            _ => return Err(invalid_chunked()),
        }
    }
}

struct FrameScan {
    head: HeadScan,
    frame_end: usize,
    close_delimited: bool,
}

fn scan_frame(
    data: &[u8],
    eof: bool,
    head_response: bool,
    max_body_size: usize,
) -> Result<Option<FrameScan>> {
    let Some(head) = scan_head(data, eof)? else {
        if data.len() > MAX_HEAD_SIZE {
            return Err(NthError::MessageTooLarge {
                size: data.len(),
                max: MAX_HEAD_SIZE,
            });
        }
        return Ok(None);
    };
    if head.end.saturating_sub(head.start) > MAX_HEAD_SIZE {
        return Err(NthError::MessageTooLarge {
            size: head.end - head.start,
            max: MAX_HEAD_SIZE,
        });
    }
    let kind = body_kind(&head, head_response, max_body_size)?;
    let frame_end = match kind {
        BodyKind::None => Some(head.end),
        BodyKind::Fixed(length) => {
            let end = head
                .end
                .checked_add(length)
                .ok_or_else(|| NthError::BodyTooLarge {
                    size: usize::MAX,
                    max: max_body_size,
                })?;
            if data.len() >= end {
                Some(end)
            } else if eof {
                return Err(NthError::Message(MsgError::TruncatedMessage {
                    expected: length,
                    available: data.len().saturating_sub(head.end),
                }));
            } else {
                None
            }
        }
        BodyKind::Chunked => scan_chunked_end(data, head.end, eof, max_body_size)?,
        BodyKind::CloseDelimited => {
            let available = data.len().saturating_sub(head.end);
            if available > max_body_size {
                return Err(NthError::BodyTooLarge {
                    size: available,
                    max: max_body_size,
                });
            }
            eof.then_some(data.len())
        }
    };

    let Some(frame_end) = frame_end else {
        return Ok(None);
    };
    Ok(Some(FrameScan {
        head,
        frame_end,
        close_delimited: kind == BodyKind::CloseDelimited,
    }))
}

fn parse_head_response(head: &HeadScan) -> Result<HttpMessage> {
    let Some((version, status_text, reason)) = split_first_line(&head.first_line) else {
        return Err(NthError::InvalidResponse(
            "malformed status line".to_owned(),
        ));
    };
    if !status_text.iter().all(u8::is_ascii_digit) {
        return Err(NthError::InvalidResponse(
            "malformed status code".to_owned(),
        ));
    }
    let status = std::str::from_utf8(status_text)
        .ok()
        .and_then(|text| text.parse::<u32>().ok())
        .ok_or_else(|| NthError::InvalidResponse("malformed status code".to_owned()))?;
    let raw = RawMessage {
        start_line: StartLine::Status {
            version: Bytes::copy_from_slice(version).into(),
            status,
            reason: Bytes::copy_from_slice(reason).into(),
        },
        headers: head.headers.clone(),
        body: Default::default(),
        trailers: Vec::new(),
        framing: BodyFraming::None,
    };
    Ok(HttpMessage::from_raw_message(&raw)?)
}

/// A complete typed message and the connection-framing implication of its
/// wire representation.
pub(crate) struct WireMessage {
    /// Parsed typed HTTP message.
    pub(crate) message: HttpMessage,
    /// Whether the body was delimited by closing the connection.
    pub(crate) close_delimited: bool,
}

/// Incremental HTTP/1.x message parser with response-method context.
pub(crate) struct WireParser {
    buffer: BytesMut,
    max_message_size: usize,
    max_body_size: usize,
}

impl WireParser {
    /// Creates an empty parser with conservative aggregate wire and body
    /// limits.
    pub(crate) fn new(max_message_size: usize, max_body_size: usize) -> Self {
        Self {
            buffer: BytesMut::new(),
            max_message_size,
            max_body_size,
        }
    }

    /// Adds bytes read from the stream.
    pub(crate) fn feed(&mut self, chunk: &[u8]) -> Result<()> {
        let size = self.buffer.len().saturating_add(chunk.len());
        if size > self.max_message_size {
            return Err(NthError::MessageTooLarge {
                size,
                max: self.max_message_size,
            });
        }
        self.buffer.extend_from_slice(chunk);
        Ok(())
    }

    /// Number of unconsumed bytes currently buffered.
    pub(crate) fn buffered_len(&self) -> usize {
        self.buffer.len()
    }

    /// Whether a complete pending request head asks for `100 Continue` while
    /// its body has not yet been fully received.
    pub(crate) fn pending_expect_continue(&self) -> Result<bool> {
        let Some(head) = scan_head(&self.buffer, false)? else {
            return Ok(false);
        };
        Ok(expect_continue_requested(&head))
    }

    /// Extracts the next request, if one is complete.
    pub(crate) fn next_request(&mut self, eof: bool) -> Result<Option<WireMessage>> {
        self.next(false, eof)
    }

    /// Extracts the next response. `head_response` must be true exactly when
    /// the corresponding outbound request method was `HEAD`.
    pub(crate) fn next_response(
        &mut self,
        head_response: bool,
        eof: bool,
    ) -> Result<Option<WireMessage>> {
        self.next(head_response, eof)
    }

    fn next(&mut self, head_response: bool, eof: bool) -> Result<Option<WireMessage>> {
        // Sofia's stream parser tolerates leading whitespace and transports
        // use CRLF whitespace as keep-alive noise. It has no meaning at a
        // message boundary, so do not let an idle peer accumulate it in the
        // parser buffer.
        if !self.buffer.is_empty() && self.buffer.iter().all(|byte| is_lws(*byte)) {
            self.buffer.clear();
        }
        let Some(scan) = scan_frame(&self.buffer, eof, head_response, self.max_body_size)? else {
            return Ok(None);
        };
        if scan.frame_end > self.max_message_size {
            return Err(NthError::MessageTooLarge {
                size: scan.frame_end,
                max: self.max_message_size,
            });
        }
        let frame = self.buffer.split_to(scan.frame_end);
        let frame = &frame[scan.head.start..];

        let message = if head_response && scan.head.is_status {
            parse_head_response(&scan.head)?
        } else {
            HttpMessage::parse(frame)?
        };
        Ok(Some(WireMessage {
            message,
            close_delimited: scan.close_delimited,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn response_parser() -> WireParser {
        WireParser::new(64 * 1024, 64 * 1024)
    }

    #[test]
    fn head_response_with_content_length_completes_at_header_end() {
        let input = b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\n\r\n";
        let mut parser = response_parser();
        parser.feed(input).unwrap();
        let message = parser.next_response(true, false).unwrap().unwrap().message;
        assert_eq!(message.body.len(), 0);
        assert_eq!(
            message.content_length(),
            Some(sofia_http::ContentLength(11))
        );
    }

    #[test]
    fn get_response_with_content_length_waits_for_body() {
        let input = b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\n\r\nhello";
        let mut parser = response_parser();
        parser.feed(input).unwrap();
        assert!(parser.next_response(false, false).unwrap().is_none());
        parser.feed(b" world").unwrap();
        let message = parser.next_response(false, false).unwrap().unwrap().message;
        assert_eq!(message.body.as_ref(), b"hello world");
    }

    #[test]
    fn chunked_response_is_decoded_across_feed_boundaries() {
        let input = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
        let mut parser = response_parser();
        for byte in input {
            parser.feed(&[*byte]).unwrap();
        }
        let message = parser.next_response(false, false).unwrap().unwrap().message;
        assert_eq!(message.body.as_ref(), b"hello world");
    }

    #[test]
    fn informational_and_no_content_statuses_are_bodyless() {
        for status in [100, 199, 204, 304] {
            let input = format!(
                "HTTP/1.1 {status} Reason\r\nContent-Length: 99\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"
            );
            let mut parser = response_parser();
            parser.feed(input.as_bytes()).unwrap();
            let first = parser.next_response(false, false).unwrap().unwrap().message;
            assert_eq!(first.start_line.status().unwrap().status, status);
            assert!(first.body.is_empty());
            let second = parser.next_response(false, false).unwrap().unwrap().message;
            assert_eq!(second.start_line.status().unwrap().status, 200);
        }
    }

    #[test]
    fn oversized_incomplete_head_is_rejected_before_body_limit() {
        let mut parser = WireParser::new(1024 * 1024, 1024 * 1024);
        parser.feed(&vec![b'a'; MAX_HEAD_SIZE + 1]).unwrap();
        assert!(matches!(
            parser.next_request(false),
            Err(NthError::MessageTooLarge {
                max: MAX_HEAD_SIZE,
                ..
            })
        ));
    }

    #[test]
    fn close_delimited_body_limit_is_enforced_before_eof() {
        let mut parser = WireParser::new(64 * 1024, 4);
        parser.feed(b"HTTP/1.1 200 OK\r\n\r\nhello").unwrap();
        assert!(matches!(
            parser.next_response(false, false),
            Err(NthError::BodyTooLarge { size: 5, max: 4 })
        ));
    }

    #[test]
    fn close_delimited_response_completes_only_at_eof() {
        let mut parser = response_parser();
        parser.feed(b"HTTP/1.1 200 OK\r\n\r\nhello").unwrap();
        assert!(parser.next_response(false, false).unwrap().is_none());
        let message = parser.next_response(false, true).unwrap().unwrap();
        assert!(message.close_delimited);
        assert_eq!(message.message.body.as_ref(), b"hello");
    }
}

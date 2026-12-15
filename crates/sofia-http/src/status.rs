//! HTTP status codes and canonical reason phrases.
//!
//! The phrases are byte-for-byte the strings exported by upstream
//! `libsofia-sip-ua/http/http_status.c`. Uppercase constants are numeric
//! status codes for idiomatic Rust use; matching `*_PHRASE` constants hold
//! the canonical reason phrases.

macro_rules! status {
    ($code:ident, $phrase:ident, $status:literal, $phrase_text:literal) => {
        #[doc = concat!("`", stringify!($status), " ", $phrase_text, "` status code.")]
        pub const $code: u16 = $status;
        #[doc = concat!("Canonical reason phrase for `", stringify!($status), " ", $phrase_text, "`.")]
        pub const $phrase: &str = $phrase_text;
    };
}

status!(HTTP_100_CONTINUE, HTTP_100_CONTINUE_PHRASE, 100, "Continue");
status!(
    HTTP_101_SWITCHING,
    HTTP_101_SWITCHING_PHRASE,
    101,
    "Switching Protocols"
);
status!(HTTP_200_OK, HTTP_200_OK_PHRASE, 200, "OK");
status!(HTTP_201_CREATED, HTTP_201_CREATED_PHRASE, 201, "Created");
status!(HTTP_202_ACCEPTED, HTTP_202_ACCEPTED_PHRASE, 202, "Accepted");
status!(
    HTTP_203_NON_AUTH_INFO,
    HTTP_203_NON_AUTH_INFO_PHRASE,
    203,
    "Non-Authoritative Information"
);
status!(
    HTTP_204_NO_CONTENT,
    HTTP_204_NO_CONTENT_PHRASE,
    204,
    "No Content"
);
status!(
    HTTP_205_RESET_CONTENT,
    HTTP_205_RESET_CONTENT_PHRASE,
    205,
    "Reset Content"
);
status!(
    HTTP_206_PARTIAL_CONTENT,
    HTTP_206_PARTIAL_CONTENT_PHRASE,
    206,
    "Partial Content"
);
status!(
    HTTP_300_MULTIPLE_CHOICES,
    HTTP_300_MULTIPLE_CHOICES_PHRASE,
    300,
    "Multiple Choices"
);
status!(
    HTTP_301_MOVED_PERMANENTLY,
    HTTP_301_MOVED_PERMANENTLY_PHRASE,
    301,
    "Moved Permanently"
);
status!(HTTP_302_FOUND, HTTP_302_FOUND_PHRASE, 302, "Found");
status!(
    HTTP_303_SEE_OTHER,
    HTTP_303_SEE_OTHER_PHRASE,
    303,
    "See Other"
);
status!(
    HTTP_304_NOT_MODIFIED,
    HTTP_304_NOT_MODIFIED_PHRASE,
    304,
    "Not Modified"
);
status!(
    HTTP_305_USE_PROXY,
    HTTP_305_USE_PROXY_PHRASE,
    305,
    "Use Proxy"
);
status!(
    HTTP_307_TEMPORARY_REDIRECT,
    HTTP_307_TEMPORARY_REDIRECT_PHRASE,
    307,
    "Temporary Redirect"
);
status!(
    HTTP_400_BAD_REQUEST,
    HTTP_400_BAD_REQUEST_PHRASE,
    400,
    "Bad Request"
);
status!(
    HTTP_401_UNAUTHORIZED,
    HTTP_401_UNAUTHORIZED_PHRASE,
    401,
    "Unauthorized"
);
status!(
    HTTP_402_PAYMENT_REQUIRED,
    HTTP_402_PAYMENT_REQUIRED_PHRASE,
    402,
    "Payment Required"
);
status!(
    HTTP_403_FORBIDDEN,
    HTTP_403_FORBIDDEN_PHRASE,
    403,
    "Forbidden"
);
status!(
    HTTP_404_NOT_FOUND,
    HTTP_404_NOT_FOUND_PHRASE,
    404,
    "Not Found"
);
status!(
    HTTP_405_NOT_ALLOWED,
    HTTP_405_NOT_ALLOWED_PHRASE,
    405,
    "Method Not Allowed"
);
status!(
    HTTP_406_NOT_ACCEPTABLE,
    HTTP_406_NOT_ACCEPTABLE_PHRASE,
    406,
    "Not Acceptable"
);
status!(
    HTTP_407_PROXY_AUTH,
    HTTP_407_PROXY_AUTH_PHRASE,
    407,
    "Proxy Authentication Required"
);
status!(
    HTTP_408_TIMEOUT,
    HTTP_408_TIMEOUT_PHRASE,
    408,
    "Request Timeout"
);
status!(HTTP_409_CONFLICT, HTTP_409_CONFLICT_PHRASE, 409, "Conflict");
status!(HTTP_410_GONE, HTTP_410_GONE_PHRASE, 410, "Gone");
status!(
    HTTP_411_NO_LENGTH,
    HTTP_411_NO_LENGTH_PHRASE,
    411,
    "Length Required"
);
status!(
    HTTP_412_PRECONDITION,
    HTTP_412_PRECONDITION_PHRASE,
    412,
    "Precondition Failed"
);
status!(
    HTTP_413_ENTITY_TOO_LARGE,
    HTTP_413_ENTITY_TOO_LARGE_PHRASE,
    413,
    "Request Entity Too Large"
);
status!(
    HTTP_414_URI_TOO_LONG,
    HTTP_414_URI_TOO_LONG_PHRASE,
    414,
    "Request-URI Too Long"
);
status!(
    HTTP_415_MEDIA_TYPE,
    HTTP_415_MEDIA_TYPE_PHRASE,
    415,
    "Unsupported Media Type"
);
status!(
    HTTP_416_REQUESTED_RANGE,
    HTTP_416_REQUESTED_RANGE_PHRASE,
    416,
    "Requested Range Not Satisfiable"
);
status!(
    HTTP_417_EXPECTATION,
    HTTP_417_EXPECTATION_PHRASE,
    417,
    "Expectation Failed"
);
status!(
    HTTP_426_UPGRADE,
    HTTP_426_UPGRADE_PHRASE,
    426,
    "Upgrade Required"
);
status!(
    HTTP_500_INTERNAL_SERVER,
    HTTP_500_INTERNAL_SERVER_PHRASE,
    500,
    "Internal Server Error"
);
status!(
    HTTP_501_NOT_IMPLEMENTED,
    HTTP_501_NOT_IMPLEMENTED_PHRASE,
    501,
    "Not Implemented"
);
status!(
    HTTP_502_BAD_GATEWAY,
    HTTP_502_BAD_GATEWAY_PHRASE,
    502,
    "Bad Gateway"
);
status!(
    HTTP_503_NO_SERVICE,
    HTTP_503_NO_SERVICE_PHRASE,
    503,
    "Service Unavailable"
);
status!(
    HTTP_504_GATEWAY_TIMEOUT,
    HTTP_504_GATEWAY_TIMEOUT_PHRASE,
    504,
    "Gateway Timeout"
);
status!(
    HTTP_505_HTTP_VERSION,
    HTTP_505_HTTP_VERSION_PHRASE,
    505,
    "HTTP Version Not Supported"
);

/// Returns the canonical phrase for an HTTP status code.
///
/// This preserves upstream `http_status_phrase()` exactly: known codes return
/// their canonical phrase, unknown codes in the inclusive range 100..=699
/// return a single-space extension phrase, and codes outside that range return
/// `None` (the upstream `NULL`).
#[must_use]
pub fn http_status_phrase(status: u16) -> Option<&'static str> {
    if !(100..=699).contains(&status) {
        return None;
    }

    Some(match status {
        HTTP_100_CONTINUE => HTTP_100_CONTINUE_PHRASE,
        HTTP_101_SWITCHING => HTTP_101_SWITCHING_PHRASE,
        HTTP_200_OK => HTTP_200_OK_PHRASE,
        HTTP_201_CREATED => HTTP_201_CREATED_PHRASE,
        HTTP_202_ACCEPTED => HTTP_202_ACCEPTED_PHRASE,
        HTTP_203_NON_AUTH_INFO => HTTP_203_NON_AUTH_INFO_PHRASE,
        HTTP_204_NO_CONTENT => HTTP_204_NO_CONTENT_PHRASE,
        HTTP_205_RESET_CONTENT => HTTP_205_RESET_CONTENT_PHRASE,
        HTTP_206_PARTIAL_CONTENT => HTTP_206_PARTIAL_CONTENT_PHRASE,
        HTTP_300_MULTIPLE_CHOICES => HTTP_300_MULTIPLE_CHOICES_PHRASE,
        HTTP_301_MOVED_PERMANENTLY => HTTP_301_MOVED_PERMANENTLY_PHRASE,
        HTTP_302_FOUND => HTTP_302_FOUND_PHRASE,
        HTTP_303_SEE_OTHER => HTTP_303_SEE_OTHER_PHRASE,
        HTTP_304_NOT_MODIFIED => HTTP_304_NOT_MODIFIED_PHRASE,
        HTTP_305_USE_PROXY => HTTP_305_USE_PROXY_PHRASE,
        HTTP_307_TEMPORARY_REDIRECT => HTTP_307_TEMPORARY_REDIRECT_PHRASE,
        HTTP_400_BAD_REQUEST => HTTP_400_BAD_REQUEST_PHRASE,
        HTTP_401_UNAUTHORIZED => HTTP_401_UNAUTHORIZED_PHRASE,
        HTTP_402_PAYMENT_REQUIRED => HTTP_402_PAYMENT_REQUIRED_PHRASE,
        HTTP_403_FORBIDDEN => HTTP_403_FORBIDDEN_PHRASE,
        HTTP_404_NOT_FOUND => HTTP_404_NOT_FOUND_PHRASE,
        HTTP_405_NOT_ALLOWED => HTTP_405_NOT_ALLOWED_PHRASE,
        HTTP_406_NOT_ACCEPTABLE => HTTP_406_NOT_ACCEPTABLE_PHRASE,
        HTTP_407_PROXY_AUTH => HTTP_407_PROXY_AUTH_PHRASE,
        HTTP_408_TIMEOUT => HTTP_408_TIMEOUT_PHRASE,
        HTTP_409_CONFLICT => HTTP_409_CONFLICT_PHRASE,
        HTTP_410_GONE => HTTP_410_GONE_PHRASE,
        HTTP_411_NO_LENGTH => HTTP_411_NO_LENGTH_PHRASE,
        HTTP_412_PRECONDITION => HTTP_412_PRECONDITION_PHRASE,
        HTTP_413_ENTITY_TOO_LARGE => HTTP_413_ENTITY_TOO_LARGE_PHRASE,
        HTTP_414_URI_TOO_LONG => HTTP_414_URI_TOO_LONG_PHRASE,
        HTTP_415_MEDIA_TYPE => HTTP_415_MEDIA_TYPE_PHRASE,
        HTTP_416_REQUESTED_RANGE => HTTP_416_REQUESTED_RANGE_PHRASE,
        HTTP_417_EXPECTATION => HTTP_417_EXPECTATION_PHRASE,
        HTTP_426_UPGRADE => HTTP_426_UPGRADE_PHRASE,
        HTTP_500_INTERNAL_SERVER => HTTP_500_INTERNAL_SERVER_PHRASE,
        HTTP_501_NOT_IMPLEMENTED => HTTP_501_NOT_IMPLEMENTED_PHRASE,
        HTTP_502_BAD_GATEWAY => HTTP_502_BAD_GATEWAY_PHRASE,
        HTTP_503_NO_SERVICE => HTTP_503_NO_SERVICE_PHRASE,
        HTTP_504_GATEWAY_TIMEOUT => HTTP_504_GATEWAY_TIMEOUT_PHRASE,
        HTTP_505_HTTP_VERSION => HTTP_505_HTTP_VERSION_PHRASE,
        _ => " ",
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn upstream_status_phrases() {
        assert_eq!(HTTP_200_OK, 200);
        assert_eq!(HTTP_200_OK_PHRASE, "OK");
        assert_eq!(http_status_phrase(HTTP_100_CONTINUE), Some("Continue"));
        assert_eq!(
            http_status_phrase(HTTP_101_SWITCHING),
            Some("Switching Protocols")
        );
        assert_eq!(http_status_phrase(HTTP_200_OK), Some("OK"));
        assert_eq!(
            http_status_phrase(HTTP_203_NON_AUTH_INFO),
            Some("Non-Authoritative Information")
        );
        assert_eq!(
            http_status_phrase(HTTP_405_NOT_ALLOWED),
            Some("Method Not Allowed")
        );
        assert_eq!(
            http_status_phrase(HTTP_407_PROXY_AUTH),
            Some("Proxy Authentication Required")
        );
        assert_eq!(
            http_status_phrase(HTTP_416_REQUESTED_RANGE),
            Some("Requested Range Not Satisfiable")
        );
        assert_eq!(
            http_status_phrase(HTTP_426_UPGRADE),
            Some("Upgrade Required")
        );
        assert_eq!(
            http_status_phrase(HTTP_503_NO_SERVICE),
            Some("Service Unavailable")
        );
        assert_eq!(
            http_status_phrase(HTTP_505_HTTP_VERSION),
            Some("HTTP Version Not Supported")
        );
    }

    #[test]
    fn upstream_extension_and_out_of_range_behavior() {
        assert_eq!(http_status_phrase(599), Some(" "));
        assert_eq!(http_status_phrase(699), Some(" "));
        assert_eq!(http_status_phrase(99), None);
        assert_eq!(http_status_phrase(700), None);
    }
}

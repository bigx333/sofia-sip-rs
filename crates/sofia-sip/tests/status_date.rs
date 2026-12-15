use sofia_sip::core::Date;
use sofia_sip::status::*;

#[test]
fn status_phrases_match_upstream_table() {
    let table: &[(u16, &str)] = &[
        (SIP_100_TRYING, "Trying"),
        (SIP_180_RINGING, "Ringing"),
        (SIP_181_CALL_IS_BEING_FORWARDED, "Call Is Being Forwarded"),
        (SIP_182_QUEUED, "Queued"),
        (SIP_183_SESSION_PROGRESS, "Session Progress"),
        (SIP_200_OK, "OK"),
        (SIP_202_ACCEPTED, "Accepted"),
        (SIP_300_MULTIPLE_CHOICES, "Multiple Choices"),
        (SIP_301_MOVED_PERMANENTLY, "Moved Permanently"),
        (SIP_302_MOVED_TEMPORARILY, "Moved Temporarily"),
        (SIP_305_USE_PROXY, "Use Proxy"),
        (SIP_380_ALTERNATIVE_SERVICE, "Alternative Service"),
        (SIP_400_BAD_REQUEST, "Bad Request"),
        (SIP_401_UNAUTHORIZED, "Unauthorized"),
        (SIP_402_PAYMENT_REQUIRED, "Payment Required"),
        (SIP_403_FORBIDDEN, "Forbidden"),
        (SIP_404_NOT_FOUND, "Not Found"),
        (SIP_405_METHOD_NOT_ALLOWED, "Method Not Allowed"),
        (SIP_406_NOT_ACCEPTABLE, "Not Acceptable"),
        (SIP_407_PROXY_AUTH_REQUIRED, "Proxy Authentication Required"),
        (SIP_408_REQUEST_TIMEOUT, "Request Timeout"),
        (SIP_409_CONFLICT, "Conflict"),
        (SIP_410_GONE, "Gone"),
        (SIP_411_LENGTH_REQUIRED, "Length Required"),
        (SIP_412_PRECONDITION_FAILED, "Precondition Failed"),
        (SIP_413_REQUEST_TOO_LARGE, "Request Entity Too Large"),
        (SIP_414_REQUEST_URI_TOO_LONG, "Request-URI Too Long"),
        (SIP_415_UNSUPPORTED_MEDIA, "Unsupported Media Type"),
        (SIP_416_UNSUPPORTED_URI, "Unsupported URI Scheme"),
        (SIP_417_RESOURCE_PRIORITY, "Unknown Resource-Priority"),
        (SIP_420_BAD_EXTENSION, "Bad Extension"),
        (SIP_421_EXTENSION_REQUIRED, "Extension Required"),
        (
            SIP_422_SESSION_TIMER_TOO_SMALL,
            "Session Interval Too Small",
        ),
        (SIP_423_INTERVAL_TOO_BRIEF, "Interval Too Brief"),
        (SIP_428_USE_IDENTITY_HEADER, "Use Identity Header"),
        (SIP_436_BAD_IDENTITY_INFO, "Bad Identity Info"),
        (SIP_437_UNSUPPORTED_CREDENTIAL, "Unsupported Credential"),
        (SIP_438_INVALID_IDENTITY_HEADER, "Invalid Identity Header"),
        (SIP_439_STALE_DATE, "Stale Date"),
        (SIP_480_TEMPORARILY_UNAVAILABLE, "Temporarily Unavailable"),
        (SIP_481_NO_TRANSACTION, "Call/Transaction Does Not Exist"),
        (SIP_482_LOOP_DETECTED, "Loop Detected"),
        (SIP_483_TOO_MANY_HOPS, "Too Many Hops"),
        (SIP_484_ADDRESS_INCOMPLETE, "Address Incomplete"),
        (SIP_485_AMBIGUOUS, "Ambiguous"),
        (SIP_486_BUSY_HERE, "Busy Here"),
        (SIP_487_REQUEST_TERMINATED, "Request Terminated"),
        (SIP_488_NOT_ACCEPTABLE, "Not Acceptable Here"),
        (SIP_489_BAD_EVENT, "Bad Event"),
        (SIP_490_REQUEST_UPDATED, "Request Updated"),
        (SIP_491_REQUEST_PENDING, "Request Pending"),
        (SIP_493_UNDECIPHERABLE, "Undecipherable"),
        (SIP_494_SECAGREE_REQUIRED, "Security Agreement Required"),
        (SIP_500_INTERNAL_SERVER_ERROR, "Internal Server Error"),
        (SIP_501_NOT_IMPLEMENTED, "Not Implemented"),
        (SIP_502_BAD_GATEWAY, "Bad Gateway"),
        (SIP_503_SERVICE_UNAVAILABLE, "Service Unavailable"),
        (SIP_504_GATEWAY_TIME_OUT, "Gateway Time-out"),
        (SIP_505_VERSION_NOT_SUPPORTED, "Version Not Supported"),
        (SIP_513_MESSAGE_TOO_LARGE, "Message Too Large"),
        (SIP_580_PRECONDITION, "Precondition Failure"),
        (SIP_600_BUSY_EVERYWHERE, "Busy Everywhere"),
        (SIP_603_DECLINE, "Decline"),
        (SIP_604_DOES_NOT_EXIST_ANYWHERE, "Does Not Exist Anywhere"),
        (SIP_606_NOT_ACCEPTABLE, "Not Acceptable"),
        (SIP_607_UNWANTED, "Unwanted"),
        (SIP_608_REJECTED, "Rejected"),
        (SIP_687_DIALOG_TERMINATED, "Dialog Terminated"),
    ];

    for &(status, phrase) in table {
        assert_eq!(sip_status_phrase(status), Some(phrase), "{status}");
    }
    assert_eq!(SIP_423_REGISTRATION_TOO_BRIEF, SIP_423_INTERVAL_TOO_BRIEF);
    assert_eq!(SIP_481_NO_CALL, SIP_481_NO_TRANSACTION);
    assert_eq!(SIP_487_REQUEST_CANCELLED, SIP_487_REQUEST_TERMINATED);
    assert_eq!(sip_status_phrase(199), Some(""));
    assert_eq!(sip_status_phrase(699), Some(""));
    assert_eq!(sip_status_phrase(99), None);
    assert_eq!(sip_status_phrase(700), None);
}

#[test]
fn test_date_upstream_twenty_iteration_round_trip() {
    let mut time = ((31 + 27) * 24) * 60 * 60_u64;
    let delta = (365 * 24 + 6) * 60 * 60_u64;

    for _ in 0..20 {
        let encoded = sofia_msg::msg_date_e(time);
        let (decoded, consumed) = sofia_msg::msg_date_d(&encoded).unwrap();
        assert_eq!(consumed, encoded.len());
        assert_eq!(decoded, time, "{}", String::from_utf8_lossy(&encoded));
        time += delta;
    }
}

#[test]
fn sip_date_type_round_trips_absolute_date() {
    let date = Date::parse(b"Thu, 25 Mar 2004 14:49:29 GMT").unwrap();
    assert_eq!(date.encode(), b"Thu, 25 Mar 2004 14:49:29 GMT");
    assert!(Date::parse(b"Thu, 25 Mar 2004 14:49:29 GMT trailing").is_err());
}

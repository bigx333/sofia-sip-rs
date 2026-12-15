//! SIP status-code constants and canonical reason phrases.
//!
//! The table is a port of upstream `sip_status.c`, with aliases from
//! `sip_status.h`. RFC 6442's `608 Rejected` is included as requested even
//! though the frozen upstream table does not yet list it.

macro_rules! statuses {
    ($(($code:literal, $constant:ident, $phrase_constant:ident, $phrase:literal)),+ $(,)?) => {
        $(
            pub const $constant: u16 = $code;
            pub const $phrase_constant: &str = $phrase;
        )+

        /// Converts a SIP status code to its standard reason phrase.
        ///
        /// Returns `None` outside the SIP response range `100..=699`. Unknown
        /// codes inside that range return `Some("")`, exactly like upstream
        /// `sip_status_phrase()`.
        #[must_use]
        pub fn sip_status_phrase(status: u16) -> Option<&'static str> {
            if !(100..=699).contains(&status) {
                return None;
            }
            Some(match status {
                $($code => $phrase,)+
                _ => "",
            })
        }
    };
}

statuses! {
    (100, SIP_100_TRYING, SIP_100_TRYING_PHRASE, "Trying"),
    (180, SIP_180_RINGING, SIP_180_RINGING_PHRASE, "Ringing"),
    (181, SIP_181_CALL_IS_BEING_FORWARDED, SIP_181_CALL_IS_BEING_FORWARDED_PHRASE, "Call Is Being Forwarded"),
    (182, SIP_182_QUEUED, SIP_182_QUEUED_PHRASE, "Queued"),
    (183, SIP_183_SESSION_PROGRESS, SIP_183_SESSION_PROGRESS_PHRASE, "Session Progress"),

    (200, SIP_200_OK, SIP_200_OK_PHRASE, "OK"),
    (202, SIP_202_ACCEPTED, SIP_202_ACCEPTED_PHRASE, "Accepted"),

    (300, SIP_300_MULTIPLE_CHOICES, SIP_300_MULTIPLE_CHOICES_PHRASE, "Multiple Choices"),
    (301, SIP_301_MOVED_PERMANENTLY, SIP_301_MOVED_PERMANENTLY_PHRASE, "Moved Permanently"),
    (302, SIP_302_MOVED_TEMPORARILY, SIP_302_MOVED_TEMPORARILY_PHRASE, "Moved Temporarily"),
    (305, SIP_305_USE_PROXY, SIP_305_USE_PROXY_PHRASE, "Use Proxy"),
    (380, SIP_380_ALTERNATIVE_SERVICE, SIP_380_ALTERNATIVE_SERVICE_PHRASE, "Alternative Service"),

    (400, SIP_400_BAD_REQUEST, SIP_400_BAD_REQUEST_PHRASE, "Bad Request"),
    (401, SIP_401_UNAUTHORIZED, SIP_401_UNAUTHORIZED_PHRASE, "Unauthorized"),
    (402, SIP_402_PAYMENT_REQUIRED, SIP_402_PAYMENT_REQUIRED_PHRASE, "Payment Required"),
    (403, SIP_403_FORBIDDEN, SIP_403_FORBIDDEN_PHRASE, "Forbidden"),
    (404, SIP_404_NOT_FOUND, SIP_404_NOT_FOUND_PHRASE, "Not Found"),
    (405, SIP_405_METHOD_NOT_ALLOWED, SIP_405_METHOD_NOT_ALLOWED_PHRASE, "Method Not Allowed"),
    (406, SIP_406_NOT_ACCEPTABLE, SIP_406_NOT_ACCEPTABLE_PHRASE, "Not Acceptable"),
    (407, SIP_407_PROXY_AUTH_REQUIRED, SIP_407_PROXY_AUTH_REQUIRED_PHRASE, "Proxy Authentication Required"),
    (408, SIP_408_REQUEST_TIMEOUT, SIP_408_REQUEST_TIMEOUT_PHRASE, "Request Timeout"),
    (409, SIP_409_CONFLICT, SIP_409_CONFLICT_PHRASE, "Conflict"),
    (410, SIP_410_GONE, SIP_410_GONE_PHRASE, "Gone"),
    (411, SIP_411_LENGTH_REQUIRED, SIP_411_LENGTH_REQUIRED_PHRASE, "Length Required"),
    (412, SIP_412_PRECONDITION_FAILED, SIP_412_PRECONDITION_FAILED_PHRASE, "Precondition Failed"),
    (413, SIP_413_REQUEST_TOO_LARGE, SIP_413_REQUEST_TOO_LARGE_PHRASE, "Request Entity Too Large"),
    (414, SIP_414_REQUEST_URI_TOO_LONG, SIP_414_REQUEST_URI_TOO_LONG_PHRASE, "Request-URI Too Long"),
    (415, SIP_415_UNSUPPORTED_MEDIA, SIP_415_UNSUPPORTED_MEDIA_PHRASE, "Unsupported Media Type"),
    (416, SIP_416_UNSUPPORTED_URI, SIP_416_UNSUPPORTED_URI_PHRASE, "Unsupported URI Scheme"),
    (417, SIP_417_RESOURCE_PRIORITY, SIP_417_RESOURCE_PRIORITY_PHRASE, "Unknown Resource-Priority"),
    (420, SIP_420_BAD_EXTENSION, SIP_420_BAD_EXTENSION_PHRASE, "Bad Extension"),
    (421, SIP_421_EXTENSION_REQUIRED, SIP_421_EXTENSION_REQUIRED_PHRASE, "Extension Required"),
    (422, SIP_422_SESSION_TIMER_TOO_SMALL, SIP_422_SESSION_TIMER_TOO_SMALL_PHRASE, "Session Interval Too Small"),
    (423, SIP_423_INTERVAL_TOO_BRIEF, SIP_423_INTERVAL_TOO_BRIEF_PHRASE, "Interval Too Brief"),
    (428, SIP_428_USE_IDENTITY_HEADER, SIP_428_USE_IDENTITY_HEADER_PHRASE, "Use Identity Header"),
    (436, SIP_436_BAD_IDENTITY_INFO, SIP_436_BAD_IDENTITY_INFO_PHRASE, "Bad Identity Info"),
    (437, SIP_437_UNSUPPORTED_CREDENTIAL, SIP_437_UNSUPPORTED_CREDENTIAL_PHRASE, "Unsupported Credential"),
    (438, SIP_438_INVALID_IDENTITY_HEADER, SIP_438_INVALID_IDENTITY_HEADER_PHRASE, "Invalid Identity Header"),
    (439, SIP_439_STALE_DATE, SIP_439_STALE_DATE_PHRASE, "Stale Date"),
    (480, SIP_480_TEMPORARILY_UNAVAILABLE, SIP_480_TEMPORARILY_UNAVAILABLE_PHRASE, "Temporarily Unavailable"),
    (481, SIP_481_NO_TRANSACTION, SIP_481_NO_TRANSACTION_PHRASE, "Call/Transaction Does Not Exist"),
    (482, SIP_482_LOOP_DETECTED, SIP_482_LOOP_DETECTED_PHRASE, "Loop Detected"),
    (483, SIP_483_TOO_MANY_HOPS, SIP_483_TOO_MANY_HOPS_PHRASE, "Too Many Hops"),
    (484, SIP_484_ADDRESS_INCOMPLETE, SIP_484_ADDRESS_INCOMPLETE_PHRASE, "Address Incomplete"),
    (485, SIP_485_AMBIGUOUS, SIP_485_AMBIGUOUS_PHRASE, "Ambiguous"),
    (486, SIP_486_BUSY_HERE, SIP_486_BUSY_HERE_PHRASE, "Busy Here"),
    (487, SIP_487_REQUEST_TERMINATED, SIP_487_REQUEST_TERMINATED_PHRASE, "Request Terminated"),
    (488, SIP_488_NOT_ACCEPTABLE, SIP_488_NOT_ACCEPTABLE_PHRASE, "Not Acceptable Here"),
    (489, SIP_489_BAD_EVENT, SIP_489_BAD_EVENT_PHRASE, "Bad Event"),
    (490, SIP_490_REQUEST_UPDATED, SIP_490_REQUEST_UPDATED_PHRASE, "Request Updated"),
    (491, SIP_491_REQUEST_PENDING, SIP_491_REQUEST_PENDING_PHRASE, "Request Pending"),
    (493, SIP_493_UNDECIPHERABLE, SIP_493_UNDECIPHERABLE_PHRASE, "Undecipherable"),
    (494, SIP_494_SECAGREE_REQUIRED, SIP_494_SECAGREE_REQUIRED_PHRASE, "Security Agreement Required"),

    (500, SIP_500_INTERNAL_SERVER_ERROR, SIP_500_INTERNAL_SERVER_ERROR_PHRASE, "Internal Server Error"),
    (501, SIP_501_NOT_IMPLEMENTED, SIP_501_NOT_IMPLEMENTED_PHRASE, "Not Implemented"),
    (502, SIP_502_BAD_GATEWAY, SIP_502_BAD_GATEWAY_PHRASE, "Bad Gateway"),
    (503, SIP_503_SERVICE_UNAVAILABLE, SIP_503_SERVICE_UNAVAILABLE_PHRASE, "Service Unavailable"),
    (504, SIP_504_GATEWAY_TIME_OUT, SIP_504_GATEWAY_TIME_OUT_PHRASE, "Gateway Time-out"),
    (505, SIP_505_VERSION_NOT_SUPPORTED, SIP_505_VERSION_NOT_SUPPORTED_PHRASE, "Version Not Supported"),
    (513, SIP_513_MESSAGE_TOO_LARGE, SIP_513_MESSAGE_TOO_LARGE_PHRASE, "Message Too Large"),
    (580, SIP_580_PRECONDITION, SIP_580_PRECONDITION_PHRASE, "Precondition Failure"),

    (600, SIP_600_BUSY_EVERYWHERE, SIP_600_BUSY_EVERYWHERE_PHRASE, "Busy Everywhere"),
    (603, SIP_603_DECLINE, SIP_603_DECLINE_PHRASE, "Decline"),
    (604, SIP_604_DOES_NOT_EXIST_ANYWHERE, SIP_604_DOES_NOT_EXIST_ANYWHERE_PHRASE, "Does Not Exist Anywhere"),
    (606, SIP_606_NOT_ACCEPTABLE, SIP_606_NOT_ACCEPTABLE_PHRASE, "Not Acceptable"),
    (607, SIP_607_UNWANTED, SIP_607_UNWANTED_PHRASE, "Unwanted"),
    (608, SIP_608_REJECTED, SIP_608_REJECTED_PHRASE, "Rejected"),
    (687, SIP_687_DIALOG_TERMINATED, SIP_687_DIALOG_TERMINATED_PHRASE, "Dialog Terminated"),
}

/// Upstream alias for [`SIP_403_FORBIDDEN`].
pub const SIP_403_STALE_DATE: u16 = SIP_403_FORBIDDEN;
/// Upstream alias phrase for 403 in deployments using RFC 2543 text.
pub const SIP_403_STALE_DATE_PHRASE: &str = "Stale Date";
/// Upstream alias for [`SIP_423_INTERVAL_TOO_BRIEF`].
pub const SIP_423_REGISTRATION_TOO_BRIEF: u16 = SIP_423_INTERVAL_TOO_BRIEF;
/// Upstream alias for [`SIP_481_NO_TRANSACTION`].
pub const SIP_481_NO_CALL: u16 = SIP_481_NO_TRANSACTION;
/// Upstream alias for [`SIP_487_REQUEST_TERMINATED`].
pub const SIP_487_REQUEST_CANCELLED: u16 = SIP_487_REQUEST_TERMINATED;

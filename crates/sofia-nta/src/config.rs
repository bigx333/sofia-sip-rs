//! Transaction-agent configuration and RFC 3261 timer selection.

use std::time::Duration;

use sofia_url::Url;

/// RFC 3261 Timer A through Timer K overrides.
///
/// `None` selects the RFC/default value derived from `t1`, `t2`, `t4`, or
/// `sip_t1x64` as appropriate for the timer and transport. The timer letters
/// follow RFC 3261 Section 17 rather than upstream's tagged-argument names.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TransactionTimerOverrides {
    /// INVITE client retransmission interval (default `t1`, doubling).
    pub timer_a: Option<Duration>,
    /// INVITE client transaction timeout while Calling (default `64 * t1`).
    pub timer_b: Option<Duration>,
    /// INVITE client Proceeding timeout. Sofia defaults to 185 seconds;
    /// setting this to `None` in [`NtaConfig::without_timer_c`] disables it.
    pub timer_c: Option<Duration>,
    /// INVITE client Completed lifetime on UDP (default at least 32 seconds).
    pub timer_d: Option<Duration>,
    /// Non-INVITE client initial retransmission interval (default `t1`).
    pub timer_e: Option<Duration>,
    /// Non-INVITE client transaction timeout (default `64 * t1`).
    pub timer_f: Option<Duration>,
    /// INVITE server final-response retransmission interval (default `t1`).
    pub timer_g: Option<Duration>,
    /// INVITE server wait for ACK (default `64 * t1`).
    pub timer_h: Option<Duration>,
    /// INVITE server Confirmed lifetime on UDP (default `t4`).
    pub timer_i: Option<Duration>,
    /// Non-INVITE server Completed lifetime on UDP (default `64 * t1`).
    pub timer_j: Option<Duration>,
    /// Non-INVITE client Completed lifetime on UDP (default `t4`).
    pub timer_k: Option<Duration>,
}

/// Configuration for [`crate::NtaAgent`].
///
/// Upstream exposes these values through `NTATAG_*` tagged arguments. Rust
/// keeps them in one typed struct. Durations use millisecond precision in
/// practice because SIP timers are specified in milliseconds.
#[derive(Clone)]
pub struct NtaConfig {
    /// RFC 3261 T1, the round-trip-time estimate and initial retransmission
    /// interval. Default: 500 ms.
    pub t1: Duration,
    /// RFC 3261 T2, the maximum retransmission interval for non-INVITE
    /// requests and INVITE error responses. Default: 4 s.
    pub t2: Duration,
    /// RFC 3261 T4, the maximum time a message remains in the network.
    /// Default: 5 s.
    pub t4: Duration,
    /// SIP T1 multiplied by 64. Default: 32 s when T1 is 500 ms.
    pub sip_t1x64: Duration,
    /// Optional per-letter timer overrides.
    pub timer_overrides: TransactionTimerOverrides,
    /// Max-Forwards inserted into locally originated requests. Default: 70.
    pub max_forwards: u32,
    /// Optional default outbound proxy used instead of the Request-URI for
    /// resolution.
    pub default_proxy: Option<Url>,
    /// User-Agent header value inserted into locally generated messages.
    pub user_agent: Option<String>,
    /// Process requests statelessly unless they match an existing dialog.
    pub stateless: bool,
    /// Use a leg's preloaded route set when constructing in-dialog requests.
    pub preload_route: bool,
    /// Automatically send `100 Trying` for newly received INVITEs.
    pub extra_100: bool,
    /// Respond `482 Request Merged` when RFC 3261 Section 8.2.2.2 detects a
    /// merged request. Sofia keeps this compatibility behavior disabled by
    /// default because it can interfere with loopback/test topologies.
    pub merge_482: bool,
    /// Pass `100 Trying` responses to outgoing-transaction consumers. When
    /// false they are consumed by the transaction layer, as in upstream.
    pub pass_100: bool,
    /// Automatically answer a matched CANCEL with `200 OK` and terminate the
    /// INVITE with `487 Request Terminated`. Default: true.
    pub cancel_487: bool,
    /// Permit sending CANCEL before a provisional response (RFC 2543
    /// compatibility behavior). Default: false.
    pub cancel_2543: bool,
    /// Offer RFC 3262 reliable provisional responses in locally generated
    /// INVITEs by adding `Supported: 100rel` when the application has not
    /// already supplied `Supported` or `Require` tokens for it.
    pub invite_100rel: bool,
    /// Insert a valueless `rport` parameter into UDP client Via headers.
    /// TCP/TLS insertion is controlled separately by `tcp_rport` and
    /// `tls_rport`, following upstream Sofia's transport-specific policy.
    pub use_rport: bool,
    /// Honor `rport` when sending server responses.
    pub server_rport: bool,
    /// Honor `rport` for TCP as well as UDP.
    pub tcp_rport: bool,
    /// Honor `rport` for TLS as well as UDP.
    pub tls_rport: bool,
    /// Try the next RFC 3263 target after a transport error or a 503 final
    /// response. Default: true.
    pub failover_on_503: bool,
    /// Use NAPTR lookups during RFC 3263 resolution.
    pub use_naptr: bool,
    /// Use SRV lookups during RFC 3263 resolution.
    pub use_srv: bool,
    /// Maximum UDP request size before TCP fallback is attempted. If TCP
    /// fallback fails, Sofia compatibility permits a final UDP attempt without
    /// this cap (using normal IP fragmentation semantics).
    pub udp_mtu: usize,
    /// Capacity of the agent event channel.
    pub event_channel_capacity: usize,
    /// Shared transport configuration used to construct the owned
    /// [`sofia_tport::TportManager`].
    pub transport: sofia_tport::TportConfig,
}

impl std::fmt::Debug for NtaConfig {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("NtaConfig")
            .field("t1", &self.t1)
            .field("t2", &self.t2)
            .field("t4", &self.t4)
            .field("sip_t1x64", &self.sip_t1x64)
            .field("timer_overrides", &self.timer_overrides)
            .field("max_forwards", &self.max_forwards)
            .field("default_proxy", &self.default_proxy)
            .field("user_agent", &self.user_agent)
            .field("stateless", &self.stateless)
            .field("preload_route", &self.preload_route)
            .field("extra_100", &self.extra_100)
            .field("merge_482", &self.merge_482)
            .field("pass_100", &self.pass_100)
            .field("cancel_487", &self.cancel_487)
            .field("cancel_2543", &self.cancel_2543)
            .field("invite_100rel", &self.invite_100rel)
            .field("use_rport", &self.use_rport)
            .field("server_rport", &self.server_rport)
            .field("tcp_rport", &self.tcp_rport)
            .field("tls_rport", &self.tls_rport)
            .field("failover_on_503", &self.failover_on_503)
            .field("use_naptr", &self.use_naptr)
            .field("use_srv", &self.use_srv)
            .field("udp_mtu", &self.udp_mtu)
            .field("event_channel_capacity", &self.event_channel_capacity)
            .finish_non_exhaustive()
    }
}

impl Default for NtaConfig {
    fn default() -> Self {
        let t1 = Duration::from_millis(500);
        Self {
            t1,
            t2: Duration::from_secs(4),
            t4: Duration::from_secs(5),
            sip_t1x64: t1 * 64,
            timer_overrides: TransactionTimerOverrides::default(),
            max_forwards: 70,
            default_proxy: None,
            user_agent: Some("sofia-nta/0.1".to_owned()),
            stateless: false,
            preload_route: true,
            extra_100: false,
            merge_482: false,
            pass_100: false,
            cancel_487: true,
            cancel_2543: false,
            invite_100rel: false,
            use_rport: true,
            server_rport: true,
            tcp_rport: false,
            tls_rport: false,
            failover_on_503: true,
            use_naptr: true,
            use_srv: true,
            udp_mtu: 1300,
            event_channel_capacity: 128,
            transport: sofia_tport::TportConfig::default(),
        }
    }
}

impl NtaConfig {
    /// Returns whether locally originated requests on `protocol` should carry
    /// a valueless RFC 3581 `rport` parameter.
    #[must_use]
    pub fn request_rport_for(&self, protocol: sofia_tport::TransportProtocol) -> bool {
        use sofia_tport::TransportProtocol;
        self.use_rport
            && match protocol {
                TransportProtocol::Udp => true,
                TransportProtocol::Tcp | TransportProtocol::Ws => self.tcp_rport,
                TransportProtocol::Tls | TransportProtocol::Wss => self.tls_rport,
            }
    }

    /// Returns a configuration with fast timers suitable for loopback tests.
    ///
    /// T1 is 20 ms, T2 80 ms, T4 160 ms, and `64 * T1` is 1.28 s. Tests can
    /// further scale individual values through [`Self::with_timer_override`].
    #[must_use]
    pub fn fast_test() -> Self {
        let mut config = Self::default();
        config.t1 = Duration::from_millis(20);
        config.t2 = Duration::from_millis(80);
        config.t4 = Duration::from_millis(160);
        config.sip_t1x64 = config.t1 * 64;
        config
    }

    /// Returns a copy with T1/T2/T4 replaced and `sip_t1x64` recomputed from T1.
    #[must_use]
    pub fn with_base_timers(mut self, t1: Duration, t2: Duration, t4: Duration) -> Self {
        self.t1 = t1;
        self.t2 = t2;
        self.t4 = t4;
        self.sip_t1x64 = t1 * 64;
        self
    }

    /// Returns a copy with one lettered timer overridden.
    #[must_use]
    pub fn with_timer_override(mut self, timer: char, value: Duration) -> Self {
        match timer.to_ascii_lowercase() {
            'a' => self.timer_overrides.timer_a = Some(value),
            'b' => self.timer_overrides.timer_b = Some(value),
            'c' => self.timer_overrides.timer_c = Some(value),
            'd' => self.timer_overrides.timer_d = Some(value),
            'e' => self.timer_overrides.timer_e = Some(value),
            'f' => self.timer_overrides.timer_f = Some(value),
            'g' => self.timer_overrides.timer_g = Some(value),
            'h' => self.timer_overrides.timer_h = Some(value),
            'i' => self.timer_overrides.timer_i = Some(value),
            'j' => self.timer_overrides.timer_j = Some(value),
            'k' => self.timer_overrides.timer_k = Some(value),
            _ => {}
        }
        self
    }

    /// Returns a copy with Timer C disabled.
    #[must_use]
    pub fn without_timer_c(mut self) -> Self {
        self.timer_overrides.timer_c = Some(Duration::ZERO);
        self
    }

    /// Timer A initial interval.
    #[must_use]
    pub fn timer_a(&self) -> Duration {
        self.timer_overrides.timer_a.unwrap_or(self.t1)
    }

    /// Timer B lifetime.
    #[must_use]
    pub fn timer_b(&self) -> Duration {
        self.timer_overrides.timer_b.unwrap_or(self.sip_t1x64)
    }

    /// Timer C lifetime, or `None` when disabled. Sofia's default is 185 s.
    #[must_use]
    pub fn timer_c(&self) -> Option<Duration> {
        match self.timer_overrides.timer_c {
            Some(Duration::ZERO) => None,
            Some(value) => Some(value),
            None => Some(Duration::from_secs(185)),
        }
    }

    /// Timer D lifetime for UDP. RFC 3261 requires it to be at least 32 s;
    /// Sofia enforces `64 * T1` as a minimum. Fast tests may deliberately set
    /// both shorter values through the override.
    #[must_use]
    pub fn timer_d(&self) -> Duration {
        self.timer_overrides
            .timer_d
            .unwrap_or_else(|| self.sip_t1x64.max(Duration::from_secs(32)))
    }

    /// Timer E initial interval.
    #[must_use]
    pub fn timer_e(&self) -> Duration {
        self.timer_overrides.timer_e.unwrap_or(self.t1)
    }

    /// Timer F lifetime.
    #[must_use]
    pub fn timer_f(&self) -> Duration {
        self.timer_overrides.timer_f.unwrap_or(self.sip_t1x64)
    }

    /// Timer G initial interval.
    #[must_use]
    pub fn timer_g(&self) -> Duration {
        self.timer_overrides.timer_g.unwrap_or(self.t1)
    }

    /// Timer H lifetime.
    #[must_use]
    pub fn timer_h(&self) -> Duration {
        self.timer_overrides.timer_h.unwrap_or(self.sip_t1x64)
    }

    /// Timer I lifetime on UDP.
    #[must_use]
    pub fn timer_i(&self) -> Duration {
        self.timer_overrides.timer_i.unwrap_or(self.t4)
    }

    /// Timer J lifetime on UDP.
    #[must_use]
    pub fn timer_j(&self) -> Duration {
        self.timer_overrides.timer_j.unwrap_or(self.sip_t1x64)
    }

    /// Timer K lifetime on UDP.
    #[must_use]
    pub fn timer_k(&self) -> Duration {
        self.timer_overrides.timer_k.unwrap_or(self.t4)
    }
}

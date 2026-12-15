//! DNS SRV discovery of STUN servers.
//!
//! This is the Rust counterpart of upstream `stun_dns.c` and the
//! `lookup_stun_server` utility: it queries `_stun._udp.<domain>` and
//! `_stun._tcp.<domain>` concurrently using `sofia-sresolv` and applies RFC
//! 2782 priority/weight ordering before selecting targets.

use sofia_sresolv::cache::weighted_srv_order;
use sofia_sresolv::domain::{canonicalize_domain, strip_final_dot};
use sofia_sresolv::{RData, RecordType, ResourceRecord, SresError, SresResolver};
use tracing::debug;

use crate::error::{Result, StunError};

/// STUN transport associated with one SRV service name.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq, PartialOrd, Ord)]
pub enum StunTransport {
    /// `_stun._udp` service.
    Udp,
    /// `_stun._tcp` service.
    Tcp,
}

impl StunTransport {
    /// SRV owner prefix without the domain suffix.
    pub const fn srv_prefix(self) -> &'static str {
        match self {
            Self::Udp => "_stun._udp.",
            Self::Tcp => "_stun._tcp.",
        }
    }
}

/// One STUN server target selected from DNS SRV records.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StunServerTarget {
    /// Transport for which this target was discovered.
    pub transport: StunTransport,
    /// SRV target host name in display form, without a final root dot.
    pub target: String,
    /// SRV target port.
    pub port: u16,
    /// RFC 2782 priority; lower values are preferred.
    pub priority: u16,
    /// RFC 2782 weight used within one priority.
    pub weight: u16,
}

/// Result of concurrent UDP and TCP STUN SRV discovery.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StunServerDiscovery {
    /// Best UDP target, when one was published.
    pub udp: Option<StunServerTarget>,
    /// Best TCP target, when one was published.
    pub tcp: Option<StunServerTarget>,
}

impl StunServerDiscovery {
    /// Returns true when neither transport yielded a usable target.
    pub fn is_empty(&self) -> bool {
        self.udp.is_none() && self.tcp.is_none()
    }

    /// Returns the UDP target or a typed no-server error.
    pub fn require_udp(&self, domain: &str) -> Result<&StunServerTarget> {
        self.udp
            .as_ref()
            .ok_or_else(|| StunError::NoServer(domain.to_owned()))
    }
}

fn parse_srv_target(
    transport: StunTransport,
    records: Vec<ResourceRecord>,
) -> Option<StunServerTarget> {
    let ordered = weighted_srv_order(&records);
    ordered.iter().find_map(|record| match &record.data {
        RData::Srv {
            priority,
            weight,
            port,
            target,
        } if target != "." => Some(StunServerTarget {
            transport,
            target: strip_final_dot(target).to_owned(),
            port: *port,
            priority: *priority,
            weight: *weight,
        }),
        _ => None,
    })
}

fn target_or_error(
    transport: StunTransport,
    result: std::result::Result<Vec<ResourceRecord>, SresError>,
) -> (Option<StunServerTarget>, Option<crate::error::StunError>) {
    match result {
        Ok(records) => (parse_srv_target(transport, records), None),
        Err(error) if error.is_no_such_name() || error.is_no_data() => (None, None),
        Err(error) => (None, Some(StunError::Dns(error))),
    }
}

/// Performs RFC 3489/5389 STUN server discovery for `domain`.
///
/// NXDOMAIN and NODATA answers mean that the corresponding transport is
/// absent rather than fatal. If both transports fail because of network or
/// server errors, the first hard resolver error is returned; otherwise a
/// partial discovery result is useful and returned.
pub async fn lookup_stun_server(
    resolver: &SresResolver,
    domain: &str,
) -> Result<StunServerDiscovery> {
    let canonical = canonicalize_domain(domain)?;
    let domain = strip_final_dot(&canonical);
    let udp_name = format!("{}{domain}", StunTransport::Udp.srv_prefix());
    let tcp_name = format!("{}{domain}", StunTransport::Tcp.srv_prefix());

    debug!(%udp_name, %tcp_name, "starting STUN SRV discovery");
    let (udp_result, tcp_result) = tokio::join!(
        resolver.resolve(&udp_name, RecordType::Srv),
        resolver.resolve(&tcp_name, RecordType::Srv)
    );

    let (udp, udp_error) = target_or_error(StunTransport::Udp, udp_result);
    let (tcp, tcp_error) = target_or_error(StunTransport::Tcp, tcp_result);

    if udp.is_none() && tcp.is_none() {
        if let Some(error) = udp_error.or(tcp_error) {
            return Err(error);
        }
    }

    let discovery = StunServerDiscovery { udp, tcp };
    debug!(?discovery, "finished STUN SRV discovery");
    Ok(discovery)
}

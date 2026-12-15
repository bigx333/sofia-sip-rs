use std::net::{IpAddr, SocketAddr};

use sofia_su::net::canonicalize_sockaddr;

pub(crate) fn destination_for_socket(
    local_addr: SocketAddr,
    destination: SocketAddr,
) -> SocketAddr {
    match (local_addr, destination) {
        (SocketAddr::V4(_), _) => canonicalize_sockaddr(destination),
        (SocketAddr::V6(_), SocketAddr::V4(destination)) => SocketAddr::new(
            IpAddr::V6(destination.ip().to_ipv6_mapped()),
            destination.port(),
        ),
        (SocketAddr::V6(_), SocketAddr::V6(_)) => destination,
    }
}

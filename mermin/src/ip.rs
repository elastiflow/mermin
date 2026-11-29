//! IP address resolution utilities.
//!
//! This module provides utilities for converting raw byte arrays into standard
//! Rust `IpAddr` types, handling both IPv4 and IPv6 addresses.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use mermin_common::{FlowKey, FlowStats, IpVersion};

/// Resolve IP addresses from raw byte arrays based on the provided IP address type.
#[allow(dead_code)]
pub fn resolve_addrs(
    ip_addr_type: IpVersion,
    src_ipv4_addr: [u8; 4],
    dst_ipv4_addr: [u8; 4],
    src_ipv6_addr: [u8; 16],
    dst_ipv6_addr: [u8; 16],
) -> Result<(IpAddr, IpAddr), Error> {
    match ip_addr_type {
        IpVersion::Unknown => Err(Error::UnknownIpAddrType),
        IpVersion::V4 => {
            let src = IpAddr::V4(Ipv4Addr::from(src_ipv4_addr));
            let dst = IpAddr::V4(Ipv4Addr::from(dst_ipv4_addr));
            Ok((src, dst))
        }
        IpVersion::V6 => {
            let src = IpAddr::V6(Ipv6Addr::from(src_ipv6_addr));
            let dst = IpAddr::V6(Ipv6Addr::from(dst_ipv6_addr));
            Ok((src, dst))
        }
    }
}

/// Convert the 16-byte IP arrays used by eBPF structs into `IpAddr`s.
///
/// IPv4 addresses occupy the first four bytes (zero-padded).
fn ip_arrays_to_addrs(
    ip_version: IpVersion,
    src_ip: [u8; 16],
    dst_ip: [u8; 16],
) -> Result<(IpAddr, IpAddr), Error> {
    match ip_version {
        IpVersion::V4 => {
            let src = Ipv4Addr::new(src_ip[0], src_ip[1], src_ip[2], src_ip[3]);
            let dst = Ipv4Addr::new(dst_ip[0], dst_ip[1], dst_ip[2], dst_ip[3]);
            Ok((IpAddr::V4(src), IpAddr::V4(dst)))
        }
        IpVersion::V6 => Ok((
            IpAddr::V6(Ipv6Addr::from(src_ip)),
            IpAddr::V6(Ipv6Addr::from(dst_ip)),
        )),
        _ => Err(Error::UnknownIpAddrType),
    }
}

/// Convert FlowKey IPs to IpAddr for Community ID generation.
///
/// The key is normalized (the lower endpoint is `src`), so this does not give the
/// flow's first-packet orientation. Use [`flow_stats_to_ip_addrs`] for that.
pub fn flow_key_to_ip_addrs(key: &FlowKey) -> Result<(IpAddr, IpAddr), Error> {
    ip_arrays_to_addrs(key.ip_version, key.src_ip, key.dst_ip)
}

/// Convert the first packet's source and destination IPs stored in `FlowStats` to
/// `IpAddr`s. These are the addresses exported as `source.*` and `destination.*`.
pub fn flow_stats_to_ip_addrs(stats: &FlowStats) -> Result<(IpAddr, IpAddr), Error> {
    ip_arrays_to_addrs(stats.ip_version, stats.src_ip, stats.dst_ip)
}

/// Custom error type for router operations
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    UnknownIpAddrType,
    FlowNotFound,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::UnknownIpAddrType => write!(f, "unknown ip address type"),
            Error::FlowNotFound => write!(f, "flow not found in ebpf map"),
        }
    }
}

impl std::error::Error for Error {}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};

    use mermin_common::IpVersion;

    use crate::ip::{Error, resolve_addrs};

    #[test]
    fn test_resolve_addrs_ipv4() {
        let result = resolve_addrs(
            IpVersion::V4,
            [192, 168, 1, 1],
            [192, 168, 1, 2],
            [0; 16],
            [0; 16],
        );

        assert!(result.is_ok());
        let (src, dst) = result.unwrap();
        assert_eq!(src, IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)));
        assert_eq!(dst, IpAddr::V4(Ipv4Addr::new(192, 168, 1, 2)));
    }

    #[test]
    fn test_resolve_addrs_ipv6() {
        let result = resolve_addrs(
            IpVersion::V6,
            [0; 4],
            [0; 4],
            [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
            [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2],
        );

        assert!(result.is_ok());
        let (src, dst) = result.unwrap();
        match src {
            IpAddr::V6(addr) => assert!(addr.to_string().starts_with("2001:db8")),
            _ => panic!("Expected IPv6 address"),
        }
        match dst {
            IpAddr::V6(addr) => assert!(addr.to_string().starts_with("2001:db8")),
            _ => panic!("Expected IPv6 address"),
        }
    }

    #[test]
    fn test_ip_arrays_to_addrs_keeps_orientation() {
        // The helper must not reorder endpoints: the first argument stays the source.
        let mut higher = [0u8; 16];
        higher[..4].copy_from_slice(&[10, 0, 0, 2]);
        let mut lower = [0u8; 16];
        lower[..4].copy_from_slice(&[10, 0, 0, 1]);

        let (src, dst) = super::ip_arrays_to_addrs(IpVersion::V4, higher, lower).unwrap();
        assert_eq!(src, IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)));
        assert_eq!(dst, IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));

        assert_eq!(
            super::ip_arrays_to_addrs(IpVersion::Unknown, higher, lower).unwrap_err(),
            Error::UnknownIpAddrType
        );
    }

    #[test]
    fn test_resolve_addrs_unknown() {
        let result = resolve_addrs(
            IpVersion::Unknown,
            [192, 168, 1, 1],
            [192, 168, 1, 2],
            [0; 16],
            [0; 16],
        );

        assert!(result.is_err());
        assert_eq!(result.unwrap_err(), Error::UnknownIpAddrType);
    }
}

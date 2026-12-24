//! Community ID v1 flow hashing.
//!
//! See the [specification](https://github.com/corelight/community-id-spec).

use std::net::IpAddr;

use base64::{Engine, prelude::BASE64_STANDARD};
use sha1::{Digest, Sha1};

use super::{
    Arp, Bootp, Conn, DceRpc, Dhcp, Dhcpv6, Dns, Ftp, Http, Icmp, Kerberos, Ldap, Llmnr,
    MalformedDns, Mdns, Mqtt, Nbns, Ndp, Nfs, Ntlm, Radius, Rdp, Smb, Smtp, Ssdp, Ssh, TcpSyn, Tls,
};

const VERSION_PREFIX: &str = "1:";

const PROTO_ICMP: u8 = 1;
const PROTO_TCP: u8 = 6;
const PROTO_UDP: u8 = 17;
const PROTO_ICMPV6: u8 = 58;
const PROTO_SCTP: u8 = 132;

/// `ICMPv4` message types that are each other's counterpart.
const ICMP_COUNTERPARTS: [(u16, u16); 5] = [(0, 8), (9, 10), (13, 14), (15, 16), (17, 18)];

/// `ICMPv6` message types that are each other's counterpart.
const ICMPV6_COUNTERPARTS: [(u16, u16); 6] = [
    (128, 129),
    (130, 131),
    (133, 134),
    (135, 136),
    (139, 140),
    (144, 145),
];

/// A network record that may have a Community ID.
pub trait CommunityId {
    /// Returns the record's Community ID v1 for the given seed, or `None` when
    /// the record's kind has no Community ID, as for `Arp`.
    ///
    /// The ID is computed on each call; it is not stored in the record.
    #[must_use]
    fn community_id(&self, seed: u16) -> Option<String>;
}

/// Returns the Community ID v1 of a flow.
///
/// Swapping the two endpoints gives the same ID, except for the ICMP types
/// without a counterpart described below.
///
/// When `proto` is 1 (`ICMPv4`) or 58 (`ICMPv6`), `orig_port` is the ICMP type
/// and `resp_port` the ICMP code. A type that has a counterpart, such as echo
/// request and echo reply, is hashed with that counterpart in place of the
/// code, so a pair that is already mapped to (type, counterpart) gives the same
/// ID. Any other type is hashed with its code and keeps the direction of the
/// flow.
///
/// The specification hashes ports only for TCP, UDP, SCTP, `ICMPv4` and
/// `ICMPv6`. For any other `proto`, the ports are ignored.
#[must_use]
pub fn community_id(
    orig_addr: IpAddr,
    orig_port: u16,
    resp_addr: IpAddr,
    resp_port: u16,
    proto: u8,
    seed: u16,
) -> String {
    let (ports, one_way) = match proto {
        PROTO_ICMP | PROTO_ICMPV6 => match icmp_counterpart(proto, orig_port) {
            Some(counterpart) => (Some((orig_port, counterpart)), false),
            None => (Some((orig_port, resp_port)), true),
        },
        PROTO_TCP | PROTO_UDP | PROTO_SCTP => (Some((orig_port, resp_port)), false),
        _ => (None, false),
    };
    let first = (orig_addr, ports.map(|(orig, _)| orig));
    let second = (resp_addr, ports.map(|(_, resp)| resp));
    // Addresses of one family compare as their network-order bytes do.
    let (first, second) = if one_way || first <= second {
        (first, second)
    } else {
        (second, first)
    };

    let mut hasher = Sha1::new();
    hasher.update(seed.to_be_bytes());
    update_addr(&mut hasher, first.0);
    update_addr(&mut hasher, second.0);
    // The protocol is followed by one byte of padding.
    hasher.update([proto, 0]);
    for port in [first.1, second.1].into_iter().flatten() {
        hasher.update(port.to_be_bytes());
    }

    let mut id = VERSION_PREFIX.to_string();
    BASE64_STANDARD.encode_string(hasher.finalize(), &mut id);
    id
}

/// Returns the ICMP type that answers, or is answered by, the given type.
fn icmp_counterpart(proto: u8, icmp_type: u16) -> Option<u16> {
    let pairs: &[(u16, u16)] = if proto == PROTO_ICMP {
        &ICMP_COUNTERPARTS
    } else {
        &ICMPV6_COUNTERPARTS
    };
    pairs.iter().find_map(|&(a, b)| match icmp_type {
        t if t == a => Some(b),
        t if t == b => Some(a),
        _ => None,
    })
}

fn update_addr(hasher: &mut Sha1, addr: IpAddr) {
    match addr {
        IpAddr::V4(addr) => hasher.update(addr.octets()),
        IpAddr::V6(addr) => hasher.update(addr.octets()),
    }
}

/// Implements `CommunityId` for records with addresses and ports, taking the
/// protocol from the given expression.
macro_rules! impl_community_id {
    (|$record:ident| $proto:expr => $($kind:ident),+ $(,)?) => {
        $(
            impl CommunityId for $kind {
                fn community_id(&self, seed: u16) -> Option<String> {
                    let $record = self;
                    Some(community_id(
                        $record.orig_addr,
                        $record.orig_port,
                        $record.resp_addr,
                        $record.resp_port,
                        $proto,
                        seed,
                    ))
                }
            }
        )+
    };
}

impl_community_id!(|record| record.proto =>
    Conn, Dns, MalformedDns, Http, Rdp, Smtp, Ntlm, Kerberos, Ssh, DceRpc, Ftp, Mqtt, Ldap, Tls,
    Smb, Nfs, Bootp, Dhcp, Radius,
);
impl_community_id!(|record| PROTO_TCP => TcpSyn);
impl_community_id!(|record| PROTO_UDP => Mdns, Llmnr, Nbns, Ssdp, Dhcpv6);

impl CommunityId for Icmp {
    fn community_id(&self, seed: u16) -> Option<String> {
        Some(community_id(
            self.orig_addr,
            u16::from(self.icmp_type),
            self.resp_addr,
            u16::from(self.icmp_code),
            self.proto,
            seed,
        ))
    }
}

impl CommunityId for Ndp {
    fn community_id(&self, seed: u16) -> Option<String> {
        Some(community_id(
            self.orig_addr,
            u16::from(self.icmp_type),
            self.resp_addr,
            u16::from(self.icmp_code),
            PROTO_ICMPV6,
            seed,
        ))
    }
}

/// ARP is not carried over IP, so an `Arp` record has no Community ID.
impl CommunityId for Arp {
    fn community_id(&self, _seed: u16) -> Option<String> {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    type Endpoint = (&'static str, u16);

    /// The specification's baselines for protocols with ports: protocol,
    /// source, destination, and the IDs for seeds 0 and 1.
    ///
    /// ICMP entries hold the (type, counterpart) pair in place of the ports.
    const BASELINES: [(u8, Endpoint, Endpoint, [&str; 2]); 21] = [
        (
            58,
            ("fe80::200:86ff:fe05:80da", 135),
            ("fe80::260:97ff:fe07:69ea", 136),
            [
                "1:dGHyGvjMfljg6Bppwm3bg0LO8TY=",
                "1:kHa1FhMYIT6Ym2Vm2AOtoOARDzY=",
            ],
        ),
        (
            58,
            ("fe80::260:97ff:fe07:69ea", 136),
            ("fe80::200:86ff:fe05:80da", 135),
            [
                "1:dGHyGvjMfljg6Bppwm3bg0LO8TY=",
                "1:kHa1FhMYIT6Ym2Vm2AOtoOARDzY=",
            ],
        ),
        (
            58,
            ("fe80::260:97ff:fe07:69ea", 135),
            ("fe80::200:86ff:fe05:80da", 136),
            [
                "1:zavyT/cezQr1fmImYCwYnMXbgck=",
                "1:2hSqmsDZ2kdcY9kbiUzOEBic0iM=",
            ],
        ),
        (
            58,
            ("fe80::200:86ff:fe05:80da", 136),
            ("fe80::260:97ff:fe07:69ea", 135),
            [
                "1:zavyT/cezQr1fmImYCwYnMXbgck=",
                "1:2hSqmsDZ2kdcY9kbiUzOEBic0iM=",
            ],
        ),
        (
            58,
            ("3ffe:501:1800:2345::2", 3),
            ("3ffe:507:0:1:200:86ff:fe05:80da", 0),
            [
                "1:2ObVBgIn28oZvibYZhZMBgh7WdQ=",
                "1:lVEtCZpYu84Xqaa++3lXFyuu2n4=",
            ],
        ),
        (
            58,
            ("3ffe:501:410:0:2c0:dfff:fe47:33e", 1),
            ("3ffe:507:0:1:200:86ff:fe05:80da", 4),
            [
                "1:hLZd0XGWojozrvxqE0dWB1iM6R0=",
                "1:W8MHwXpWzpoSTD+cGcaJr4u0ys8=",
            ],
        ),
        (
            58,
            ("3ffe:507:0:1:200:86ff:fe05:80da", 128),
            ("3ffe:501:0:1001::2", 129),
            [
                "1:+TW+HtLHvV1xnGhV1lv7XoJrqQg=",
                "1:GfZxjAkDk2MkegpBYHV6tadtFXQ=",
            ],
        ),
        (
            58,
            ("3ffe:501:0:1001::2", 129),
            ("3ffe:507:0:1:200:86ff:fe05:80da", 128),
            [
                "1:+TW+HtLHvV1xnGhV1lv7XoJrqQg=",
                "1:GfZxjAkDk2MkegpBYHV6tadtFXQ=",
            ],
        ),
        (
            58,
            ("fe80::200:86ff:fe05:80da", 133),
            ("ff02::2", 134),
            [
                "1:hO+sN4H+MG5MY/8hIrXPqc4ZQz0=",
                "1:L7Ka0ZMYu+J3bL4ulW2PrqyXNo8=",
            ],
        ),
        (
            58,
            ("fe80::260:97ff:fe07:69ea", 134),
            ("ff02::1", 133),
            [
                "1:pkvHqCL88/tg1k4cPigmZXUtL00=",
                "1:K/ee5UCqAMAQXDorP5nSa2CGLjc=",
            ],
        ),
        (
            1,
            ("192.168.0.89", 8),
            ("192.168.0.1", 0),
            [
                "1:X0snYXpgwiv9TZtqg64sgzUn6Dk=",
                "1:03g6IloqVBdcZlPyX8r0hgoE7kA=",
            ],
        ),
        (
            1,
            ("192.168.0.1", 0),
            ("192.168.0.89", 8),
            [
                "1:X0snYXpgwiv9TZtqg64sgzUn6Dk=",
                "1:03g6IloqVBdcZlPyX8r0hgoE7kA=",
            ],
        ),
        (
            1,
            ("10.0.0.1", 11),
            ("10.0.0.2", 0),
            [
                "1:YHxtAirCG//0OzkcVAukqKQN9xM=",
                "1:XjUibYHaafLQ3pxQeiMI8g25q20=",
            ],
        ),
        (
            6,
            ("2001:470:e5bf:dead:4957:2174:e82c:4887", 63_943),
            ("2607:f8b0:400c:c03::1a", 25),
            [
                "1:/qFaeAR+gFe1KYjMzVDsMv+wgU4=",
                "1:eJYTW6AOzFLlSUoESovMjnu7rMw=",
            ],
        ),
        (
            6,
            ("2607:f8b0:400c:c03::1a", 25),
            ("2001:470:e5bf:dead:4957:2174:e82c:4887", 63_943),
            [
                "1:/qFaeAR+gFe1KYjMzVDsMv+wgU4=",
                "1:eJYTW6AOzFLlSUoESovMjnu7rMw=",
            ],
        ),
        (
            132,
            ("192.168.170.8", 7),
            ("192.168.170.56", 7),
            [
                "1:MP2EtRCAUIZvTw6MxJHLV7N7JDs=",
                "1:5w3ZRjeKBzqT3zsaEECDGjUbYeg=",
            ],
        ),
        (
            132,
            ("192.168.170.56", 7),
            ("192.168.170.8", 7),
            [
                "1:MP2EtRCAUIZvTw6MxJHLV7N7JDs=",
                "1:5w3ZRjeKBzqT3zsaEECDGjUbYeg=",
            ],
        ),
        (
            6,
            ("128.232.110.120", 34_855),
            ("66.35.250.204", 80),
            [
                "1:LQU9qZlK+B5F3KDmev6m5PMibrg=",
                "1:3V71V58M3Ksw/yuFALMcW0LAHvc=",
            ],
        ),
        (
            6,
            ("66.35.250.204", 80),
            ("128.232.110.120", 34_855),
            [
                "1:LQU9qZlK+B5F3KDmev6m5PMibrg=",
                "1:3V71V58M3Ksw/yuFALMcW0LAHvc=",
            ],
        ),
        (
            17,
            ("192.168.1.52", 54_585),
            ("8.8.8.8", 53),
            [
                "1:d/FP5EW3wiY1vCndhwleRRKHowQ=",
                "1:Q9We8WO3piVF8yEQBNJF4uiSVrI=",
            ],
        ),
        (
            17,
            ("8.8.8.8", 53),
            ("192.168.1.52", 54_585),
            [
                "1:d/FP5EW3wiY1vCndhwleRRKHowQ=",
                "1:Q9We8WO3piVF8yEQBNJF4uiSVrI=",
            ],
        ),
    ];

    fn id((orig, resp): (Endpoint, Endpoint), proto: u8, seed: u16) -> String {
        community_id(
            orig.0.parse().unwrap(),
            orig.1,
            resp.0.parse().unwrap(),
            resp.1,
            proto,
            seed,
        )
    }

    #[test]
    fn matches_the_reference_values() {
        for (proto, orig, resp, expected) in BASELINES {
            for (seed, expected) in (0..).zip(expected) {
                assert_eq!(id((orig, resp), proto, seed), expected);
            }
        }
    }

    #[test]
    fn swapping_the_endpoints_keeps_the_id() {
        for (proto, orig, resp, expected) in BASELINES {
            let one_way =
                matches!(proto, 1 | 58) && icmp_counterpart(proto, orig.1) != Some(resp.1);
            for (seed, expected) in (0..).zip(expected) {
                assert_eq!(id((resp, orig), proto, seed) == expected, !one_way);
            }
        }
        // The ports decide when the addresses are equal.
        let (a, b) = (("192.0.2.1", 1000), ("192.0.2.1", 2000));
        assert_eq!(id((a, b), 6, 0), id((b, a), 6, 0));
    }

    #[test]
    fn icmp_types_with_a_counterpart_ignore_the_code() {
        let (orig, resp) = ("2001:db8::1", "2001:db8::2");
        for (proto, pairs) in [
            (1, &[(0, 8), (9, 10), (13, 14), (15, 16), (17, 18)][..]),
            (
                58,
                &[
                    (128, 129),
                    (130, 131),
                    (133, 134),
                    (135, 136),
                    (139, 140),
                    (144, 145),
                ],
            ),
        ] {
            for &(a, b) in pairs {
                let mapped = id(((orig, a), (resp, b)), proto, 0);
                // The type alone decides the mapping.
                assert_eq!(id(((orig, a), (resp, 0)), proto, 0), mapped);
                // The answer travels in the opposite direction.
                assert_eq!(id(((resp, b), (orig, 0)), proto, 0), mapped);
            }
        }
    }

    #[test]
    fn icmp_types_without_a_counterpart_keep_code_and_direction() {
        let (orig, resp) = ("192.0.2.2", "192.0.2.1");
        // ICMPv6 types have no counterpart in ICMPv4 and vice versa.
        for (proto, icmp_type) in [(1, 3), (1, 128), (58, 1), (58, 8)] {
            let unmapped = id(((orig, icmp_type), (resp, 0)), proto, 0);
            assert_ne!(id(((orig, icmp_type), (resp, 1)), proto, 0), unmapped);
            assert_ne!(id(((resp, icmp_type), (orig, 0)), proto, 0), unmapped);
        }
    }

    #[test]
    fn protocols_without_ports_ignore_them() {
        // The specification's RSVP entries, which have no ports.
        let expected = [
            "1:KHlLkgoJW7ifUTyTSgyVfkFHzKw=",
            "1:rYir8gphR31noO9iDRQmF/BteEI=",
        ];
        for (seed, expected) in (0..).zip(expected) {
            for (orig, resp) in [
                (("10.1.12.1", 0), ("10.1.12.2", 0)),
                (("10.1.12.2", 7), ("10.1.12.1", 9)),
            ] {
                assert_eq!(id((orig, resp), 46, seed), expected);
            }
        }
    }
}

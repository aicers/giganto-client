mod community_id;

use std::{
    fmt::{Display, Formatter},
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
};

use anyhow::Result;
use num_enum::FromPrimitive;
use serde::{Deserialize, Serialize};

pub use self::community_id::{CommunityId, community_id};
use crate::{
    ingest::{
        bytes_to_hex, bytes_to_hex_or_default, convert_time_format, display_json_list,
        sanitize_csv_field, to_string_or_empty, vec_to_string_or_default,
    },
    publish::range::ResponseRangeData,
};

/// The point on a sensor where traffic was captured, and its original VLAN.
///
/// The sensor, `input_port` and `channel_vlan` together identify a capture
/// channel. The sensor name is part of the storage key and is not repeated
/// here. When the packets of one session carry different tags, the values are
/// those of the first packet.
///
/// The producer supplies the values; this crate neither computes nor validates
/// them.
#[derive(Clone, Debug, Default, Deserialize, Eq, Hash, PartialEq, Serialize)]
pub struct CaptureOrigin {
    /// The device name of the sensor's input port, e.g. `0000:3b:00.0`. Empty
    /// when there is none, as for imported data.
    pub input_port: String,
    /// The ID of the outermost VLAN tag when the sensor reads that tag as a
    /// channel tag. `None` when it does not, or when there is no tag.
    pub channel_vlan: Option<u16>,
    /// The VLAN ID of the original network. `None` when untagged. A priority
    /// tag (ID 0) counts as untagged.
    pub vlan: Option<u16>,
}

/// Writes the three tab-separated columns that end every network record's text
/// form: `input_port`, `channel_vlan` and `vlan`.
impl Display for CaptureOrigin {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{}\t{}\t{}",
            sanitize_csv_field(&self.input_port),
            to_string_or_empty(self.channel_vlan),
            to_string_or_empty(self.vlan),
        )
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Conn {
    pub orig_addr: IpAddr,
    pub orig_port: u16,
    pub resp_addr: IpAddr,
    pub resp_port: u16,
    pub proto: u8,
    pub conn_state: String,
    /// The time of the first packet in the record, in nanoseconds since the
    /// Unix epoch (UTC).
    pub start_time: i64,
    /// The time from the first to the last packet in the record, in
    /// nanoseconds.
    pub duration: i64,
    pub service: String,
    /// The bytes sent by the originator.
    ///
    /// For TCP, this is the span of sequence numbers, including the parts the
    /// sensor missed. The bytes actually seen are this value minus
    /// `orig_missed_bytes`. In a continued record, a gap between the previous
    /// record and this one counts in both this value and `orig_missed_bytes`.
    pub orig_bytes: u64,
    /// The bytes sent by the responder.
    ///
    /// For TCP, this is the span of sequence numbers, including the parts the
    /// sensor missed. The bytes actually seen are this value minus
    /// `resp_missed_bytes`. In a continued record, a gap between the previous
    /// record and this one counts in both this value and `resp_missed_bytes`.
    pub resp_bytes: u64,
    pub orig_pkts: u64,
    pub resp_pkts: u64,
    pub orig_l2_bytes: u64,
    pub resp_l2_bytes: u64,
    /// Whether this TCP record continues an earlier record of the same
    /// connection that was closed by the idle timer.
    ///
    /// `false` when more than 300 seconds passed since the earlier record was
    /// closed, and always `false` for UDP and for TCP seen in one direction
    /// only.
    ///
    /// Unknown value: `false`.
    pub continued: bool,
    /// The bytes from the originator that the sensor did not see, judged by TCP
    /// sequence numbers. `0` for UDP.
    ///
    /// Unknown value: `0`.
    pub orig_missed_bytes: u64,
    /// The bytes from the responder that the sensor did not see, judged by TCP
    /// sequence numbers. `0` for UDP.
    ///
    /// Unknown value: `0`.
    pub resp_missed_bytes: u64,
    /// Where the traffic was captured.
    pub origin: CaptureOrigin,
}

impl Display for Conn {
    fn fmt(&self, f: &mut Formatter) -> std::fmt::Result {
        write!(
            f,
            "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
            self.orig_addr,
            self.orig_port,
            self.resp_addr,
            self.resp_port,
            self.proto,
            sanitize_csv_field(&self.conn_state),
            convert_time_format(self.start_time),
            self.duration,
            sanitize_csv_field(&self.service),
            self.orig_bytes,
            self.resp_bytes,
            self.orig_pkts,
            self.resp_pkts,
            self.orig_l2_bytes,
            self.resp_l2_bytes,
            self.continued,
            self.orig_missed_bytes,
            self.resp_missed_bytes,
            self.origin,
        )
    }
}

impl ResponseRangeData for Conn {
    fn response_data(&self, timestamp: i64, sensor: &str) -> Result<Vec<u8>, bincode::Error> {
        let conn_csv = format!("{}\t{sensor}\t{self}", convert_time_format(timestamp));

        bincode::serialize(&Some((timestamp, sensor, &conn_csv.as_bytes())))
    }
}

/// A DNS question with its raw type and class.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct DnsQuestion {
    /// The decompressed question name, without a trailing dot, with case as seen.
    pub name: String,
    /// The raw question type.
    pub qtype: u16,
    /// The raw QCLASS, all 16 bits as in the packet. In mDNS, the top bit
    /// (`0x8000`) is the QU bit.
    pub qclass: u16,
}

/// A DNS resource record with its owner, metadata and data.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct DnsResourceRecord {
    /// The decompressed owner name, without a trailing dot, with case as seen.
    pub name: String,
    /// The raw RR TYPE (1 for A, 5 for CNAME, 33 for SRV, etc.); 0 when unknown.
    pub rtype: u16,
    /// The raw RR CLASS, all 16 bits as in the packet. In mDNS, the top bit
    /// (`0x8000`) is the cache-flush bit.
    pub class: u16,
    /// The time to live in seconds.
    pub ttl: u32,
    /// The resource record's data.
    pub data: DnsRecordData,
}

/// DNS resource record data in parsed, raw or imported text form.
///
/// Variant order is part of the bincode format. Append new variants only.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum DnsRecordData {
    /// An IPv4 or IPv6 address from an A or AAAA record.
    Address(IpAddr),
    /// A name from a CNAME, NS, PTR or DNAME record, as stored.
    Name(String),
    /// Mail exchange data from an MX record.
    Mx {
        /// The mail exchanger's preference.
        preference: u16,
        /// The mail exchanger's name.
        exchange: String,
    },
    /// Service location data from an SRV record.
    Srv {
        /// The target's priority.
        priority: u16,
        /// The target's relative weight among records of equal priority.
        weight: u16,
        /// The service's port.
        port: u16,
        /// The target host's name.
        target: String,
    },
    /// The raw bytes of each character-string in a TXT record.
    Txt(Vec<Vec<u8>>),
    /// Zone authority data from an SOA record.
    Soa {
        /// The primary name server's name.
        mname: String,
        /// The responsible mailbox's DNS name.
        rname: String,
        /// The zone's serial number.
        serial: u32,
        /// The refresh interval in seconds.
        refresh: u32,
        /// The retry interval in seconds.
        retry: u32,
        /// The expiry interval in seconds.
        expire: u32,
        /// The minimum TTL in seconds.
        minimum: u32,
    },
    /// Raw RDATA bytes when the type is not parsed or parsing failed.
    Raw(Vec<u8>),
    /// A value known only as text, for example from imported logs.
    Text(String),
}

impl Display for DnsRecordData {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Address(address) => write!(f, "{address}"),
            Self::Name(name) | Self::Text(name) => f.write_str(name),
            Self::Mx {
                preference,
                exchange,
            } => write!(f, "{preference} {exchange}"),
            Self::Srv {
                priority,
                weight,
                port,
                target,
            } => {
                write!(f, "{priority} {weight} {port} {target}")
            }
            Self::Txt(strings) => {
                for (index, string) in strings.iter().enumerate() {
                    if index != 0 {
                        f.write_str(" ")?;
                    }
                    f.write_str(&String::from_utf8_lossy(string))?;
                }
                Ok(())
            }
            Self::Soa {
                mname,
                rname,
                serial,
                refresh,
                retry,
                expire,
                minimum,
            } => {
                write!(
                    f,
                    "{mname} {rname} {serial} {refresh} {retry} {expire} {minimum}"
                )
            }
            Self::Raw(bytes) => f.write_str(&bytes_to_hex(bytes)),
        }
    }
}

/// EDNS metadata from an OPT pseudo-record.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct DnsEdns {
    /// The advertised UDP payload size in bytes.
    pub udp_payload_size: u16,
    /// The extended response code from the OPT TTL field.
    pub extended_rcode: u8,
    /// The EDNS version from the OPT TTL field.
    pub version: u8,
    /// The DNSSEC OK (DO) bit from the OPT flags.
    pub dnssec_ok: bool,
    /// The EDNS options in wire order.
    pub options: Vec<DnsEdnsOption>,
}

/// An EDNS option's code and raw payload.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct DnsEdnsOption {
    /// The option code.
    pub code: u16,
    /// The raw option data.
    pub data: Vec<u8>,
}

/// A DNS exchange with resource records separated by response section.
///
/// The EDNS OPT pseudo-record is carried in `edns`, never in `additionals`.
/// A query with no response has all three resource record sections empty.
// DNS header bits are independent protocol flags.
#[allow(clippy::struct_excessive_bools)]
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Dns {
    pub orig_addr: IpAddr,
    pub orig_port: u16,
    pub resp_addr: IpAddr,
    pub resp_port: u16,
    pub proto: u8,
    /// The time of the query, or of the response when the query was not seen,
    /// in nanoseconds since the Unix epoch (UTC).
    pub start_time: i64,
    /// The time from the query to its response, in nanoseconds. `0` when there
    /// is no response or the query was not seen.
    pub duration: i64,
    pub orig_pkts: u64,
    pub resp_pkts: u64,
    pub orig_l2_bytes: u64,
    pub resp_l2_bytes: u64,
    pub query: String,
    pub trans_id: u16,
    pub rtt: i64,
    pub qclass: u16,
    pub qtype: u16,
    pub rcode: u16,
    pub aa_flag: bool,
    pub tc_flag: bool,
    pub rd_flag: bool,
    pub ra_flag: bool,
    /// The AD flag from the response, or from the query when there is no response.
    pub ad_flag: bool,
    /// The CD flag from the response, or from the query when there is no response.
    pub cd_flag: bool,
    /// The answer-section resource records in wire order.
    pub answers: Vec<DnsResourceRecord>,
    /// The authority-section resource records in wire order.
    pub authorities: Vec<DnsResourceRecord>,
    /// The additional-section resource records in wire order, excluding OPT.
    pub additionals: Vec<DnsResourceRecord>,
    /// EDNS from the response, or from the query when there is no response.
    /// A response without OPT yields `None`, even if the query carried OPT.
    pub edns: Option<DnsEdns>,
    /// Where the traffic was captured.
    pub origin: CaptureOrigin,
}

impl Dns {
    /// Returns record data as text, derived from the answer section only.
    #[must_use]
    pub fn answer_texts(&self) -> Vec<String> {
        self.answers
            .iter()
            .map(|record| record.data.to_string())
            .collect()
    }

    /// Returns record TTLs, derived from the answer section only.
    #[must_use]
    pub fn answer_ttls(&self) -> Vec<u32> {
        self.answers.iter().map(|record| record.ttl).collect()
    }
}

#[derive(Debug, FromPrimitive)]
#[repr(u16)]
pub enum Qclass {
    #[num_enum(default)]
    Unknown,
    CInternet = 1,
}

impl Display for Qclass {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::CInternet => write!(f, "C_INTERNET"),
            Self::Unknown => write!(f, "UNKNOWN"),
        }
    }
}

#[derive(Debug, FromPrimitive)]
#[repr(u16)]
pub enum Qtype {
    #[num_enum(default)]
    Unknown,
    A = 1,
    Ns,
    Md,
    Mf,
    Cname,
    Soa,
    Mb,
    Mg,
    Mr,
    Null,
    Wks,
    Ptr,
    Hinfo,
    Minfo,
    Mx,
    Txt,
    Rp,
    Afsdb,
    X25,
    Isdn,
    Rt,
    Nsap,
    NsapPtr,
    Sig,
    Key,
    Px,
    Gpos,
    Aaaa,
    Loc,
    Nxt,
    Eid,
    Nimloc,
    Srv,
    Atma,
    Naptr,
    Kx,
    Cert,
    A6,
    Dname,
    Sink,
    Opt,
    Apl,
    Ds,
    Sshfp,
    Ipseckey,
    Rrsig,
    Nsec,
    Dnskey,
    Dhcid,
    Nsec3,
    Nsec3param,
    Tlsa,
    Smimea,
    Hip = 55,
    Ninfo,
    Rkey,
    Talink,
    Cds,
    Cdnskey,
    Openpgpkey,
    Csync,
    Zonemd,
    Svcb,
    Https,
    Spf = 99,
}

impl Display for Qtype {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let upper = match self {
            Self::NsapPtr => "NSAP-PTR".to_string(),
            _ => format!("{self:?}").to_uppercase(),
        };
        write!(f, "{upper}")
    }
}

fn display_dns_records(records: &[DnsResourceRecord]) -> Result<String, std::fmt::Error> {
    if records.is_empty() {
        Ok("-".to_string())
    } else {
        serde_json::to_string(records).map_err(|_| std::fmt::Error)
    }
}

impl Display for Dns {
    fn fmt(&self, f: &mut Formatter) -> std::fmt::Result {
        let edns = match &self.edns {
            Some(edns) => serde_json::to_string(edns).map_err(|_| std::fmt::Error)?,
            None => "-".to_string(),
        };
        write!(
            f,
            "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
            self.orig_addr,
            self.orig_port,
            self.resp_addr,
            self.resp_port,
            self.proto,
            convert_time_format(self.start_time),
            self.duration,
            self.orig_pkts,
            self.resp_pkts,
            self.orig_l2_bytes,
            self.resp_l2_bytes,
            sanitize_csv_field(&self.query),
            self.trans_id,
            self.rtt,
            Qclass::from(self.qclass),
            Qtype::from(self.qtype),
            self.rcode,
            self.aa_flag,
            self.tc_flag,
            self.rd_flag,
            self.ra_flag,
            self.ad_flag,
            self.cd_flag,
            display_dns_records(&self.answers)?,
            display_dns_records(&self.authorities)?,
            display_dns_records(&self.additionals)?,
            edns,
            self.origin,
        )
    }
}

impl ResponseRangeData for Dns {
    fn response_data(&self, timestamp: i64, sensor: &str) -> Result<Vec<u8>, bincode::Error> {
        let dns_csv = format!("{}\t{sensor}\t{self}", convert_time_format(timestamp));

        bincode::serialize(&Some((timestamp, sensor, &dns_csv.as_bytes())))
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct MalformedDns {
    pub orig_addr: IpAddr,
    pub orig_port: u16,
    pub resp_addr: IpAddr,
    pub resp_port: u16,
    pub proto: u8,
    /// The time of the first malformed message in the record, in nanoseconds
    /// since the Unix epoch (UTC).
    pub start_time: i64,
    /// The duration in nanoseconds. The sensor does not measure it and always
    /// writes `0`.
    pub duration: i64,
    pub orig_pkts: u64,
    pub resp_pkts: u64,
    pub orig_l2_bytes: u64,
    pub resp_l2_bytes: u64,
    pub trans_id: u16,
    pub flags: u16,
    pub question_count: u16,
    pub answer_count: u16,
    pub authority_count: u16,
    pub additional_count: u16,
    pub query_count: u32,
    pub resp_count: u32,
    pub query_bytes: u64,
    pub resp_bytes: u64,
    pub query_body: Vec<Vec<u8>>,
    pub resp_body: Vec<Vec<u8>>,
    /// Where the traffic was captured.
    pub origin: CaptureOrigin,
}

impl Display for MalformedDns {
    fn fmt(&self, f: &mut Formatter) -> std::fmt::Result {
        write!(
            f,
            "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
            self.orig_addr,
            self.orig_port,
            self.resp_addr,
            self.resp_port,
            self.proto,
            convert_time_format(self.start_time),
            self.duration,
            self.orig_pkts,
            self.resp_pkts,
            self.orig_l2_bytes,
            self.resp_l2_bytes,
            self.trans_id,
            self.flags,
            self.question_count,
            self.answer_count,
            self.authority_count,
            self.additional_count,
            self.query_count,
            self.resp_count,
            self.query_bytes,
            self.resp_bytes,
            format_args!("{:x?}", self.query_body),
            format_args!("{:x?}", self.resp_body),
            self.origin,
        )
    }
}

impl ResponseRangeData for MalformedDns {
    fn response_data(&self, timestamp: i64, sensor: &str) -> Result<Vec<u8>, bincode::Error> {
        let dns_csv = format!("{}\t{sensor}\t{self}", convert_time_format(timestamp));

        bincode::serialize(&Some((timestamp, sensor, &dns_csv.as_bytes())))
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Http {
    pub orig_addr: IpAddr,
    pub orig_port: u16,
    pub resp_addr: IpAddr,
    pub resp_port: u16,
    pub proto: u8,
    /// The time the HTTP transaction started, in nanoseconds since the Unix
    /// epoch (UTC).
    pub start_time: i64,
    /// The time from `start_time` to the end of the transaction, in
    /// nanoseconds.
    pub duration: i64,
    pub orig_pkts: u64,
    pub resp_pkts: u64,
    pub orig_l2_bytes: u64,
    pub resp_l2_bytes: u64,
    pub method: String,
    pub host: String,
    pub uri: String,
    pub referer: String,
    pub version: String,
    pub user_agent: String,
    pub request_len: usize,
    pub response_len: usize,
    pub status_code: u16,
    pub status_msg: String,
    pub username: String,
    pub password: String,
    pub cookie: String,
    pub content_encoding: String,
    pub content_type: String,
    pub cache_control: String,
    pub filenames: Vec<String>,
    pub mime_types: Vec<String>,
    pub body: Vec<u8>,
    pub state: String,
    /// The request header names in the order they were received, in their
    /// original case, with duplicates kept.
    ///
    /// At most 64 names, each at most 64 bytes. The producer enforces these
    /// limits; giganto-client neither truncates nor validates the names.
    ///
    /// Unknown value: empty.
    pub request_header_names: Vec<String>,
    /// The value of the request's `Accept` header.
    ///
    /// At most 256 bytes. The producer enforces this limit; giganto-client
    /// neither truncates nor validates the value.
    ///
    /// Unknown value: empty.
    pub accept: String,
    /// The value of the request's `Connection` header.
    ///
    /// At most 256 bytes. The producer enforces this limit; giganto-client
    /// neither truncates nor validates the value.
    ///
    /// Unknown value: empty.
    pub connection: String,
    /// The value of the request's `Accept-Encoding` header.
    ///
    /// At most 256 bytes. The producer enforces this limit; giganto-client
    /// neither truncates nor validates the value.
    ///
    /// Unknown value: empty.
    pub accept_encoding: String,
    /// The value of the request's `Accept-Language` header.
    ///
    /// At most 256 bytes. The producer enforces this limit; giganto-client
    /// neither truncates nor validates the value.
    ///
    /// Unknown value: empty.
    pub accept_language: String,
    /// The value of the request's `Pragma` header.
    ///
    /// At most 256 bytes. The producer enforces this limit; giganto-client
    /// neither truncates nor validates the value.
    ///
    /// Unknown value: empty.
    pub pragma: String,
    /// The SHA-256 of each file, at the same position as in `filenames`.
    ///
    /// Each hash is 64 lowercase hexadecimal characters. A hash that could be
    /// wrong, for example because part of the file was missed, is left empty.
    /// For a body with a content encoding, the hash is that of the decoded
    /// file, so it can differ from the hash of a file the sensor stored still
    /// encoded.
    ///
    /// In the text form, a missing hash leaves its position empty: one file
    /// without a hash gives an empty column, two give `,`, and no files give
    /// `-`.
    ///
    /// Unknown value: an empty string at the position of the file.
    pub file_sha256: Vec<String>,
    /// The number of entries left out at the end of each of `filenames`,
    /// `mime_types` and `file_sha256`.
    ///
    /// When it is not 0, the lists hold the first entries in their order, and
    /// this is the number of entries that followed them. The three lists end at
    /// the same position, so entries at the same position still belong
    /// together.
    ///
    /// 0 means that no entry was left out at the end. It does not mean that the
    /// lists show everything in the traffic: the producer decides what it lists
    /// at all. The producer supplies the count; giganto-client neither computes
    /// nor validates it.
    ///
    /// Unknown value: `0`.
    pub omitted_files: u64,
    /// Where the traffic was captured.
    pub origin: CaptureOrigin,
}

impl Display for Http {
    fn fmt(&self, f: &mut Formatter) -> std::fmt::Result {
        write!(
            f,
            "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
            self.orig_addr,
            self.orig_port,
            self.resp_addr,
            self.resp_port,
            self.proto,
            convert_time_format(self.start_time),
            self.duration,
            self.orig_pkts,
            self.resp_pkts,
            self.orig_l2_bytes,
            self.resp_l2_bytes,
            sanitize_csv_field(&self.method),
            sanitize_csv_field(&self.host),
            sanitize_csv_field(&self.uri),
            sanitize_csv_field(&self.referer),
            sanitize_csv_field(&self.version),
            sanitize_csv_field(&self.user_agent),
            self.request_len,
            self.response_len,
            self.status_code,
            sanitize_csv_field(&self.status_msg),
            sanitize_csv_field(&self.username),
            sanitize_csv_field(&self.password),
            sanitize_csv_field(&self.cookie),
            sanitize_csv_field(&self.content_encoding),
            sanitize_csv_field(&self.content_type),
            sanitize_csv_field(&self.cache_control),
            vec_to_string_or_default(&self.filenames),
            vec_to_string_or_default(&self.mime_types),
            crate::ingest::sanitize_csv_field_bytes(&self.body),
            sanitize_csv_field(&self.state),
            vec_to_string_or_default(&self.request_header_names),
            sanitize_csv_field(&self.accept),
            sanitize_csv_field(&self.connection),
            sanitize_csv_field(&self.accept_encoding),
            sanitize_csv_field(&self.accept_language),
            sanitize_csv_field(&self.pragma),
            vec_to_string_or_default(&self.file_sha256),
            self.omitted_files,
            self.origin,
        )
    }
}

impl ResponseRangeData for Http {
    fn response_data(&self, timestamp: i64, sensor: &str) -> Result<Vec<u8>, bincode::Error> {
        let http_csv = format!("{}\t{sensor}\t{self}", convert_time_format(timestamp));

        bincode::serialize(&Some((timestamp, sensor, &http_csv.as_bytes())))
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Rdp {
    pub orig_addr: IpAddr,
    pub orig_port: u16,
    pub resp_addr: IpAddr,
    pub resp_port: u16,
    pub proto: u8,
    /// The time the session started, in nanoseconds since the Unix epoch (UTC).
    pub start_time: i64,
    /// The time from `start_time` to the last packet of the connection, in
    /// nanoseconds.
    pub duration: i64,
    pub orig_pkts: u64,
    pub resp_pkts: u64,
    pub orig_l2_bytes: u64,
    pub resp_l2_bytes: u64,
    pub cookie: String,
    /// Where the traffic was captured.
    pub origin: CaptureOrigin,
}

impl Display for Rdp {
    fn fmt(&self, f: &mut Formatter) -> std::fmt::Result {
        write!(
            f,
            "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
            self.orig_addr,
            self.orig_port,
            self.resp_addr,
            self.resp_port,
            self.proto,
            convert_time_format(self.start_time),
            self.duration,
            self.orig_pkts,
            self.resp_pkts,
            self.orig_l2_bytes,
            self.resp_l2_bytes,
            sanitize_csv_field(&self.cookie),
            self.origin,
        )
    }
}

impl ResponseRangeData for Rdp {
    fn response_data(&self, timestamp: i64, sensor: &str) -> Result<Vec<u8>, bincode::Error> {
        let rdp_csv = format!("{}\t{sensor}\t{self}", convert_time_format(timestamp));

        bincode::serialize(&Some((timestamp, sensor, &rdp_csv.as_bytes())))
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Smtp {
    pub orig_addr: IpAddr,
    pub orig_port: u16,
    pub resp_addr: IpAddr,
    pub resp_port: u16,
    pub proto: u8,
    /// The time the session started, in nanoseconds since the Unix epoch (UTC).
    pub start_time: i64,
    /// The time from `start_time` to the last packet of the connection, in
    /// nanoseconds.
    pub duration: i64,
    pub orig_pkts: u64,
    pub resp_pkts: u64,
    pub orig_l2_bytes: u64,
    pub resp_l2_bytes: u64,
    pub mailfrom: String,
    pub date: String,
    pub from: String,
    pub to: String,
    pub subject: String,
    pub agent: String,
    pub state: String,
    /// The SHA-256 of the whole mail message (`.eml`), not of an attachment.
    ///
    /// The hash is 64 lowercase hexadecimal characters. A hash that could be
    /// wrong, for example because part of the message was missed, is left
    /// empty.
    ///
    /// Unknown value: empty.
    pub message_sha256: String,
    /// Where the traffic was captured.
    pub origin: CaptureOrigin,
}

impl Display for Smtp {
    fn fmt(&self, f: &mut Formatter) -> std::fmt::Result {
        write!(
            f,
            "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
            self.orig_addr,
            self.orig_port,
            self.resp_addr,
            self.resp_port,
            self.proto,
            convert_time_format(self.start_time),
            self.duration,
            self.orig_pkts,
            self.resp_pkts,
            self.orig_l2_bytes,
            self.resp_l2_bytes,
            sanitize_csv_field(&self.mailfrom),
            sanitize_csv_field(&self.date),
            sanitize_csv_field(&self.from),
            sanitize_csv_field(&self.to),
            sanitize_csv_field(&self.subject),
            sanitize_csv_field(&self.agent),
            sanitize_csv_field(&self.state),
            sanitize_csv_field(&self.message_sha256),
            self.origin,
        )
    }
}

impl ResponseRangeData for Smtp {
    fn response_data(&self, timestamp: i64, sensor: &str) -> Result<Vec<u8>, bincode::Error> {
        let smtp_csv = format!("{}\t{sensor}\t{self}", convert_time_format(timestamp));

        bincode::serialize(&Some((timestamp, sensor, &smtp_csv.as_bytes())))
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Ntlm {
    pub orig_addr: IpAddr,
    pub orig_port: u16,
    pub resp_addr: IpAddr,
    pub resp_port: u16,
    pub proto: u8,
    /// The time the authentication started, in nanoseconds since the Unix epoch
    /// (UTC).
    ///
    /// In HTTP and LDAP, this is the start of the HTTP transaction or LDAP
    /// session that carried its first message.
    pub start_time: i64,
    /// The time from `start_time` to the last packet of the connection, or in
    /// HTTP to the next request if there is one, in nanoseconds.
    pub duration: i64,
    pub orig_pkts: u64,
    pub resp_pkts: u64,
    pub orig_l2_bytes: u64,
    pub resp_l2_bytes: u64,
    pub protocol: String,
    pub username: String,
    pub hostname: String,
    pub domainname: String,
    /// The text of the last answer the sensor recorded from the server in this
    /// authentication. Despite the name of the field, it is not a yes or no.
    ///
    /// The text depends on the protocol that carried the authentication:
    ///
    /// - HTTP: the status code and reason phrase of a refusal, `401` or `407`,
    ///   such as `401 Unauthorized`. Only the answer to the final message
    ///   counts, and an interim response (1xx) isn't an answer. After any other
    ///   final response no record is emitted.
    /// - LDAP: the result code of the bind response in decimal, followed by `:`
    ///   and the diagnostic message unless that is empty, such as
    ///   `49:invalid creds`.
    /// - SMB: `GSS API/SPNEGO ` followed by the negotiation result: `Accepted`,
    ///   `Incomplete`, `Reject` or `Invalid`. Only a response that carries this
    ///   result is recorded.
    ///
    /// A record is emitted only for an authentication that the server did not
    /// accept or whose final message got no recorded answer. In the second case
    /// the text can be that of an earlier step, such as
    /// `GSS API/SPNEGO Incomplete` or `14` (SASL bind in progress).
    ///
    /// Empty when no answer was recorded, which in HTTP means that no answer to
    /// the final message was seen. It doesn't mean that the login failed.
    /// Records that earlier producers wrote for HTTP can also have an empty text
    /// where the server answered with another status.
    pub success: String,
    /// Where the traffic was captured.
    pub origin: CaptureOrigin,
}

impl Display for Ntlm {
    fn fmt(&self, f: &mut Formatter) -> std::fmt::Result {
        write!(
            f,
            "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
            self.orig_addr,
            self.orig_port,
            self.resp_addr,
            self.resp_port,
            self.proto,
            convert_time_format(self.start_time),
            self.duration,
            self.orig_pkts,
            self.resp_pkts,
            self.orig_l2_bytes,
            self.resp_l2_bytes,
            sanitize_csv_field(&self.protocol),
            sanitize_csv_field(&self.username),
            sanitize_csv_field(&self.hostname),
            sanitize_csv_field(&self.domainname),
            sanitize_csv_field(&self.success),
            self.origin,
        )
    }
}

impl ResponseRangeData for Ntlm {
    fn response_data(&self, timestamp: i64, sensor: &str) -> Result<Vec<u8>, bincode::Error> {
        let ntlm_csv = format!("{}\t{sensor}\t{self}", convert_time_format(timestamp));

        bincode::serialize(&Some((timestamp, sensor, &ntlm_csv.as_bytes())))
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Kerberos {
    pub orig_addr: IpAddr,
    pub orig_port: u16,
    pub resp_addr: IpAddr,
    pub resp_port: u16,
    pub proto: u8,
    /// The time of the packet that completed the message, in nanoseconds since
    /// the Unix epoch (UTC).
    pub start_time: i64,
    /// The duration in nanoseconds. The sensor does not measure it and always
    /// writes `0`.
    pub duration: i64,
    pub orig_pkts: u64,
    pub resp_pkts: u64,
    pub orig_l2_bytes: u64,
    pub resp_l2_bytes: u64,
    pub client_time: i64,
    pub server_time: i64,
    pub error_code: u32,
    pub client_realm: String,
    pub cname_type: u8,
    pub cname: Vec<String>,
    pub realm: String,
    pub sname_type: u8,
    pub sname: Vec<String>,
    /// The Kerberos message type: 10 AS-REQ, 11 AS-REP, 12 TGS-REQ,
    /// 13 TGS-REP, 30 KRB-ERROR.
    ///
    /// Unknown value: `0`.
    pub msg_type: u8,
    /// The pre-authentication state: 0 unknown, 1 none, 2
    /// pre-authentication data sent.
    ///
    /// On an AS-REQ, 2 means the client sent pre-authentication data. On an
    /// AS-REP, 2 means only that an AS-REP was observed for a request that
    /// sent pre-authentication data; it does **not** mean the KDC verified
    /// that data. TGS-REQ, TGS-REP and KRB-ERROR carry 0.
    ///
    /// Unknown value: `0`.
    pub preauth: u8,
    /// The encryption types listed in the request (KDC-REQ-BODY `etype`), in
    /// request order.
    ///
    /// Values follow the IANA "Kerberos Encryption Type Numbers" registry
    /// (e.g. 17 aes128-cts-hmac-sha1-96, 18 aes256-cts-hmac-sha1-96,
    /// 23 rc4-hmac); negative values are vendor-specific. Filled only for
    /// requests (AS-REQ, TGS-REQ).
    ///
    /// Unknown value: empty.
    pub req_etypes: Vec<i32>,
    /// The encryption type of the reply's `enc-part` (KDC-REP).
    ///
    /// Values follow the IANA "Kerberos Encryption Type Numbers" registry;
    /// negative values are vendor-specific. Filled only for replies (AS-REP,
    /// TGS-REP).
    ///
    /// Unknown value: `None`.
    pub enc_part_etype: Option<i32>,
    /// The encryption type of the ticket's `enc-part` (KDC-REP).
    ///
    /// Values follow the IANA "Kerberos Encryption Type Numbers" registry;
    /// negative values are vendor-specific. Filled only for replies (AS-REP,
    /// TGS-REP).
    ///
    /// Unknown value: `None`.
    pub ticket_etype: Option<i32>,
    /// Where the traffic was captured.
    pub origin: CaptureOrigin,
}

impl Display for Kerberos {
    fn fmt(&self, f: &mut Formatter) -> std::fmt::Result {
        write!(
            f,
            "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
            self.orig_addr,
            self.orig_port,
            self.resp_addr,
            self.resp_port,
            self.proto,
            convert_time_format(self.start_time),
            self.duration,
            self.orig_pkts,
            self.resp_pkts,
            self.orig_l2_bytes,
            self.resp_l2_bytes,
            convert_time_format(self.client_time),
            convert_time_format(self.server_time),
            self.error_code,
            sanitize_csv_field(&self.client_realm),
            self.cname_type,
            vec_to_string_or_default(&self.cname),
            sanitize_csv_field(&self.realm),
            self.sname_type,
            vec_to_string_or_default(&self.sname),
            self.msg_type,
            self.preauth,
            vec_to_string_or_default(&self.req_etypes),
            to_string_or_empty(self.enc_part_etype),
            to_string_or_empty(self.ticket_etype),
            self.origin,
        )
    }
}

impl ResponseRangeData for Kerberos {
    fn response_data(&self, timestamp: i64, sensor: &str) -> Result<Vec<u8>, bincode::Error> {
        let kerberos_csv = format!("{}\t{sensor}\t{self}", convert_time_format(timestamp));

        bincode::serialize(&Some((timestamp, sensor, &kerberos_csv.as_bytes())))
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Ssh {
    pub orig_addr: IpAddr,
    pub orig_port: u16,
    pub resp_addr: IpAddr,
    pub resp_port: u16,
    pub proto: u8,
    /// The time the session started, in nanoseconds since the Unix epoch (UTC).
    pub start_time: i64,
    /// The time from `start_time` to the last packet of the connection, in
    /// nanoseconds.
    pub duration: i64,
    pub orig_pkts: u64,
    pub resp_pkts: u64,
    pub orig_l2_bytes: u64,
    pub resp_l2_bytes: u64,
    pub client: String,
    pub server: String,
    pub cipher_alg: String,
    pub mac_alg: String,
    pub compression_alg: String,
    pub kex_alg: String,
    pub host_key_alg: String,
    pub hassh_algorithms: String,
    pub hassh: String,
    pub hassh_server_algorithms: String,
    pub hassh_server: String,
    /// The server host key algorithms the client offered in its key exchange
    /// message (`SSH_MSG_KEXINIT`), joined by commas, in the order of the
    /// packet.
    ///
    /// Empty when the sensor did not see that message.
    pub client_shka: String,
    /// The server host key algorithms the server offered in its key exchange
    /// message (`SSH_MSG_KEXINIT`), joined by commas, in the order of the
    /// packet.
    ///
    /// Empty when the sensor did not see that message.
    pub server_shka: String,
    /// Where the traffic was captured.
    pub origin: CaptureOrigin,
}

impl Display for Ssh {
    fn fmt(&self, f: &mut Formatter) -> std::fmt::Result {
        write!(
            f,
            "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
            self.orig_addr,
            self.orig_port,
            self.resp_addr,
            self.resp_port,
            self.proto,
            convert_time_format(self.start_time),
            self.duration,
            self.orig_pkts,
            self.resp_pkts,
            self.orig_l2_bytes,
            self.resp_l2_bytes,
            sanitize_csv_field(&self.client),
            sanitize_csv_field(&self.server),
            sanitize_csv_field(&self.cipher_alg),
            sanitize_csv_field(&self.mac_alg),
            sanitize_csv_field(&self.compression_alg),
            sanitize_csv_field(&self.kex_alg),
            sanitize_csv_field(&self.host_key_alg),
            sanitize_csv_field(&self.hassh_algorithms),
            sanitize_csv_field(&self.hassh),
            sanitize_csv_field(&self.hassh_server_algorithms),
            sanitize_csv_field(&self.hassh_server),
            sanitize_csv_field(&self.client_shka),
            sanitize_csv_field(&self.server_shka),
            self.origin,
        )
    }
}

impl ResponseRangeData for Ssh {
    fn response_data(&self, timestamp: i64, sensor: &str) -> Result<Vec<u8>, bincode::Error> {
        let ssh_csv = format!("{}\t{sensor}\t{self}", convert_time_format(timestamp));

        bincode::serialize(&Some((timestamp, sensor, &ssh_csv.as_bytes())))
    }
}

/// A record of DCE/RPC over TCP or of one part of an open SMB named pipe.
///
/// Inside SMB there is a record for each open pipe, not for each connection;
/// one pipe can have several records. Context IDs are valid only within that
/// pipe. Later records repeat accepted contexts and contexts whose response
/// was not seen, but do not repeat operations in `request`.
///
/// In a pipe record, addresses and ports are those of the SMB connection, the
/// four packet and byte counts are 0, and `start_time` and `duration` cover
/// the first to the last DCE/RPC message in the record.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct DceRpc {
    pub orig_addr: IpAddr,
    pub orig_port: u16,
    pub resp_addr: IpAddr,
    pub resp_port: u16,
    pub proto: u8,
    /// The time the session started, in nanoseconds since the Unix epoch (UTC).
    /// In an SMB pipe, the time of the first DCE/RPC message in this record.
    pub start_time: i64,
    /// The time from `start_time` to the last packet of the connection, in
    /// nanoseconds. In an SMB pipe, ends at the last DCE/RPC message in this
    /// record instead.
    pub duration: i64,
    pub orig_pkts: u64,
    pub resp_pkts: u64,
    pub orig_l2_bytes: u64,
    pub resp_l2_bytes: u64,
    pub context: Vec<DceRpcContext>,
    pub request: Vec<String>,
    /// The number of entries left out at the end of `context`.
    ///
    /// When it is not 0, `context` holds the first entries in their order, and
    /// this is the number of entries that followed them. `request` is counted
    /// separately, in `omitted_requests`, so a request can name a context ID
    /// that is not in `context`.
    ///
    /// 0 means that no entry was left out at the end. It does not mean that the
    /// list shows everything in the traffic: the producer decides what it lists
    /// at all. The producer supplies the count; giganto-client neither computes
    /// nor validates it.
    ///
    /// Unknown value: `0`.
    pub omitted_contexts: u64,
    /// The number of entries left out at the end of `request`.
    ///
    /// When it is not 0, `request` holds the first entries in their order, and
    /// this is the number of entries that followed them. `context` is counted
    /// separately, in `omitted_contexts`, so a request can name a context ID
    /// that is not in `context`.
    ///
    /// 0 means that no entry was left out at the end. It does not mean that the
    /// list shows everything in the traffic: the producer decides what it lists
    /// at all. The producer supplies the count; giganto-client neither computes
    /// nor validates it.
    ///
    /// Unknown value: `0`.
    pub omitted_requests: u64,
    /// The SMB named pipe name as given in the open request; it can include a
    /// host name.
    ///
    /// Unknown value: empty, also when the pipe open was not seen. Empty for TCP.
    pub pipe: String,
    /// The SMB session that opened the pipe, as in [`Smb::session_id`].
    ///
    /// Unknown value: `0`. Also `0` for TCP.
    pub session_id: u64,
    /// The SMB2 file ID of the pipe, as in [`Smb::fid`], as the 16 bytes in
    /// the packet.
    ///
    /// A nonzero ID marks traffic inside a pipe even when `pipe` is empty.
    /// Unknown value: all 0. Also all 0 for TCP.
    pub fid: [u8; 16],
    /// The SMB server GUID, as in [`Smb::server_guid`].
    ///
    /// Unknown value: all 0, also when negotiation was not seen. All 0 for TCP.
    pub server_guid: [u8; 16],
    /// Where the traffic was captured.
    pub origin: CaptureOrigin,
}

#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct DceRpcContext {
    pub id: u16,
    pub abstract_syntax: u128,
    pub abstract_major: u16,
    pub abstract_minor: u16,
    /// The accepted transfer syntax; 0 when the response was not seen, for
    /// both TCP and SMB pipes.
    pub transfer_syntax: u128,
    pub transfer_major: u16,
    pub transfer_minor: u16,
    /// The context acceptance result; 0 when the response was not seen, for
    /// both TCP and SMB pipes.
    pub acceptance: u16,
    pub reason: u16,
}

impl Display for DceRpc {
    fn fmt(&self, f: &mut Formatter) -> std::fmt::Result {
        write!(
            f,
            "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
            self.orig_addr,
            self.orig_port,
            self.resp_addr,
            self.resp_port,
            self.proto,
            convert_time_format(self.start_time),
            self.duration,
            self.orig_pkts,
            self.resp_pkts,
            self.orig_l2_bytes,
            self.resp_l2_bytes,
            vec_to_string_or_default(&self.context),
            vec_to_string_or_default(&self.request),
            self.omitted_contexts,
            self.omitted_requests,
            sanitize_csv_field(&self.pipe),
            self.session_id,
            bytes_to_hex(&self.fid),
            bytes_to_hex(&self.server_guid),
            self.origin,
        )
    }
}

impl Display for DceRpcContext {
    fn fmt(&self, f: &mut Formatter) -> std::fmt::Result {
        write!(
            f,
            "({},{:032X},{},{},{:032X},{},{},{},{})",
            self.id,
            self.abstract_syntax,
            self.abstract_major,
            self.abstract_minor,
            self.transfer_syntax,
            self.transfer_major,
            self.transfer_minor,
            self.acceptance,
            self.reason,
        )
    }
}

impl ResponseRangeData for DceRpc {
    fn response_data(&self, timestamp: i64, sensor: &str) -> Result<Vec<u8>, bincode::Error> {
        let dce_rpc_csv = format!("{}\t{sensor}\t{self}", convert_time_format(timestamp));

        bincode::serialize(&Some((timestamp, sensor, &dce_rpc_csv.as_bytes())))
    }
}

/// The record of an FTP connection, or of one part of it.
///
/// # Login attempts
///
/// `logins` lists attempts in the order in which they began. An attempt begins
/// with `USER`, or with `PASS` while no attempt is open (then its user is empty).
/// It ends with a reply accepting or refusing it, or without a reply, for
/// example when another `USER` arrives first. Writing the last part before a
/// rest or the end of the connection also ends an open attempt without a reply.
///
/// [`FtpLogin::reply_code`] carries the ending reply's code as sent. Codes
/// `100`–`199` and `300`–`399` (such as `331`), and replies to other commands,
/// do not end an attempt. A code `200`–`299` means acceptance; `400` or higher
/// means non-acceptance, whatever the reason. An empty code means no ending
/// reply was seen, so the result is unknown. A login attempt never carries a
/// password; `password` keeps its existing meaning.
///
/// `omitted_logins` counts attempts left out of this part only. Listed attempts
/// keep their order, but missing ones can lie before, between or after them.
/// Unlike other `omitted_` counts, these are not necessarily missing at the end:
/// the producer chooses which attempts to keep and supplies the count; the
/// crate neither computes nor validates it. An empty list with a count of 0
/// means no attempt was seen or the producer does not record them, not that
/// nobody logged in.
///
/// # Text form
///
/// The `logins` and `omitted_logins` columns follow `part` and precede the three
/// `origin` columns (starting with `input_port`). Earlier columns keep their
/// positions and forms. See [`FtpLogin`] for how to read the `logins` column.
///
/// # Parts of a connection
///
/// A connection has one record, with `part` 1, unless the producer writes it in
/// parts. A producer can start a new part while the connection is open, or when
/// a TCP connection goes on after a rest, as described for [`Conn::continued`].
/// The producer applies the rules below; giganto-client neither computes nor
/// validates the values.
///
/// - Each part covers its own span. `start_time` is the time of the first packet
///   in the record, and `duration` the time from the first to the last packet in
///   the record. The packet and byte counts and the lists cover only that span.
/// - Packet and byte counts are never repeated, so they can be added up over the
///   parts. `duration` cannot, because the time between parts is in none of
///   them.
/// - `part` numbers the records written, so the first one written is 1. A
///   producer may write no record for a span with nothing to list. Such a span
///   takes no number, and its packets are in no part.
/// - The addresses, the ports, `proto` and `origin` are repeated in every part.
/// - The last part is not marked.
/// - Every command is in exactly one part, and the parts keep the order of the
///   commands. A command is listed with what was known when its part was written,
///   and its `time` can lie before the `start_time` of the part.
/// - Every login attempt belongs to exactly one part: the one being recorded
///   when it ended. Its `time` can lie before that part's `start_time`.
/// - `user` and `password` are the last ones sent during the part, each empty if
///   none was, so either can be filled alone. A login is therefore not repeated
///   in the parts after it. [`FtpCommand::user`] still names the user of a
///   command, if known.
///
/// Only a record with `part` 1 counts as a connection. A connection that the
/// producer no longer remembers after a rest starts again at 1 and counts again,
/// and so does a UDP flow after a rest.
///
/// A part written while the connection was open has no counterpart in [`Conn`],
/// so a `part` above 1 does not mean that [`Conn::continued`] is `true`.
///
/// ## Finding the part before
///
/// A record with `part` 1 has no part before it. For any other record, take the
/// nearest earlier record, by `start_time`, of the same sensor with the same
/// addresses, ports, `proto` and `origin`:
///
/// - If its `part` is one lower, it is the part before.
/// - If its `part` is lower by more, parts between them are missing.
/// - If its `part` is equal or higher, or there is no such record, the part
///   before is missing.
///
/// When part 1 of a connection is missing, its next part can be mistaken for the
/// continuation of an earlier connection on the same ports.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Ftp {
    pub orig_addr: IpAddr,
    pub orig_port: u16,
    pub resp_addr: IpAddr,
    pub resp_port: u16,
    pub proto: u8,
    /// The time of the first packet in the record, in nanoseconds since the
    /// Unix epoch (UTC).
    pub start_time: i64,
    /// The time from the first to the last packet in the record, in
    /// nanoseconds.
    pub duration: i64,
    pub orig_pkts: u64,
    pub resp_pkts: u64,
    pub orig_l2_bytes: u64,
    pub resp_l2_bytes: u64,
    /// The last user name sent during the part. Empty if none was, even when
    /// `password` is filled.
    ///
    /// A login is not repeated in the parts after it. [`FtpCommand::user`] still
    /// names the user of a command, if known.
    pub user: String,
    /// The last password sent during the part. Empty if none was, even when
    /// `user` is filled.
    ///
    /// A login is not repeated in the parts after it.
    pub password: String,
    pub commands: Vec<FtpCommand>,
    /// The number of this record among the records of its connection, starting
    /// at 1; see [Parts of a connection](#parts-of-a-connection).
    ///
    /// Unknown value: `1`.
    pub part: u32,
    /// The login attempts in the order in which they began; see
    /// [Login attempts](#login-attempts) and [`FtpLogin`].
    ///
    /// Unknown value: empty.
    pub logins: Vec<FtpLogin>,
    /// The number of attempts left out of this part. Missing attempts can lie
    /// anywhere in the list; the producer supplies this count without validation.
    ///
    /// Unknown value: `0`.
    pub omitted_logins: u64,
    /// Where the traffic was captured.
    pub origin: CaptureOrigin,
}

/// An FTP login attempt, with its user name and ending reply code, never a password.
///
/// An attempt begins with `USER`, or with `PASS` while none is open (with an
/// empty user). It ends with a reply accepting or refusing it, or without one,
/// for example when another `USER` arrives first. Writing the last part before
/// a rest or the connection's end also ends an open attempt without a reply.
/// Replies `100`–`199` and `300`–`399`, such as `331`, and replies to other
/// commands do not end it. Codes `200`–`299` mean acceptance; `400` or higher
/// mean non-acceptance, whatever the reason. Without an ending reply, the code
/// is empty and the result unknown. [`Ftp::password`] keeps its existing meaning.
///
/// Each attempt belongs to the part being recorded when it ended; its `time`
/// can precede that part's `start_time`. See [`Ftp`] for the parts and omission
/// rules, including missing attempts anywhere in the list and why an empty list
/// does not mean nobody logged in.
///
/// # Text form
///
/// The `logins` column of [`Ftp`] joins attempts with `,`, each as
/// `(time,user,reply_code)`. An empty list is `-`. `time` has the same form as
/// [`FtpCommand::time`]. An empty string is `-`; tabs and line breaks become spaces.
///
/// In both `user` and `reply_code`, `%` is written as `%25`, `,` as `%2C`, `(`
/// as `%28` and `)` as `%29`, as for [`FtpCommand::user`]. To read a nonempty
/// column, remove the outer parentheses, split on `),(` and each attempt on
/// `,`, then reverse the escaping in one pass, or replace `%25` last. Treat
/// `-` string elements as unknown (empty). The escaping applies only to text;
/// fields and bincode carry the original values.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct FtpLogin {
    /// The time of the command that began the attempt, in nanoseconds since
    /// the Unix epoch (UTC).
    ///
    /// Unknown value: `0`.
    pub time: i64,
    /// The user name sent, whether or not the server accepted it.
    ///
    /// Unknown value: empty.
    pub user: String,
    /// The ending reply's code as sent, such as `230` or `530`.
    ///
    /// Unknown value: empty; the result is then unknown.
    pub reply_code: String,
}

/// An FTP command with its reply and the file it transferred.
///
/// # Text form
///
/// The `commands` column of [`Ftp`] joins its commands with `,`. Each command
/// has 13 elements:
///
/// ```text
/// (command,reply_code,reply_msg,data_passive,data_orig_addr,data_resp_addr,data_resp_port,file,file_size,file_id,time,file_sha256,user)
/// ```
///
/// An empty string is written as `-`, and tabs and line breaks become spaces.
///
/// `reply_msg`, `file` and `user` can contain the characters that delimit the
/// list. In these three elements, `%` is written as `%25`, `,` as `%2C`, `(` as
/// `%28` and `)` as `%29`. To read the column, remove the outer parentheses,
/// split it on `),(` and each command on `,`, and then reverse the escaping in
/// one pass, or replace `%25` last. No other element is escaped.
///
/// The escaping applies to the text form only. The fields and their bincode
/// form carry the original values.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct FtpCommand {
    pub command: String,
    pub reply_code: String,
    pub reply_msg: String,
    pub data_passive: bool,
    pub data_orig_addr: IpAddr,
    pub data_resp_addr: IpAddr,
    pub data_resp_port: u16,
    pub file: String,
    pub file_size: u64,
    pub file_id: String,
    /// The time of the command in nanoseconds, like `Ftp::start_time`.
    ///
    /// Unknown value: `0`.
    pub time: i64,
    /// The SHA-256 of the file the command transferred.
    ///
    /// The hash is 64 lowercase hexadecimal characters. A hash that could be
    /// wrong, for example because part of the file was missed, is left empty.
    ///
    /// Unknown value: empty.
    pub file_sha256: String,
    /// The user logged in when the command was issued.
    ///
    /// Unknown value: empty.
    pub user: String,
}

impl Display for Ftp {
    fn fmt(&self, f: &mut Formatter) -> std::fmt::Result {
        write!(
            f,
            "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
            self.orig_addr,
            self.orig_port,
            self.resp_addr,
            self.resp_port,
            self.proto,
            convert_time_format(self.start_time),
            self.duration,
            self.orig_pkts,
            self.resp_pkts,
            self.orig_l2_bytes,
            self.resp_l2_bytes,
            sanitize_csv_field(&self.user),
            sanitize_csv_field(&self.password),
            vec_to_string_or_default(&self.commands),
            self.part,
            vec_to_string_or_default(&self.logins),
            self.omitted_logins,
            self.origin,
        )
    }
}

/// Formats a string element of the FTP command or login list, percent-encoding the
/// characters that delimit the list and `%` itself.
fn escape_ftp_element(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len());
    for c in sanitize_csv_field(value).chars() {
        match c {
            '%' => escaped.push_str("%25"),
            ',' => escaped.push_str("%2C"),
            '(' => escaped.push_str("%28"),
            ')' => escaped.push_str("%29"),
            _ => escaped.push(c),
        }
    }
    escaped
}

/// Writes the command as one parenthesized item of the `commands` column, in
/// the form described on [`FtpCommand`].
impl Display for FtpCommand {
    fn fmt(&self, f: &mut Formatter) -> std::fmt::Result {
        write!(
            f,
            "({},{},{},{},{},{},{},{},{},{},{},{},{})",
            sanitize_csv_field(&self.command),
            sanitize_csv_field(&self.reply_code),
            escape_ftp_element(&self.reply_msg),
            self.data_passive,
            self.data_orig_addr,
            self.data_resp_addr,
            self.data_resp_port,
            escape_ftp_element(&self.file),
            self.file_size,
            sanitize_csv_field(&self.file_id),
            convert_time_format(self.time),
            sanitize_csv_field(&self.file_sha256),
            escape_ftp_element(&self.user),
        )
    }
}

/// Writes one parenthesized attempt in the form described on [`FtpLogin`].
impl Display for FtpLogin {
    fn fmt(&self, f: &mut Formatter) -> std::fmt::Result {
        write!(
            f,
            "({},{},{})",
            convert_time_format(self.time),
            escape_ftp_element(&self.user),
            escape_ftp_element(&self.reply_code),
        )
    }
}

impl ResponseRangeData for Ftp {
    fn response_data(&self, timestamp: i64, sensor: &str) -> Result<Vec<u8>, bincode::Error> {
        let ftp_csv = format!("{}\t{sensor}\t{self}", convert_time_format(timestamp));

        bincode::serialize(&Some((timestamp, sensor, &ftp_csv.as_bytes())))
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Mqtt {
    pub orig_addr: IpAddr,
    pub orig_port: u16,
    pub resp_addr: IpAddr,
    pub resp_port: u16,
    pub proto: u8,
    /// The time the session started, in nanoseconds since the Unix epoch (UTC).
    pub start_time: i64,
    /// The time from `start_time` to the last packet of the connection, in
    /// nanoseconds.
    pub duration: i64,
    pub orig_pkts: u64,
    pub resp_pkts: u64,
    pub orig_l2_bytes: u64,
    pub resp_l2_bytes: u64,
    pub protocol: String,
    pub version: u8,
    pub client_id: String,
    pub connack_reason: u8,
    pub subscribe: Vec<String>,
    pub suback_reason: Vec<u8>,
    /// The number of entries left out at the end of each of `subscribe` and
    /// `suback_reason`.
    ///
    /// When it is not 0, the lists hold the first entries in their order, and
    /// this is the number of entries that followed them. Both lists end at the
    /// same position, so entries at the same position still belong together.
    ///
    /// 0 means that no entry was left out at the end. It does not mean that the
    /// lists show everything in the traffic: the producer decides what it lists
    /// at all. The producer supplies the count; giganto-client neither computes
    /// nor validates it.
    ///
    /// Unknown value: `0`.
    pub omitted_subscriptions: u64,
    /// Where the traffic was captured.
    pub origin: CaptureOrigin,
}

impl Display for Mqtt {
    fn fmt(&self, f: &mut Formatter) -> std::fmt::Result {
        write!(
            f,
            "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
            self.orig_addr,
            self.orig_port,
            self.resp_addr,
            self.resp_port,
            self.proto,
            convert_time_format(self.start_time),
            self.duration,
            self.orig_pkts,
            self.resp_pkts,
            self.orig_l2_bytes,
            self.resp_l2_bytes,
            sanitize_csv_field(&self.protocol),
            self.version,
            sanitize_csv_field(&self.client_id),
            self.connack_reason,
            vec_to_string_or_default(&self.subscribe),
            vec_to_string_or_default(&self.suback_reason),
            self.omitted_subscriptions,
            self.origin,
        )
    }
}

impl ResponseRangeData for Mqtt {
    fn response_data(&self, timestamp: i64, sensor: &str) -> Result<Vec<u8>, bincode::Error> {
        let mqtt_csv = format!("{}\t{sensor}\t{self}", convert_time_format(timestamp));

        bincode::serialize(&Some((timestamp, sensor, &mqtt_csv.as_bytes())))
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Ldap {
    pub orig_addr: IpAddr,
    pub orig_port: u16,
    pub resp_addr: IpAddr,
    pub resp_port: u16,
    pub proto: u8,
    /// The time the session started, in nanoseconds since the Unix epoch (UTC).
    pub start_time: i64,
    /// The time from `start_time` to the last packet of the connection, in
    /// nanoseconds.
    pub duration: i64,
    pub orig_pkts: u64,
    pub resp_pkts: u64,
    pub orig_l2_bytes: u64,
    pub resp_l2_bytes: u64,
    pub message_id: u32,
    pub version: u8,
    pub opcode: Vec<String>,
    pub result: Vec<String>,
    pub diagnostic_message: Vec<String>,
    pub object: Vec<String>,
    pub argument: Vec<String>,
    /// The time of each operation in nanoseconds, at the same position as in
    /// `opcode`.
    ///
    /// Unknown value: empty.
    pub times: Vec<i64>,
    /// The number of entries left out at the end of each of `opcode`, `result`,
    /// `diagnostic_message`, `object`, `argument` and `times`.
    ///
    /// When it is not 0, the lists hold the first entries in their order, and
    /// this is the number of entries that followed them. The six lists end at
    /// the same position, so entries at the same position still belong
    /// together.
    ///
    /// 0 means that no entry was left out at the end. It does not mean that the
    /// lists show everything in the traffic: the producer decides what it lists
    /// at all. The producer supplies the count; giganto-client neither computes
    /// nor validates it.
    ///
    /// Unknown value: `0`.
    pub omitted_operations: u64,
    /// Where the traffic was captured.
    pub origin: CaptureOrigin,
}

impl Display for Ldap {
    fn fmt(&self, f: &mut Formatter) -> std::fmt::Result {
        let times: Vec<_> = self
            .times
            .iter()
            .map(|&time| convert_time_format(time))
            .collect();
        write!(
            f,
            "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
            self.orig_addr,
            self.orig_port,
            self.resp_addr,
            self.resp_port,
            self.proto,
            convert_time_format(self.start_time),
            self.duration,
            self.orig_pkts,
            self.resp_pkts,
            self.orig_l2_bytes,
            self.resp_l2_bytes,
            self.message_id,
            self.version,
            vec_to_string_or_default(&self.opcode),
            vec_to_string_or_default(&self.result),
            vec_to_string_or_default(&self.diagnostic_message),
            vec_to_string_or_default(&self.object),
            vec_to_string_or_default(&self.argument),
            vec_to_string_or_default(&times),
            self.omitted_operations,
            self.origin,
        )
    }
}

impl ResponseRangeData for Ldap {
    fn response_data(&self, timestamp: i64, sensor: &str) -> Result<Vec<u8>, bincode::Error> {
        let ldap_csv = format!("{}\t{sensor}\t{self}", convert_time_format(timestamp));

        bincode::serialize(&Some((timestamp, sensor, &ldap_csv.as_bytes())))
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Tls {
    pub orig_addr: IpAddr,
    pub orig_port: u16,
    pub resp_addr: IpAddr,
    pub resp_port: u16,
    pub proto: u8,
    /// The time the session started, in nanoseconds since the Unix epoch (UTC).
    pub start_time: i64,
    /// The time from `start_time` to the last packet of the connection, in
    /// nanoseconds.
    pub duration: i64,
    pub orig_pkts: u64,
    pub resp_pkts: u64,
    pub orig_l2_bytes: u64,
    pub resp_l2_bytes: u64,
    pub server_name: String,
    pub alpn_protocol: String,
    pub ja3: String,
    pub version: String,
    pub client_cipher_suites: Vec<u16>,
    pub client_extensions: Vec<u16>,
    pub cipher: u16,
    pub extensions: Vec<u16>,
    pub ja3s: String,
    pub serial: String,
    pub subject_country: String,
    pub subject_org_name: String,
    pub subject_common_name: String,
    pub validity_not_before: i64,
    pub validity_not_after: i64,
    pub subject_alt_name: String,
    pub issuer_country: String,
    pub issuer_org_name: String,
    pub issuer_org_unit_name: String,
    pub issuer_common_name: String,
    pub last_alert: u8,
    /// The JA4 TLS client fingerprint, 36 characters.
    ///
    /// Unknown value: empty, also when no `ClientHello` was seen.
    pub ja4: String,
    /// Where the traffic was captured.
    pub origin: CaptureOrigin,
}

impl Display for Tls {
    fn fmt(&self, f: &mut Formatter) -> std::fmt::Result {
        write!(
            f,
            "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
            self.orig_addr,
            self.orig_port,
            self.resp_addr,
            self.resp_port,
            self.proto,
            convert_time_format(self.start_time),
            self.duration,
            self.orig_pkts,
            self.resp_pkts,
            self.orig_l2_bytes,
            self.resp_l2_bytes,
            sanitize_csv_field(&self.server_name),
            sanitize_csv_field(&self.alpn_protocol),
            sanitize_csv_field(&self.ja3),
            sanitize_csv_field(&self.version),
            vec_to_string_or_default(&self.client_cipher_suites),
            vec_to_string_or_default(&self.client_extensions),
            self.cipher,
            vec_to_string_or_default(&self.extensions),
            sanitize_csv_field(&self.ja3s),
            sanitize_csv_field(&self.serial),
            sanitize_csv_field(&self.subject_country),
            sanitize_csv_field(&self.subject_org_name),
            sanitize_csv_field(&self.subject_common_name),
            convert_time_format(self.validity_not_before),
            convert_time_format(self.validity_not_after),
            sanitize_csv_field(&self.subject_alt_name),
            sanitize_csv_field(&self.issuer_country),
            sanitize_csv_field(&self.issuer_org_name),
            sanitize_csv_field(&self.issuer_org_unit_name),
            sanitize_csv_field(&self.issuer_common_name),
            self.last_alert,
            sanitize_csv_field(&self.ja4),
            self.origin,
        )
    }
}

impl ResponseRangeData for Tls {
    fn response_data(&self, timestamp: i64, sensor: &str) -> Result<Vec<u8>, bincode::Error> {
        let tls_csv = format!("{}\t{sensor}\t{self}", convert_time_format(timestamp));

        bincode::serialize(&Some((timestamp, sensor, &tls_csv.as_bytes())))
    }
}

/// A record of one SMB session setup, tree connect or open file, or of the
/// encrypted traffic of one session.
///
/// The producer supplies the values by the rules below; this crate neither
/// computes nor validates them.
///
/// # When a record is emitted
///
/// For SMB2 and SMB3, there is one record for each session setup result, each
/// tree connect and each open file, not one per read or write.
///
/// - A failed open is emitted at once. An open file can be emitted at close
///   or earlier: after an accepted rename, deletion or shorter length, after
///   existing content was overwritten, after a period without commands, at
///   intervals while commands continue, when the connection's [`Conn`] record
///   ends, and before the sensor forgets the file. The producer chooses when.
/// - Following parts have `continued` set to `true`. A file whose last record
///   was followed only by a close or refused commands is not emitted again.
/// - Encrypted traffic is emitted once per connection and session, when its
///   first encrypted message is seen, with `encrypted` set to `true`.
///
/// `start_time` and `duration` cover the first to the last command the producer
/// reads in the record. Commands it passes over, such as queries, do not
/// extend `duration`.
///
/// # Later parts of an open file
///
/// Later parts repeat `command` and the fields that describe the open
/// (`status`, `path`, `service`, `file_name`, `desired_access`,
/// `create_disposition`, `create_action`, `file_size`, `resource_type`,
/// `create_time`, `access_time`, `write_time`, `change_time`, `create_options`
/// and `file_attributes`) as they were at the open. A field the sensor no
/// longer remembers has its unknown value. A resumed file has the values of
/// the open that resumed it.
///
/// `read_bytes`, `write_bytes`, `min_write_offset`, `set_file_size`,
/// `rename_replaces`, `new_file_name` and `deleted` cover only the part itself.
/// `new_file_name` and `deleted` therefore appear only in the part in which the
/// accepting response arrived.
///
/// # A file whose open is unknown
///
/// When the sensor did not see the open or no longer remembers it, `continued`
/// is `true`, `command` is 5 (open) whatever command was seen first,
/// `file_name`, `path` and `service` are empty, and `status` and
/// `create_action` are `0xffff_ffff`. Such a file is emitted only if data was
/// read or written, or a rename, deletion or change of length was accepted.
/// `file_size`, `resource_type`, `create_options` and `file_attributes` are 0,
/// meaning unknown: the record can also describe a pipe or directory. It is
/// `status` and `create_action`, not a zero `file_size`, that mark an unknown
/// open.
///
/// An open whose request was seen but whose response was not has the same
/// `status` and `create_action`, but `continued` is `false`, `fid` is all 0,
/// and the name and other values are those of the request.
///
/// # Encrypted traffic
///
/// In the record of encrypted traffic, `command` is `0xffff`, `status` and
/// `create_action` are `0xffff_ffff`, `continued` is `false`, and `session_id`,
/// `dialect` and `server_guid` are as seen. `user` and `domain` are filled as in
/// any other record, and `encrypted` is `true`. `fid` and every other field from
/// `dialect` to `server_guid` have their unknown value.
///
/// `path`, `service` and `file_name` are empty, and `file_size`,
/// `resource_type`, `create_time`, `access_time`, `write_time` and
/// `change_time` are 0. In all nine, this means "unknown, hidden by the
/// encryption", not "empty" or "zero". Compression that covers the command
/// header has the same record form, with `encrypted` also `true`.
///
/// Encrypted traffic and SMB1 records have the unknown values in
/// `min_write_offset`, `set_file_size`, `rename_replaces`, `create_options`,
/// `file_attributes` and `server_flags`.
// The wire format carries these independent flags as separate booleans.
#[allow(clippy::struct_excessive_bools)]
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Smb {
    pub orig_addr: IpAddr,
    pub orig_port: u16,
    pub resp_addr: IpAddr,
    pub resp_port: u16,
    pub proto: u8,
    /// The time of the first command in the record, in nanoseconds.
    pub start_time: i64,
    /// The time from the first to the last command in the record, in
    /// nanoseconds. Ends at the last command the producer reads; commands it
    /// passes over, such as queries, do not extend it.
    pub duration: i64,
    pub orig_pkts: u64,
    pub resp_pkts: u64,
    pub orig_l2_bytes: u64,
    pub resp_l2_bytes: u64,
    /// The SMB1 or SMB2 command number; `dialect` tells which.
    ///
    /// Unknown value: `0xffff`, when encryption hides the command.
    pub command: u16,
    /// The path of the share. Empty in the record of an open file when the tree
    /// connect was on another connection.
    ///
    /// Empty when `encrypted` is `true`, meaning unknown; see
    /// [Encrypted traffic](#encrypted-traffic).
    pub path: String,
    /// The type of the share. An SMB2 share type is written as the SMB1 text:
    /// `A:` for a disk, `IPC` for a pipe, `LPT1:` for a printer.
    ///
    /// Empty in the record of an open file when the tree connect was on another
    /// connection.
    ///
    /// Empty when `encrypted` is `true`, meaning unknown; see
    /// [Encrypted traffic](#encrypted-traffic).
    pub service: String,
    /// The name of the file in the open request.
    ///
    /// With `FILE_OPEN_BY_FILE_ID` (`0x2000`) in `create_options`, this is `#`
    /// followed by the bytes supplied instead of the name, in packet order,
    /// in lowercase hexadecimal.
    ///
    /// Empty when `encrypted` is `true`, meaning unknown; see
    /// [Encrypted traffic](#encrypted-traffic).
    pub file_name: String,
    /// The size of the file in bytes, as reported by the open response.
    ///
    /// `0` when the open is unknown or `encrypted` is `true`, meaning unknown;
    /// see [Encrypted traffic](#encrypted-traffic).
    pub file_size: u64,
    /// The type of the opened resource, as reported by the open response: 0
    /// file or directory, 1 byte mode pipe, 2 message mode pipe, 3 printer.
    /// SMB2 and SMB3 open responses do not report it: it follows the share
    /// type, 0 for disk or unknown share, 2 for pipe, 3 for printer.
    /// It is 0, meaning unknown, when the open is unknown.
    ///
    /// `0` when `encrypted` is `true`, meaning unknown; see
    /// [Encrypted traffic](#encrypted-traffic).
    pub resource_type: u16,
    /// The SMB2 file ID, as the 16 bytes in the packet.
    ///
    /// Servers number file IDs independently, so a file ID is not unique
    /// across servers. When a file resumes after a lost connection, only the
    /// first 8 bytes stay the same.
    ///
    /// An SMB1 file ID takes the first 2 bytes, also as in the packet
    /// (little-endian), and the rest are 0.
    ///
    /// Unknown value: all 0, also when the record is not about a file.
    pub fid: [u8; 16],
    /// The time the file was created, as reported by the open response, in
    /// units of 100 nanoseconds since 1601-01-01 00:00 UTC (Windows file time).
    ///
    /// `0` when `encrypted` is `true`, meaning unknown; see
    /// [Encrypted traffic](#encrypted-traffic).
    pub create_time: i64,
    /// The time the file was last accessed, as reported by the open response,
    /// in units of 100 nanoseconds since 1601-01-01 00:00 UTC (Windows file
    /// time).
    ///
    /// `0` when `encrypted` is `true`, meaning unknown; see
    /// [Encrypted traffic](#encrypted-traffic).
    pub access_time: i64,
    /// The time the file was last written, as reported by the open response, in
    /// units of 100 nanoseconds since 1601-01-01 00:00 UTC (Windows file time).
    ///
    /// `0` when `encrypted` is `true`, meaning unknown; see
    /// [Encrypted traffic](#encrypted-traffic).
    pub write_time: i64,
    /// The time the file or its attributes last changed, as reported by the
    /// open response, in units of 100 nanoseconds since 1601-01-01 00:00 UTC
    /// (Windows file time).
    ///
    /// `0` when `encrypted` is `true`, meaning unknown; see
    /// [Encrypted traffic](#encrypted-traffic).
    pub change_time: i64,
    /// The negotiated dialect. `0x0001` for SMB1.
    ///
    /// `0x02ff` when headers show SMB2 or SMB3 but negotiation was not seen or
    /// is no longer remembered. `0` means not even that is known.
    ///
    /// Unknown value: `0`.
    pub dialect: u16,
    /// The NT status of the final response to the command that started the
    /// record (session setup, tree connect or open). An interim
    /// `STATUS_PENDING` is skipped.
    ///
    /// Unknown value: `0xffff_ffff`.
    pub status: u32,
    /// The session ID. The UID in SMB1.
    ///
    /// Servers number sessions independently, so a session ID is not unique
    /// across servers. A file resumed after a lost connection has a new
    /// session ID.
    ///
    /// Unknown value: `0`.
    pub session_id: u64,
    /// The tree connect ID. The TID in SMB1.
    ///
    /// Unknown value: `0`.
    pub tree_id: u32,
    /// The account name seen in the session setup.
    ///
    /// Repeated in every record of a session whose session setup was seen on
    /// the same connection, the record of encrypted traffic included.
    ///
    /// Unknown value: empty.
    pub user: String,
    /// The account domain seen in the session setup. Repeated as `user` is.
    ///
    /// Unknown value: empty.
    pub domain: String,
    /// The access mask requested by the open.
    ///
    /// Unknown value: `0`.
    pub desired_access: u32,
    /// The create disposition requested by the open.
    ///
    /// Unknown value: `0`, which is also a real value (supersede).
    pub create_disposition: u32,
    /// The result reported by the open response: 0 superseded, 1 opened, 2
    /// created, 3 overwritten.
    ///
    /// Unknown value: `0xffff_ffff`.
    pub create_action: u32,
    /// The bytes read from the file during this record, including data received
    /// through a named pipe. Only successful server responses count; refused
    /// requests and requests whose response was not seen do not count.
    ///
    /// Unknown value: `0`.
    pub read_bytes: u64,
    /// The bytes written to the file during this record, including data sent
    /// through a named pipe and data copied or cloned into it inside the
    /// server. Zeroed ranges do not count. Only successful server responses
    /// count; refused requests and requests whose response was not seen do not.
    ///
    /// Unknown value: `0`.
    pub write_bytes: u64,
    /// The last new name, if the server accepted one or more renames during
    /// this record. A hard link requested with replacement of an existing file
    /// is recorded like a rename.
    ///
    /// Unknown value: empty.
    pub new_file_name: String,
    /// Whether the server accepted a request to delete the file during this
    /// record, including delete-on-close at the open.
    ///
    /// Unknown value: `false`.
    pub deleted: bool,
    /// Whether SMB3 encryption or compression covering the command header
    /// hides the content.
    ///
    /// Unknown value: `false`.
    pub encrypted: bool,
    /// Whether this record does not start something new.
    ///
    /// For a file, it is `true` when an earlier record covers the open, when the
    /// server accepted an open that resumes a file after a lost connection, or
    /// when the sensor did not see the open or no longer remembers it.
    ///
    /// For a session setup, `true` means this is not a new successful logon;
    /// `false` does not mean that the logon succeeded. It is `true` when the
    /// setup adds a connection to an existing session, replaces a lost session,
    /// or authenticates a session again. This is taken from its first request:
    /// the binding flag, a non-zero previous session ID, or a session ID that is
    /// already set (authenticating again). The second NTLM request always
    /// carries a session ID, so it does not count. A refused session setup is
    /// an attempt of its own regardless of `continued`, because this value
    /// comes from the request.
    ///
    /// Unknown value: `false`.
    pub continued: bool,
    /// The ID of the lost session that this session setup replaces, as given in
    /// the request. Only in session setup records.
    ///
    /// Unknown value: `0`.
    pub previous_session_id: u64,
    /// The GUID of the server from the negotiate response, as the 16 bytes in
    /// the packet. In every record of the connection.
    ///
    /// It is the same on every connection to the server, but not a permanent
    /// name of it.
    ///
    /// Unknown value: all 0.
    pub server_guid: [u8; 16],
    /// The lowest file offset written by accepted requests in this part.
    ///
    /// Server-side copies, zeroed ranges and cloned blocks count at the offset
    /// they affect. Append requests (offset all bits set) are excluded. The
    /// offset is recorded as seen even when the open is unknown. With a known
    /// open, a value below `file_size` means existing content was overwritten.
    ///
    /// Unknown value: `u64::MAX`.
    pub min_write_offset: u64,
    /// The smallest file length set by accepted requests in this part, by
    /// setting end of file or an allocation size that shortens the file.
    ///
    /// Unknown value: `u64::MAX`.
    pub set_file_size: u64,
    /// Whether the accepted rename in `new_file_name` requested replacement
    /// of an existing file at the new name; it does not say that one existed.
    /// Covers only this part.
    ///
    /// Unknown value: `false`.
    pub rename_replaces: bool,
    /// The create options requested by the open, such as directory, delete on
    /// close, backup intent or open by file ID.
    ///
    /// Unknown value: `0`.
    pub create_options: u32,
    /// The file attributes reported by the open response, such as directory.
    ///
    /// Unknown value: `0`.
    pub file_attributes: u32,
    /// The response's `SessionFlags` in session setup records (guest,
    /// anonymous, encryption required), or `ShareFlags` in tree connect
    /// records. `0` in every other record.
    ///
    /// Unknown value: `0`, which is also a real value.
    pub server_flags: u32,
    /// Where the traffic was captured.
    pub origin: CaptureOrigin,
}

impl Display for Smb {
    fn fmt(&self, f: &mut Formatter) -> std::fmt::Result {
        write!(
            f,
            "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
            self.orig_addr,
            self.orig_port,
            self.resp_addr,
            self.resp_port,
            self.proto,
            convert_time_format(self.start_time),
            self.duration,
            self.orig_pkts,
            self.resp_pkts,
            self.orig_l2_bytes,
            self.resp_l2_bytes,
            self.command,
            sanitize_csv_field(&self.path),
            sanitize_csv_field(&self.service),
            sanitize_csv_field(&self.file_name),
            self.file_size,
            self.resource_type,
            bytes_to_hex(&self.fid),
            // windows file time: since 1601-01-01 00:00 (UTC) in 100ns unit
            self.create_time,
            self.access_time,
            self.write_time,
            self.change_time,
            self.dialect,
            self.status,
            self.session_id,
            self.tree_id,
            sanitize_csv_field(&self.user),
            sanitize_csv_field(&self.domain),
            self.desired_access,
            self.create_disposition,
            self.create_action,
            self.read_bytes,
            self.write_bytes,
            sanitize_csv_field(&self.new_file_name),
            self.deleted,
            self.encrypted,
            self.continued,
            self.previous_session_id,
            bytes_to_hex(&self.server_guid),
            self.min_write_offset,
            self.set_file_size,
            self.rename_replaces,
            self.create_options,
            self.file_attributes,
            self.server_flags,
            self.origin,
        )
    }
}

impl ResponseRangeData for Smb {
    fn response_data(&self, timestamp: i64, sensor: &str) -> Result<Vec<u8>, bincode::Error> {
        let smb_csv = format!("{}\t{sensor}\t{self}", convert_time_format(timestamp));

        bincode::serialize(&Some((timestamp, sensor, &smb_csv.as_bytes())))
    }
}

/// The record of an NFS connection, or of one part of it.
///
/// # Parts of a connection
///
/// A connection has one record, with `part` 1, unless the producer writes it in
/// parts. A producer can start a new part while the connection is open, or when
/// a TCP connection goes on after a rest, as described for [`Conn::continued`].
/// The producer applies the rules below; giganto-client neither computes nor
/// validates the values.
///
/// - Each part covers its own span. `start_time` is the time of the first packet
///   in the record, and `duration` the time from the first to the last packet in
///   the record. The packet and byte counts and the lists cover only that span.
/// - Packet and byte counts are never repeated, so they can be added up over the
///   parts. `duration` cannot, because the time between parts is in none of
///   them.
/// - `part` numbers the records written, so the first one written is 1. A
///   producer may write no record for a span with nothing to list. Such a span
///   takes no number, and its packets are in no part.
/// - The addresses, the ports, `proto` and `origin` are repeated in every part.
/// - The last part is not marked.
/// - A file is at most once in each list of a part. It can be in both lists and
///   in several parts.
///
/// Only a record with `part` 1 counts as a connection. A connection that the
/// producer no longer remembers after a rest starts again at 1 and counts again,
/// and so does a UDP flow after a rest.
///
/// A part written while the connection was open has no counterpart in [`Conn`],
/// so a `part` above 1 does not mean that [`Conn::continued`] is `true`.
///
/// ## Finding the part before
///
/// A record with `part` 1 has no part before it. For any other record, take the
/// nearest earlier record, by `start_time`, of the same sensor with the same
/// addresses, ports, `proto` and `origin`:
///
/// - If its `part` is one lower, it is the part before.
/// - If its `part` is lower by more, parts between them are missing.
/// - If its `part` is equal or higher, or there is no such record, the part
///   before is missing.
///
/// When part 1 of a connection is missing, its next part can be mistaken for the
/// continuation of an earlier connection on the same ports.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Nfs {
    pub orig_addr: IpAddr,
    pub orig_port: u16,
    pub resp_addr: IpAddr,
    pub resp_port: u16,
    pub proto: u8,
    /// The time of the first packet in the record, in nanoseconds since the
    /// Unix epoch (UTC).
    pub start_time: i64,
    /// The time from the first to the last packet in the record, in
    /// nanoseconds.
    pub duration: i64,
    pub orig_pkts: u64,
    pub resp_pkts: u64,
    pub orig_l2_bytes: u64,
    pub resp_l2_bytes: u64,
    pub read_files: Vec<String>,
    pub write_files: Vec<String>,
    /// The number of this record among the records of its connection, starting
    /// at 1; see [Parts of a connection](#parts-of-a-connection).
    ///
    /// Unknown value: `1`.
    pub part: u32,
    /// Where the traffic was captured.
    pub origin: CaptureOrigin,
}

impl Display for Nfs {
    fn fmt(&self, f: &mut Formatter) -> std::fmt::Result {
        write!(
            f,
            "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
            self.orig_addr,
            self.orig_port,
            self.resp_addr,
            self.resp_port,
            self.proto,
            convert_time_format(self.start_time),
            self.duration,
            self.orig_pkts,
            self.resp_pkts,
            self.orig_l2_bytes,
            self.resp_l2_bytes,
            vec_to_string_or_default(&self.read_files),
            vec_to_string_or_default(&self.write_files),
            self.part,
            self.origin,
        )
    }
}

impl ResponseRangeData for Nfs {
    fn response_data(&self, timestamp: i64, sensor: &str) -> Result<Vec<u8>, bincode::Error> {
        let nfs_csv = format!("{}\t{sensor}\t{self}", convert_time_format(timestamp));

        bincode::serialize(&Some((timestamp, sensor, &nfs_csv.as_bytes())))
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Bootp {
    pub orig_addr: IpAddr,
    pub orig_port: u16,
    pub resp_addr: IpAddr,
    pub resp_port: u16,
    pub proto: u8,
    /// The time of the message, in nanoseconds since the Unix epoch (UTC).
    pub start_time: i64,
    /// The duration in nanoseconds. The sensor does not measure it and always
    /// writes `0`.
    pub duration: i64,
    pub orig_pkts: u64,
    pub resp_pkts: u64,
    pub orig_l2_bytes: u64,
    pub resp_l2_bytes: u64,
    pub op: u8,
    pub htype: u8,
    pub hops: u8,
    pub xid: u32,
    pub ciaddr: IpAddr,
    pub yiaddr: IpAddr,
    pub siaddr: IpAddr,
    pub giaddr: IpAddr,
    pub chaddr: Vec<u8>,
    pub sname: String,
    pub file: String,
    /// Where the traffic was captured.
    pub origin: CaptureOrigin,
}

impl Display for Bootp {
    fn fmt(&self, f: &mut Formatter) -> std::fmt::Result {
        write!(
            f,
            "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
            self.orig_addr,
            self.orig_port,
            self.resp_addr,
            self.resp_port,
            self.proto,
            convert_time_format(self.start_time),
            self.duration,
            self.orig_pkts,
            self.resp_pkts,
            self.orig_l2_bytes,
            self.resp_l2_bytes,
            self.op,
            self.htype,
            self.hops,
            self.xid,
            self.ciaddr,
            self.yiaddr,
            self.siaddr,
            self.giaddr,
            vec_to_string_or_default(&self.chaddr),
            sanitize_csv_field(&self.sname),
            sanitize_csv_field(&self.file),
            self.origin,
        )
    }
}

impl ResponseRangeData for Bootp {
    fn response_data(&self, timestamp: i64, sensor: &str) -> Result<Vec<u8>, bincode::Error> {
        let bootp_csv = format!("{}\t{sensor}\t{self}", convert_time_format(timestamp));

        bincode::serialize(&Some((timestamp, sensor, &bootp_csv.as_bytes())))
    }
}

fn display_dhcp_options(options: &[(u8, Vec<u8>)]) -> String {
    use std::fmt::Write;

    if options.is_empty() {
        "-".to_string()
    } else {
        options
            .iter()
            .map(|(tag, value)| {
                let hex =
                    value
                        .iter()
                        .fold(String::with_capacity(value.len() * 2), |mut acc, b| {
                            let _ = write!(acc, "{b:02x}");
                            acc
                        });
                format!("{tag}:{hex}")
            })
            .collect::<Vec<_>>()
            .join(",")
    }
}

fn display_mac(mac: Option<&[u8; 6]>) -> String {
    mac.map_or_else(
        || "-".to_string(),
        |[a, b, c, d, e, g]| format!("{a:02x}:{b:02x}:{c:02x}:{d:02x}:{e:02x}:{g:02x}"),
    )
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Dhcp {
    pub orig_addr: IpAddr,
    pub orig_port: u16,
    pub resp_addr: IpAddr,
    pub resp_port: u16,
    pub proto: u8,
    /// The time of the message, in nanoseconds since the Unix epoch (UTC).
    pub start_time: i64,
    /// The duration in nanoseconds. The sensor does not measure it and always
    /// writes `0`.
    pub duration: i64,
    pub orig_pkts: u64,
    pub resp_pkts: u64,
    pub orig_l2_bytes: u64,
    pub resp_l2_bytes: u64,
    pub msg_type: u8,
    pub ciaddr: IpAddr,
    pub yiaddr: IpAddr,
    pub siaddr: IpAddr,
    pub giaddr: IpAddr,
    pub subnet_mask: IpAddr,
    pub router: Vec<IpAddr>,
    pub domain_name_server: Vec<IpAddr>,
    pub req_ip_addr: IpAddr,
    pub lease_time: u32,
    pub server_id: IpAddr,
    pub param_req_list: Vec<u8>,
    pub message: String,
    pub renewal_time: u32,
    pub rebinding_time: u32,
    pub class_id: Vec<u8>,
    pub client_id_type: u8,
    pub client_id: Vec<u8>,
    pub options: Vec<(u8, Vec<u8>)>,
    /// The BOOTP transaction id (RFC 2131 §2).
    ///
    /// Together with an empty `chaddr`, `0` marks the identification fields
    /// as unknown; a real message with `xid` 0 and `hlen` 0 cannot be told
    /// apart from that.
    ///
    /// Unknown value: `0`.
    pub xid: u32,
    /// The client hardware address: the first `hlen` bytes of the 16-byte
    /// BOOTP `chaddr` field (the same value as `Bootp::chaddr`).
    ///
    /// Unknown value: empty.
    pub chaddr: Vec<u8>,
    /// The source MAC address of the Ethernet frame that carried this
    /// message: the sender on the local segment, which is the server or the
    /// last relay or router rather than necessarily the client.
    ///
    /// Unknown value: `None`, also used when no single frame determines it.
    pub src_mac: Option<[u8; 6]>,
    /// The BOOTP message operation code as carried.
    ///
    /// Unknown value: `0`.
    pub op: u8,
    /// The BOOTP hardware address type as carried.
    ///
    /// Unknown value: `0`.
    pub htype: u8,
    /// The BOOTP relay hop count as carried.
    ///
    /// Unknown value: `0`.
    pub hops: u8,
    /// The BOOTP flags as carried.
    ///
    /// Unknown value: `0`.
    pub flags: u16,
    /// The server host name, in the same form as `Bootp::sname`.
    ///
    /// Unknown value: empty.
    pub sname: String,
    /// The boot file name, in the same form as `Bootp::file`.
    ///
    /// Unknown value: empty.
    pub file: String,
    /// The TTL of the IPv4 packet that carried this message.
    ///
    /// Unknown value: `None`.
    pub ip_ttl: Option<u8>,
    /// The codes of the options in the order received, without 0 (pad) and 255
    /// (end).
    ///
    /// Unknown value: empty.
    pub option_codes: Vec<u8>,
    /// The Maximum DHCP Message Size option (57).
    ///
    /// Unknown value: `None`.
    pub max_msg_size: Option<u16>,
    /// Where the traffic was captured.
    pub origin: CaptureOrigin,
}

impl Display for Dhcp {
    fn fmt(&self, f: &mut Formatter) -> std::fmt::Result {
        write!(
            f,
            "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
            self.orig_addr,
            self.orig_port,
            self.resp_addr,
            self.resp_port,
            self.proto,
            convert_time_format(self.start_time),
            self.duration,
            self.orig_pkts,
            self.resp_pkts,
            self.orig_l2_bytes,
            self.resp_l2_bytes,
            self.msg_type,
            self.ciaddr,
            self.yiaddr,
            self.siaddr,
            self.giaddr,
            self.subnet_mask,
            vec_to_string_or_default(&self.router),
            vec_to_string_or_default(&self.domain_name_server),
            self.req_ip_addr,
            self.lease_time,
            self.server_id,
            vec_to_string_or_default(&self.param_req_list),
            sanitize_csv_field(&self.message),
            self.renewal_time,
            self.rebinding_time,
            vec_to_string_or_default(&self.class_id),
            self.client_id_type,
            vec_to_string_or_default(&self.client_id),
            display_dhcp_options(&self.options),
            self.xid,
            vec_to_string_or_default(&self.chaddr),
            display_mac(self.src_mac.as_ref()),
            self.op,
            self.htype,
            self.hops,
            self.flags,
            sanitize_csv_field(&self.sname),
            sanitize_csv_field(&self.file),
            to_string_or_empty(self.ip_ttl),
            vec_to_string_or_default(&self.option_codes),
            to_string_or_empty(self.max_msg_size),
            self.origin,
        )
    }
}

impl ResponseRangeData for Dhcp {
    fn response_data(&self, timestamp: i64, sensor: &str) -> Result<Vec<u8>, bincode::Error> {
        let dhcp_csv = format!("{}\t{sensor}\t{self}", convert_time_format(timestamp));

        bincode::serialize(&Some((timestamp, sensor, &dhcp_csv.as_bytes())))
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Radius {
    pub orig_addr: IpAddr,
    pub orig_port: u16,
    pub resp_addr: IpAddr,
    pub resp_port: u16,
    pub proto: u8,
    /// The time of the request, or of the response when the request was not
    /// seen, in nanoseconds since the Unix epoch (UTC).
    pub start_time: i64,
    /// The duration in nanoseconds. The sensor does not measure it and always
    /// writes `0`.
    pub duration: i64,
    pub orig_pkts: u64,
    pub resp_pkts: u64,
    pub orig_l2_bytes: u64,
    pub resp_l2_bytes: u64,
    pub id: u8,
    pub code: u8,
    pub resp_code: u8,
    pub auth: String,
    pub resp_auth: String,
    pub user_name: Vec<u8>,
    pub user_passwd: Vec<u8>,
    pub chap_passwd: Vec<u8>,
    pub nas_ip: IpAddr,
    pub nas_port: u32,
    pub state: Vec<u8>,
    pub nas_id: Vec<u8>,
    pub nas_port_type: u32,
    pub message: String,
    /// The Acct-Status-Type attribute (40).
    ///
    /// Unknown value: `0`.
    pub acct_status_type: u32,
    /// The Framed-IP-Address attribute (8) from an Accounting-Request or Access-Accept.
    ///
    /// Unknown value: unspecified address.
    pub framed_ip: IpAddr,
    /// The Calling-Station-Id attribute (31).
    ///
    /// Unknown value: empty bytes.
    pub calling_station_id: Vec<u8>,
    /// The Called-Station-Id attribute (30).
    ///
    /// Unknown value: empty bytes.
    pub called_station_id: Vec<u8>,
    /// The NAS-Port-Id attribute (87).
    ///
    /// Unknown value: empty bytes.
    pub nas_port_id: Vec<u8>,
    /// The Acct-Session-Id attribute (44).
    ///
    /// Unknown value: empty bytes.
    pub acct_session_id: Vec<u8>,
    /// The Acct-Session-Time attribute (46).
    ///
    /// Unknown value: `None`.
    pub acct_session_time: Option<u32>,
    /// The Acct-Terminate-Cause attribute (49).
    ///
    /// Unknown value: `None`.
    pub acct_terminate_cause: Option<u32>,
    /// The Framed-IPv6-Address attributes (168).
    ///
    /// Unknown value: empty.
    pub framed_ipv6_addrs: Vec<Ipv6Addr>,
    /// The Framed-IPv6-Prefix attributes (97), as prefix and length.
    ///
    /// Unknown value: empty.
    pub framed_ipv6_prefixes: Vec<(Ipv6Addr, u8)>,
    /// The Framed-Interface-Id attribute (96).
    ///
    /// Unknown value: `None`.
    pub framed_interface_id: Option<[u8; 8]>,
    /// Where the traffic was captured.
    pub origin: CaptureOrigin,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Icmp {
    pub orig_addr: IpAddr,
    pub resp_addr: IpAddr,
    pub proto: u8,
    /// The start time of the traffic in the record, in nanoseconds since the
    /// Unix epoch (UTC).
    pub start_time: i64,
    /// The duration of the traffic in the record, in nanoseconds.
    pub duration: i64,
    pub orig_pkts: u64,
    pub resp_pkts: u64,
    pub orig_l2_bytes: u64,
    pub resp_l2_bytes: u64,
    pub icmp_type: u8,
    pub icmp_code: u8,
    pub id: u16,
    pub seq_num: u16,
    pub data_len: u16,
    pub payload: Vec<u8>,
    /// Where the traffic was captured.
    pub origin: CaptureOrigin,
}

impl Display for Radius {
    fn fmt(&self, f: &mut Formatter) -> std::fmt::Result {
        let framed_ipv6_prefixes: Vec<_> = self
            .framed_ipv6_prefixes
            .iter()
            .map(|(prefix, length)| format!("{prefix}/{length}"))
            .collect();
        write!(
            f,
            "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
            self.orig_addr,
            self.orig_port,
            self.resp_addr,
            self.resp_port,
            self.proto,
            convert_time_format(self.start_time),
            self.duration,
            self.orig_pkts,
            self.resp_pkts,
            self.orig_l2_bytes,
            self.resp_l2_bytes,
            self.id,
            self.code,
            self.resp_code,
            sanitize_csv_field(&self.auth),
            sanitize_csv_field(&self.resp_auth),
            vec_to_string_or_default(&self.user_name),
            vec_to_string_or_default(&self.user_passwd),
            vec_to_string_or_default(&self.chap_passwd),
            self.nas_ip,
            self.nas_port,
            vec_to_string_or_default(&self.state),
            vec_to_string_or_default(&self.nas_id),
            self.nas_port_type,
            sanitize_csv_field(&self.message),
            self.acct_status_type,
            self.framed_ip,
            vec_to_string_or_default(&self.calling_station_id),
            vec_to_string_or_default(&self.called_station_id),
            vec_to_string_or_default(&self.nas_port_id),
            vec_to_string_or_default(&self.acct_session_id),
            to_string_or_empty(self.acct_session_time),
            to_string_or_empty(self.acct_terminate_cause),
            vec_to_string_or_default(&self.framed_ipv6_addrs),
            vec_to_string_or_default(&framed_ipv6_prefixes),
            to_string_or_empty(self.framed_interface_id.map(|id| bytes_to_hex(&id))),
            self.origin,
        )
    }
}

impl ResponseRangeData for Radius {
    fn response_data(&self, timestamp: i64, sensor: &str) -> Result<Vec<u8>, bincode::Error> {
        let radius_csv = format!("{}\t{sensor}\t{self}", convert_time_format(timestamp));

        bincode::serialize(&Some((timestamp, sensor, &radius_csv.as_bytes())))
    }
}

impl Display for Icmp {
    fn fmt(&self, f: &mut Formatter) -> std::fmt::Result {
        write!(
            f,
            "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
            self.orig_addr,
            self.resp_addr,
            self.proto,
            convert_time_format(self.start_time),
            self.duration,
            self.orig_pkts,
            self.resp_pkts,
            self.orig_l2_bytes,
            self.resp_l2_bytes,
            self.icmp_type,
            self.icmp_code,
            self.id,
            self.seq_num,
            self.data_len,
            format_args!("{:x?}", self.payload),
            self.origin,
        )
    }
}

impl ResponseRangeData for Icmp {
    fn response_data(&self, timestamp: i64, sensor: &str) -> Result<Vec<u8>, bincode::Error> {
        let icmp_csv = format!("{}\t{sensor}\t{self}", convert_time_format(timestamp));

        bincode::serialize(&Some((timestamp, sensor, &icmp_csv.as_bytes())))
    }
}

/// A raw record for one ARP frame.
///
/// IP fields use `IpAddr` even though the intended producer supplies IPv4.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Arp {
    /// Frame receipt time in nanoseconds, equal to the storage-key timestamp.
    pub start_time: i64,
    /// ARP operation: 1 for request, 2 for reply; other values are preserved.
    pub op: u16,
    /// Sender hardware address (SHA).
    pub sender_mac: [u8; 6],
    /// Sender protocol address (SPA).
    pub sender_ip: IpAddr,
    /// Target hardware address (THA).
    pub target_mac: [u8; 6],
    /// Target protocol address (TPA).
    pub target_ip: IpAddr,
    /// Enclosing Ethernet source MAC (inner source for DCE), or `None` without Ethernet.
    pub eth_src_mac: Option<[u8; 6]>,
    /// Enclosing Ethernet destination MAC (inner destination for DCE), or `None` without Ethernet.
    pub eth_dst_mac: Option<[u8; 6]>,
    /// Producer-supplied flag indicating whether the sender and target IPs are equal.
    ///
    /// Stored as supplied, without computation or validation by this crate.
    pub gratuitous: bool,
    /// Where the traffic was captured.
    pub origin: CaptureOrigin,
}

impl Display for Arp {
    fn fmt(&self, f: &mut Formatter) -> std::fmt::Result {
        write!(
            f,
            "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
            convert_time_format(self.start_time),
            self.op,
            display_mac(Some(&self.sender_mac)),
            self.sender_ip,
            display_mac(Some(&self.target_mac)),
            self.target_ip,
            display_mac(self.eth_src_mac.as_ref()),
            display_mac(self.eth_dst_mac.as_ref()),
            self.gratuitous,
            self.origin,
        )
    }
}

impl ResponseRangeData for Arp {
    fn response_data(&self, timestamp: i64, sensor: &str) -> Result<Vec<u8>, bincode::Error> {
        let arp_csv = format!("{}\t{sensor}\t{self}", convert_time_format(timestamp));

        bincode::serialize(&Some((timestamp, sensor, &arp_csv.as_bytes())))
    }
}

/// A raw record for one IPv6 neighbor discovery packet, which is what [`Arp`] is
/// for IPv4.
///
/// `None`, an empty list, or 0 in `flags` means that the packet does not carry
/// the value or that the value does not apply to its type. The other fields are
/// always known.
///
/// The producer supplies the values; this crate neither computes nor validates
/// them.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Ndp {
    /// The packet sender address.
    pub orig_addr: IpAddr,
    /// The packet receiver address, preserving multicast destinations.
    pub resp_addr: IpAddr,
    /// The packet time in nanoseconds, equal to the storage-key timestamp.
    pub start_time: i64,
    /// The Ethernet source MAC, or `None` without an Ethernet header.
    pub eth_src_mac: Option<[u8; 6]>,
    /// The Ethernet destination MAC, or `None` without an Ethernet header.
    pub eth_dst_mac: Option<[u8; 6]>,
    /// The `ICMPv6` type: 133 router solicitation (RS), 134 router advertisement
    /// (RA), 135 neighbor solicitation (NS), 136 neighbor advertisement (NA),
    /// 137 redirect.
    pub icmp_type: u8,
    /// The `ICMPv6` code.
    pub icmp_code: u8,
    /// The hop limit of the IPv6 header. Any value but 255 means the packet was
    /// forged from outside the link.
    pub hop_limit: u8,
    /// The target address of an NS, NA or redirect, or `None` for other types.
    pub target_addr: Option<Ipv6Addr>,
    /// The address in the source or target link-layer address option, or `None`
    /// when absent.
    pub link_addr: Option<[u8; 6]>,
    /// The flags byte as in the packet: R, S and O of an NA, M and O of an RA.
    /// 0 for other types.
    pub flags: u8,
    /// The router lifetime of an RA in seconds, or `None` for other types.
    pub router_lifetime: Option<u16>,
    /// The prefix information options of an RA, empty when there are none.
    pub prefixes: Vec<NdpPrefix>,
    /// The recursive DNS servers (RDNSS) of an RA, empty when there are none.
    pub dns_servers: Vec<Ipv6Addr>,
    /// The MTU option of an RA, or `None` when absent.
    pub mtu: Option<u32>,
    /// Where the traffic was captured.
    pub origin: CaptureOrigin,
}

/// A prefix information option of a router advertisement.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct NdpPrefix {
    /// The IPv6 prefix.
    pub prefix: Ipv6Addr,
    /// The prefix length in bits.
    pub length: u8,
    /// The flags byte as in the packet.
    pub flags: u8,
    /// The valid lifetime in seconds.
    pub valid_lifetime: u32,
    /// The preferred lifetime in seconds.
    pub preferred_lifetime: u32,
}

impl Display for Ndp {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
            self.orig_addr,
            self.resp_addr,
            convert_time_format(self.start_time),
            display_mac(self.eth_src_mac.as_ref()),
            display_mac(self.eth_dst_mac.as_ref()),
            self.icmp_type,
            self.icmp_code,
            self.hop_limit,
            to_string_or_empty(self.target_addr),
            display_mac(self.link_addr.as_ref()),
            self.flags,
            to_string_or_empty(self.router_lifetime),
            display_json_list(&self.prefixes)?,
            vec_to_string_or_default(&self.dns_servers),
            to_string_or_empty(self.mtu),
            self.origin,
        )
    }
}

impl ResponseRangeData for Ndp {
    fn response_data(&self, timestamp: i64, sensor: &str) -> Result<Vec<u8>, bincode::Error> {
        let ndp_csv = format!("{}\t{sensor}\t{self}", convert_time_format(timestamp));

        bincode::serialize(&Some((timestamp, sensor, &ndp_csv.as_bytes())))
    }
}

/// A fingerprint of the first packet of a TCP flow when it is SYN without ACK.
///
/// SYN retransmissions and flows first seen mid-stream produce no record.
/// The flow's connection record has the same `start_time`, allowing a join by
/// sensor, 5-tuple and `start_time`.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct TcpSyn {
    /// The packet sender address.
    pub orig_addr: IpAddr,
    /// The packet sender port.
    pub orig_port: u16,
    /// The packet receiver address, preserving multicast and broadcast destinations.
    pub resp_addr: IpAddr,
    /// The packet receiver port.
    pub resp_port: u16,
    /// The packet time in nanoseconds, equal to the storage-key timestamp.
    pub start_time: i64,
    /// The Ethernet source MAC, or `None` without an Ethernet header.
    pub eth_src_mac: Option<[u8; 6]>,
    /// The Ethernet destination MAC, or `None` without an Ethernet header.
    pub eth_dst_mac: Option<[u8; 6]>,
    /// The IPv4 TTL or IPv6 hop limit.
    pub ip_ttl: u8,
    /// The IPv4 Don't Fragment bit; false for IPv6.
    pub df: bool,
    /// The SYN flag byte as carried, including ECE and CWR.
    pub tcp_flags: u8,
    /// The advertised TCP window.
    pub window: u16,
    /// The window scale, or `None` when absent.
    pub window_scale: Option<u8>,
    /// The maximum segment size, or `None` when absent.
    pub mss: Option<u16>,
    /// TCP option kind numbers in order of appearance, including NOP and EOL.
    pub options: Vec<u8>,
    /// Where the traffic was captured.
    pub origin: CaptureOrigin,
}

/// A single mDNS message, including unsolicited announcements.
///
/// The EDNS OPT pseudo-record is carried in `edns`, never in `additionals`.
/// The shared DNS `qclass` and `class` retain the mDNS QU and cache-flush
/// bits (`0x8000`).
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Mdns {
    /// The packet sender address.
    pub orig_addr: IpAddr,
    /// The packet sender port.
    pub orig_port: u16,
    /// The packet receiver address, preserving multicast and broadcast destinations.
    pub resp_addr: IpAddr,
    /// The packet receiver port.
    pub resp_port: u16,
    /// The packet time in nanoseconds, equal to the storage-key timestamp.
    pub start_time: i64,
    /// The Ethernet source MAC, or `None` without an Ethernet header.
    pub eth_src_mac: Option<[u8; 6]>,
    /// The transaction identifier.
    pub trans_id: u16,
    /// The header flags word as carried (QR, opcode, AA/C, TC, T, rcode, etc.).
    pub flags: u16,
    /// The questions, with raw QCLASS including the mDNS QU bit (`0x8000`).
    pub questions: Vec<DnsQuestion>,
    /// The answers, retaining raw CLASS including the cache-flush bit (`0x8000`).
    pub answers: Vec<DnsResourceRecord>,
    /// The authority records, retaining raw CLASS including the cache-flush bit (`0x8000`).
    pub authorities: Vec<DnsResourceRecord>,
    /// The additional records, excluding OPT and retaining the CLASS cache-flush bit
    /// (`0x8000`).
    pub additionals: Vec<DnsResourceRecord>,
    /// The EDNS OPT pseudo-record, never duplicated in `additionals`.
    pub edns: Option<DnsEdns>,
    /// Where the traffic was captured.
    pub origin: CaptureOrigin,
}

/// A single LLMNR message, including unsolicited announcements.
///
/// The EDNS OPT pseudo-record is carried in `edns`, never in `additionals`.
/// The 16 bits of the shared DNS `qclass` and `class` are kept as they are in
/// the packet.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Llmnr {
    /// The packet sender address.
    pub orig_addr: IpAddr,
    /// The packet sender port.
    pub orig_port: u16,
    /// The packet receiver address, preserving multicast and broadcast destinations.
    pub resp_addr: IpAddr,
    /// The packet receiver port.
    pub resp_port: u16,
    /// The packet time in nanoseconds, equal to the storage-key timestamp.
    pub start_time: i64,
    /// The Ethernet source MAC, or `None` without an Ethernet header.
    pub eth_src_mac: Option<[u8; 6]>,
    /// The transaction identifier.
    pub trans_id: u16,
    /// The header flags word as carried (QR, opcode, AA/C, TC, T, rcode, etc.).
    pub flags: u16,
    /// The questions, with the 16 bits of QCLASS as in the packet.
    pub questions: Vec<DnsQuestion>,
    /// The answers, with the 16 bits of CLASS as in the packet.
    pub answers: Vec<DnsResourceRecord>,
    /// The authority records, with the 16 bits of CLASS as in the packet.
    pub authorities: Vec<DnsResourceRecord>,
    /// The additional records, excluding OPT, with the 16 bits of CLASS as in the
    /// packet.
    pub additionals: Vec<DnsResourceRecord>,
    /// The EDNS OPT pseudo-record, never duplicated in `additionals`.
    pub edns: Option<DnsEdns>,
    /// Where the traffic was captured.
    pub origin: CaptureOrigin,
}

/// A single `NetBIOS` Name Service message.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Nbns {
    /// The packet sender address.
    pub orig_addr: IpAddr,
    /// The packet sender port.
    pub orig_port: u16,
    /// The packet receiver address, preserving multicast and broadcast destinations.
    pub resp_addr: IpAddr,
    /// The packet receiver port.
    pub resp_port: u16,
    /// The packet time in nanoseconds, equal to the storage-key timestamp.
    pub start_time: i64,
    /// The Ethernet source MAC, or `None` without an Ethernet header.
    pub eth_src_mac: Option<[u8; 6]>,
    /// The transaction identifier.
    pub trans_id: u16,
    /// The raw header word holding opcode, `NM_FLAGS` (including B) and rcode.
    pub flags: u16,
    /// The questions in message order.
    pub questions: Vec<NbnsQuestion>,
    /// The answer records in message order.
    pub answers: Vec<NbnsResourceRecord>,
    /// The authority records in message order.
    pub authorities: Vec<NbnsResourceRecord>,
    /// The additional records in message order.
    pub additionals: Vec<NbnsResourceRecord>,
    /// Where the traffic was captured.
    pub origin: CaptureOrigin,
}

/// A `NetBIOS` Name Service question.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct NbnsQuestion {
    /// The first-level-decoded 15-byte name, with trailing spaces removed.
    /// If the first label is not 32 bytes long or contains a byte outside
    /// `A`–`P`, this holds that label as lossy UTF-8 and `suffix` is 0.
    pub name: String,
    /// The decoded 16th byte. If the first label is not 32 bytes long or
    /// contains a byte outside `A`–`P`, this is 0 and `name` holds the
    /// label's raw bytes decoded as lossy UTF-8.
    pub suffix: u8,
    /// The `NetBIOS` scope identifier.
    pub scope: String,
    /// The raw question type.
    pub qtype: u16,
    /// The raw question class.
    pub qclass: u16,
}

/// A `NetBIOS` Name Service resource record.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct NbnsResourceRecord {
    /// The first-level-decoded 15-byte name, with trailing spaces removed.
    /// If the first label is not 32 bytes long or contains a byte outside
    /// `A`–`P`, this holds that label as lossy UTF-8 and `suffix` is 0.
    pub name: String,
    /// The decoded 16th byte. If the first label is not 32 bytes long or
    /// contains a byte outside `A`–`P`, this is 0 and `name` holds the
    /// label's raw bytes decoded as lossy UTF-8.
    pub suffix: u8,
    /// The `NetBIOS` scope identifier.
    pub scope: String,
    /// The raw resource record type.
    pub rtype: u16,
    /// The raw resource record class.
    pub class: u16,
    /// The time to live in seconds.
    pub ttl: u32,
    /// The resource record data.
    pub data: NbnsRecordData,
}

/// `NetBIOS` Name Service resource record data.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum NbnsRecordData {
    /// NB address entries.
    Nb(Vec<NbAddress>),
    /// Node status names, MAC and remaining raw statistics.
    Nbstat {
        /// The node's registered names.
        names: Vec<NbstatName>,
        /// The node's MAC address.
        unit_id: [u8; 6],
        /// The remaining statistics as carried.
        statistics: Vec<u8>,
    },
    /// Raw RDATA when not parsed or parsing failed; undecodable NBNS owner
    /// names instead use lossy UTF-8 and suffix 0 as documented on `NbnsQuestion`.
    Raw(Vec<u8>),
}

/// A `NetBIOS` address entry.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct NbAddress {
    /// The address flags word as carried.
    pub flags: u16,
    /// The IPv4 address.
    pub addr: Ipv4Addr,
}

/// A registered name in a `NetBIOS` node status response.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct NbstatName {
    /// The 15-byte registered name with trailing spaces removed.
    pub name: String,
    /// The 16th byte of the registered name.
    pub suffix: u8,
    /// The name flags word as carried.
    pub flags: u16,
}

/// A single SSDP message with no headers extracted into separate fields.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Ssdp {
    /// The packet sender address.
    pub orig_addr: IpAddr,
    /// The packet sender port.
    pub orig_port: u16,
    /// The packet receiver address, preserving multicast and broadcast destinations.
    pub resp_addr: IpAddr,
    /// The packet receiver port.
    pub resp_port: u16,
    /// The packet time in nanoseconds, equal to the storage-key timestamp.
    pub start_time: i64,
    /// The Ethernet source MAC, or `None` without an Ethernet header.
    pub eth_src_mac: Option<[u8; 6]>,
    /// The first line as carried: NOTIFY, M-SEARCH or the HTTP/1.1 response line.
    pub start_line: String,
    /// All headers in order of appearance, with name case as carried.
    pub headers: Vec<SsdpHeader>,
    /// Where the traffic was captured.
    pub origin: CaptureOrigin,
}

/// An SSDP header with its original name case.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct SsdpHeader {
    /// The header name as carried.
    pub name: String,
    /// The header value as carried.
    pub value: String,
}

/// A single `DHCPv6` message, including all relay layers.
///
/// Relay-Forward and Relay-Reply form one record with the relay layers in
/// `relays` and the innermost message in the remaining fields.
/// Each scope (message, `IA_NA`, IAADDR, `IA_PD`, IAPREFIX) holds its own Status
/// Code in `status` and other options in `options`; nothing moves up a scope.
/// When a scope has multiple Status Codes, the first is in `status` and the
/// rest remain raw in that scope's `options`.
/// An `IA_NA`, `IA_PD`, IAADDR or IAPREFIX shorter than its fixed part stays
/// whole and raw in the enclosing scope's `options`.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Dhcpv6 {
    /// The packet sender address.
    pub orig_addr: IpAddr,
    /// The packet sender port.
    pub orig_port: u16,
    /// The packet receiver address, preserving multicast and broadcast destinations.
    pub resp_addr: IpAddr,
    /// The packet receiver port.
    pub resp_port: u16,
    /// The packet time in nanoseconds, equal to the storage-key timestamp.
    pub start_time: i64,
    /// The Ethernet source MAC, or `None` without an Ethernet header.
    pub eth_src_mac: Option<[u8; 6]>,
    /// The relay layers, outermost first; the remaining fields describe the innermost message.
    pub relays: Vec<Dhcpv6Relay>,
    /// The innermost message type.
    pub msg_type: u8,
    /// The innermost message transaction identifier (24 bits).
    pub transaction_id: u32,
    /// The option 1 value as carried, empty when absent.
    pub client_duid: Vec<u8>,
    /// The option 2 value as carried, empty when absent.
    pub server_duid: Vec<u8>,
    /// The message-level `IA_NA` options (3); options shorter than the fixed part stay raw in
    /// `options`.
    pub ia_na: Vec<Dhcpv6Ia>,
    /// The message-level `IA_PD` options (25); options shorter than the fixed part stay raw in
    /// `options`.
    pub ia_pd: Vec<Dhcpv6IaPd>,
    /// The first message-level Status Code (13), never one from a nested scope.
    pub status: Option<Dhcpv6Status>,
    /// Other message-level options in order, including extra Status Codes and whole truncated
    /// IAs; nested options stay in their own scope.
    pub options: Vec<Dhcpv6Option>,
    /// Where the traffic was captured.
    pub origin: CaptureOrigin,
}

/// A `DHCPv6` relay layer.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Dhcpv6Relay {
    /// The relay message type.
    pub msg_type: u8,
    /// The relay hop count.
    pub hop_count: u8,
    /// The relay link address.
    pub link_addr: Ipv6Addr,
    /// The relay peer address.
    pub peer_addr: Ipv6Addr,
    /// This relay message's options in order, excluding the relayed message.
    pub options: Vec<Dhcpv6Option>,
}

/// A `DHCPv6` `IA_NA` option (3) with its own status and options.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Dhcpv6Ia {
    /// The identity association identifier.
    pub iaid: u32,
    /// The renewal time in seconds.
    pub t1: u32,
    /// The rebinding time in seconds.
    pub t2: u32,
    /// IAADDR options (5); any shorter than their fixed part stay whole and raw in this scope's
    /// `options`.
    pub addresses: Vec<Dhcpv6Address>,
    /// The first Status Code in this scope; extra Status Codes stay raw in this scope's
    /// `options`, and nothing moves up a scope.
    pub status: Option<Dhcpv6Status>,
    /// Other options in this scope in order, including extra Status Codes; nothing moves up to
    /// an enclosing scope.
    pub options: Vec<Dhcpv6Option>,
}

/// A `DHCPv6` IAADDR option (5) with its own status and options.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Dhcpv6Address {
    /// The assigned IPv6 address.
    pub addr: Ipv6Addr,
    /// The preferred lifetime in seconds.
    pub preferred_lifetime: u32,
    /// The valid lifetime in seconds.
    pub valid_lifetime: u32,
    /// The first Status Code in this scope; extra Status Codes stay raw in this scope's
    /// `options`, and nothing moves up a scope.
    pub status: Option<Dhcpv6Status>,
    /// Other options in this scope in order, including extra Status Codes; nothing moves up to
    /// an enclosing scope.
    pub options: Vec<Dhcpv6Option>,
}

/// A `DHCPv6` `IA_PD` option (25) with its own status and options.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Dhcpv6IaPd {
    /// The identity association identifier.
    pub iaid: u32,
    /// The renewal time in seconds.
    pub t1: u32,
    /// The rebinding time in seconds.
    pub t2: u32,
    /// IAPREFIX options (26); any shorter than their fixed part stay whole and raw in this
    /// scope's `options`.
    pub prefixes: Vec<Dhcpv6Prefix>,
    /// The first Status Code in this scope; extra Status Codes stay raw in this scope's
    /// `options`, and nothing moves up a scope.
    pub status: Option<Dhcpv6Status>,
    /// Other options in this scope in order, including extra Status Codes; nothing moves up to
    /// an enclosing scope.
    pub options: Vec<Dhcpv6Option>,
}

/// A `DHCPv6` IAPREFIX option (26) with its own status and options.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Dhcpv6Prefix {
    /// The delegated IPv6 prefix.
    pub prefix: Ipv6Addr,
    /// The prefix length in bits.
    pub prefix_len: u8,
    /// The preferred lifetime in seconds.
    pub preferred_lifetime: u32,
    /// The valid lifetime in seconds.
    pub valid_lifetime: u32,
    /// The first Status Code in this scope; extra Status Codes stay raw in this scope's
    /// `options`, and nothing moves up a scope.
    pub status: Option<Dhcpv6Status>,
    /// Other options in this scope in order, including extra Status Codes; nothing moves up to
    /// an enclosing scope.
    pub options: Vec<Dhcpv6Option>,
}

/// A `DHCPv6` Status Code option (13).
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Dhcpv6Status {
    /// The status code.
    pub code: u16,
    /// The status message decoded as lossy UTF-8.
    pub message: String,
}

/// A `DHCPv6` option retained as carried.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Dhcpv6Option {
    /// The option code.
    pub code: u16,
    /// The raw option value.
    pub data: Vec<u8>,
}

fn display_json_option<T: Serialize>(value: Option<&T>) -> Result<String, std::fmt::Error> {
    match value {
        Some(value) => serde_json::to_string(value).map_err(|_| std::fmt::Error),
        None => Ok("-".to_string()),
    }
}

impl Display for TcpSyn {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
            self.orig_addr,
            self.orig_port,
            self.resp_addr,
            self.resp_port,
            convert_time_format(self.start_time),
            display_mac(self.eth_src_mac.as_ref()),
            display_mac(self.eth_dst_mac.as_ref()),
            self.ip_ttl,
            self.df,
            self.tcp_flags,
            self.window,
            self.window_scale
                .map_or_else(|| "-".to_string(), |value| value.to_string()),
            self.mss
                .map_or_else(|| "-".to_string(), |value| value.to_string()),
            display_json_list(&self.options)?,
            self.origin,
        )
    }
}

impl ResponseRangeData for TcpSyn {
    fn response_data(&self, timestamp: i64, sensor: &str) -> Result<Vec<u8>, bincode::Error> {
        let row = format!("{}\t{sensor}\t{self}", convert_time_format(timestamp));
        bincode::serialize(&Some((timestamp, sensor, row.as_bytes())))
    }
}

impl Display for Mdns {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
            self.orig_addr,
            self.orig_port,
            self.resp_addr,
            self.resp_port,
            convert_time_format(self.start_time),
            display_mac(self.eth_src_mac.as_ref()),
            self.trans_id,
            self.flags,
            display_json_list(&self.questions)?,
            display_json_list(&self.answers)?,
            display_json_list(&self.authorities)?,
            display_json_list(&self.additionals)?,
            display_json_option(self.edns.as_ref())?,
            self.origin,
        )
    }
}

impl ResponseRangeData for Mdns {
    fn response_data(&self, timestamp: i64, sensor: &str) -> Result<Vec<u8>, bincode::Error> {
        let row = format!("{}\t{sensor}\t{self}", convert_time_format(timestamp));
        bincode::serialize(&Some((timestamp, sensor, row.as_bytes())))
    }
}

impl Display for Llmnr {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
            self.orig_addr,
            self.orig_port,
            self.resp_addr,
            self.resp_port,
            convert_time_format(self.start_time),
            display_mac(self.eth_src_mac.as_ref()),
            self.trans_id,
            self.flags,
            display_json_list(&self.questions)?,
            display_json_list(&self.answers)?,
            display_json_list(&self.authorities)?,
            display_json_list(&self.additionals)?,
            display_json_option(self.edns.as_ref())?,
            self.origin,
        )
    }
}

impl ResponseRangeData for Llmnr {
    fn response_data(&self, timestamp: i64, sensor: &str) -> Result<Vec<u8>, bincode::Error> {
        let row = format!("{}\t{sensor}\t{self}", convert_time_format(timestamp));
        bincode::serialize(&Some((timestamp, sensor, row.as_bytes())))
    }
}

impl Display for Nbns {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
            self.orig_addr,
            self.orig_port,
            self.resp_addr,
            self.resp_port,
            convert_time_format(self.start_time),
            display_mac(self.eth_src_mac.as_ref()),
            self.trans_id,
            self.flags,
            display_json_list(&self.questions)?,
            display_json_list(&self.answers)?,
            display_json_list(&self.authorities)?,
            display_json_list(&self.additionals)?,
            self.origin,
        )
    }
}

impl ResponseRangeData for Nbns {
    fn response_data(&self, timestamp: i64, sensor: &str) -> Result<Vec<u8>, bincode::Error> {
        let row = format!("{}\t{sensor}\t{self}", convert_time_format(timestamp));
        bincode::serialize(&Some((timestamp, sensor, row.as_bytes())))
    }
}

impl Display for Ssdp {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
            self.orig_addr,
            self.orig_port,
            self.resp_addr,
            self.resp_port,
            convert_time_format(self.start_time),
            display_mac(self.eth_src_mac.as_ref()),
            sanitize_csv_field(&self.start_line),
            display_json_list(&self.headers)?,
            self.origin,
        )
    }
}

impl ResponseRangeData for Ssdp {
    fn response_data(&self, timestamp: i64, sensor: &str) -> Result<Vec<u8>, bincode::Error> {
        let row = format!("{}\t{sensor}\t{self}", convert_time_format(timestamp));
        bincode::serialize(&Some((timestamp, sensor, row.as_bytes())))
    }
}

impl Display for Dhcpv6 {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
            self.orig_addr,
            self.orig_port,
            self.resp_addr,
            self.resp_port,
            convert_time_format(self.start_time),
            display_mac(self.eth_src_mac.as_ref()),
            display_json_list(&self.relays)?,
            self.msg_type,
            self.transaction_id,
            bytes_to_hex_or_default(&self.client_duid),
            bytes_to_hex_or_default(&self.server_duid),
            display_json_list(&self.ia_na)?,
            display_json_list(&self.ia_pd)?,
            display_json_option(self.status.as_ref())?,
            display_json_list(&self.options)?,
            self.origin,
        )
    }
}

impl ResponseRangeData for Dhcpv6 {
    fn response_data(&self, timestamp: i64, sensor: &str) -> Result<Vec<u8>, bincode::Error> {
        let row = format!("{}\t{sensor}\t{self}", convert_time_format(timestamp));
        bincode::serialize(&Some((timestamp, sensor, row.as_bytes())))
    }
}

#[cfg(test)]
mod discovery_tests;

#[cfg(test)]
mod tests {
    use std::fmt::Display;

    use super::*;

    const JA4: &str = "t13d1516h2_8daaf6152771_02713d6af862";
    const SHA256_A: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
    const SHA256_B: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

    const SMB2_FID: [u8; 16] = [
        0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32,
        0x10,
    ];
    const SERVER_GUID: [u8; 16] = [
        0x0a, 0xbc, 0xde, 0xf0, 0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0, 0x12, 0x34, 0x56,
        0x78,
    ];

    fn decode_response_data<T>(value: &T, timestamp: i64, sensor: &str) -> (i64, String, String)
    where
        T: ResponseRangeData,
    {
        let res = value.response_data(timestamp, sensor).unwrap();
        let decoded: Option<(i64, String, Vec<u8>)> = bincode::deserialize(&res).unwrap();
        let (decoded_ts, decoded_sensor, decoded_csv) = decoded.expect("expected Some payload");

        (
            decoded_ts,
            decoded_sensor,
            String::from_utf8(decoded_csv).expect("expected UTF-8 CSV payload"),
        )
    }

    fn assert_response_envelope<T>(value: &T, timestamp: i64, sensor: &str) -> String
    where
        T: ResponseRangeData,
    {
        let (decoded_ts, decoded_sensor, decoded_csv) =
            decode_response_data(value, timestamp, sensor);

        assert_eq!(decoded_ts, timestamp);
        assert_eq!(decoded_sensor, sensor);

        decoded_csv
    }

    fn display_fields<T>(value: &T) -> Vec<String>
    where
        T: Display,
    {
        format!("{value}").split('\t').map(str::to_owned).collect()
    }

    fn response_fields<T>(value: &T, timestamp: i64, sensor: &str) -> Vec<String>
    where
        T: ResponseRangeData,
    {
        assert_response_envelope(value, timestamp, sensor)
            .split('\t')
            .map(str::to_owned)
            .collect()
    }

    fn assert_field_values(fields: &[String], expected: &[(usize, &str)]) {
        for &(index, expected_value) in expected {
            assert_eq!(
                fields[index], expected_value,
                "unexpected field value at index {index}"
            );
        }
    }

    /// Formats `ts` with the production serializer and asserts the result is in
    /// the canonical RFC 3339 contract format. Callers compare a record field
    /// against the return value, so each assertion verifies both field
    /// placement and the canonical wire format (not just that the field echoes
    /// `convert_time_format`).
    fn fmt_time(ts: i64) -> String {
        let formatted = convert_time_format(ts);
        crate::test::assert_canonical_time(&formatted, ts);
        formatted
    }

    fn assert_placeholder_fields(fields: &[String], indices: &[usize]) {
        for &index in indices {
            assert_eq!(
                fields[index], "-",
                "unexpected placeholder field at index {index}"
            );
        }
    }

    mod fixtures {
        use std::net::IpAddr;

        use super::*;

        pub(super) fn origin() -> CaptureOrigin {
            CaptureOrigin {
                input_port: "0000:3b:00.0".to_string(),
                channel_vlan: Some(100),
                vlan: Some(20),
            }
        }

        pub(super) fn conn() -> Conn {
            Conn {
                orig_addr: "192.168.4.76".parse::<IpAddr>().unwrap(),
                orig_port: 46_378,
                resp_addr: "192.168.4.76".parse::<IpAddr>().unwrap(),
                resp_port: 80,
                proto: 6,
                conn_state: "SF".to_string(),
                start_time: 1_000,
                duration: 500,
                service: "http".to_string(),
                orig_bytes: 77,
                resp_bytes: 295,
                orig_pkts: 397,
                resp_pkts: 511,
                orig_l2_bytes: 21_515,
                resp_l2_bytes: 27_889,
                continued: true,
                orig_missed_bytes: 7,
                resp_missed_bytes: 95,
                origin: origin(),
            }
        }

        pub(super) fn dns() -> Dns {
            Dns {
                orig_addr: "127.0.0.1".parse().unwrap(),
                orig_port: 1234,
                resp_addr: "127.0.0.1".parse().unwrap(),
                resp_port: 53,
                proto: 17,
                start_time: 1_000,
                duration: 100,
                orig_pkts: 1,
                resp_pkts: 1,
                orig_l2_bytes: 100,
                resp_l2_bytes: 100,
                query: "example.com".to_string(),
                trans_id: 1,
                rtt: 10,
                qclass: 1,
                qtype: 1,
                rcode: 0,
                aa_flag: true,
                tc_flag: false,
                rd_flag: true,
                ra_flag: true,
                ad_flag: true,
                cd_flag: false,
                answers: vec![DnsResourceRecord {
                    name: "example.com".to_string(),
                    rtype: 1,
                    class: 1,
                    ttl: 3600,
                    data: DnsRecordData::Address("1.2.3.4".parse().unwrap()),
                }],
                authorities: vec![],
                additionals: vec![],
                edns: None,
                origin: origin(),
            }
        }

        pub(super) fn dhcp(options: Vec<(u8, Vec<u8>)>) -> Dhcp {
            Dhcp {
                orig_addr: "192.0.2.60".parse().unwrap(),
                orig_port: 68,
                resp_addr: "192.0.2.61".parse().unwrap(),
                resp_port: 67,
                proto: 17,
                start_time: 13_000,
                duration: 95,
                orig_pkts: 21,
                resp_pkts: 22,
                orig_l2_bytes: 2_100,
                resp_l2_bytes: 2_200,
                msg_type: 5,
                ciaddr: "0.0.0.0".parse().unwrap(),
                yiaddr: "192.0.2.70".parse().unwrap(),
                siaddr: "192.0.2.1".parse().unwrap(),
                giaddr: "0.0.0.0".parse().unwrap(),
                subnet_mask: "255.255.255.0".parse().unwrap(),
                router: vec!["192.0.2.1".parse().unwrap()],
                domain_name_server: vec!["192.0.2.2".parse().unwrap()],
                req_ip_addr: "192.0.2.80".parse().unwrap(),
                lease_time: 86_400,
                server_id: "192.0.2.1".parse().unwrap(),
                param_req_list: vec![1, 3, 6],
                message: "dhcp offer".to_string(),
                renewal_time: 43_200,
                rebinding_time: 64_800,
                class_id: vec![1, 2, 3],
                client_id_type: 1,
                client_id: vec![0, 1, 2, 3, 4, 5],
                options,
                xid: 0x8765_4321,
                chaddr: vec![0x00, 0x1a, 0x2b, 0x3c, 0x4d, 0x5e],
                src_mac: Some([0x00, 0xAA, 0xBB, 0xCC, 0xDD, 0xEF]),
                op: 2,
                htype: 1,
                hops: 3,
                flags: 0x8000,
                sname: "server".to_string(),
                file: "bootfile".to_string(),
                ip_ttl: Some(64),
                option_codes: vec![53, 61, 57],
                max_msg_size: Some(1_500),
                origin: origin(),
            }
        }

        pub(super) fn http() -> Http {
            Http {
                orig_addr: "192.168.1.1".parse::<IpAddr>().unwrap(),
                orig_port: 80,
                resp_addr: "192.168.1.2".parse::<IpAddr>().unwrap(),
                resp_port: 443,
                proto: 6,
                start_time: 1_000_000_000,
                duration: 0,
                orig_pkts: 1,
                resp_pkts: 1,
                orig_l2_bytes: 100,
                resp_l2_bytes: 200,
                method: "GET".to_string(),
                host: "example.com".to_string(),
                uri: "/path".to_string(),
                referer: String::new(),
                version: "1.1".to_string(),
                user_agent: "Mozilla".to_string(),
                request_len: 100,
                response_len: 200,
                status_code: 200,
                status_msg: "OK".to_string(),
                username: String::new(),
                password: String::new(),
                cookie: String::new(),
                content_encoding: String::new(),
                content_type: "text/html".to_string(),
                cache_control: String::new(),
                filenames: vec![],
                mime_types: vec![],
                body: vec![],
                state: String::new(),
                request_header_names: vec![],
                accept: String::new(),
                connection: String::new(),
                accept_encoding: String::new(),
                accept_language: String::new(),
                pragma: String::new(),
                file_sha256: vec![],
                omitted_files: 9,
                origin: origin(),
            }
        }

        pub(super) fn rdp() -> Rdp {
            Rdp {
                orig_addr: "127.0.0.1".parse().unwrap(),
                orig_port: 1234,
                resp_addr: "127.0.0.1".parse().unwrap(),
                resp_port: 3389,
                proto: 6,
                start_time: 1_000,
                duration: 100,
                orig_pkts: 1,
                resp_pkts: 1,
                orig_l2_bytes: 100,
                resp_l2_bytes: 100,
                cookie: "cookie".to_string(),
                origin: origin(),
            }
        }

        pub(super) fn icmp() -> Icmp {
            Icmp {
                orig_addr: "192.168.1.1".parse::<IpAddr>().unwrap(),
                resp_addr: "192.168.1.2".parse::<IpAddr>().unwrap(),
                proto: 1,
                start_time: 1_000_000_000,
                duration: 0,
                orig_pkts: 1,
                resp_pkts: 1,
                orig_l2_bytes: 100,
                resp_l2_bytes: 100,
                icmp_type: 8,
                icmp_code: 0,
                id: 1234,
                seq_num: 1,
                data_len: 56,
                payload: vec![0x08, 0x00, 0xff, 0xff],
                origin: origin(),
            }
        }

        pub(super) fn smtp() -> Smtp {
            Smtp {
                orig_addr: "192.0.2.1".parse().unwrap(),
                orig_port: 25,
                resp_addr: "192.0.2.2".parse().unwrap(),
                resp_port: 2525,
                proto: 6,
                start_time: 3_000,
                duration: 120,
                orig_pkts: 4,
                resp_pkts: 4,
                orig_l2_bytes: 400,
                resp_l2_bytes: 450,
                mailfrom: "sender@example.com".to_string(),
                date: "Fri, 05 Jan 2024 12:00:00 GMT".to_string(),
                from: "Sender".to_string(),
                to: "recipient@example.com".to_string(),
                subject: "Hello".to_string(),
                agent: "Postfix".to_string(),
                state: "delivered".to_string(),
                message_sha256: SHA256_A.to_string(),
                origin: origin(),
            }
        }

        pub(super) fn ntlm() -> Ntlm {
            Ntlm {
                orig_addr: "203.0.113.1".parse().unwrap(),
                orig_port: 139,
                resp_addr: "203.0.113.2".parse().unwrap(),
                resp_port: 445,
                proto: 6,
                start_time: 4_000,
                duration: 60,
                orig_pkts: 5,
                resp_pkts: 5,
                orig_l2_bytes: 500,
                resp_l2_bytes: 600,
                protocol: "NTLMSSP".to_string(),
                username: "user".to_string(),
                hostname: "host".to_string(),
                domainname: "domain".to_string(),
                success: "true".to_string(),
                origin: origin(),
            }
        }

        pub(super) fn kerberos() -> Kerberos {
            Kerberos {
                orig_addr: "198.51.100.1".parse().unwrap(),
                orig_port: 88,
                resp_addr: "198.51.100.2".parse().unwrap(),
                resp_port: 88,
                proto: 6,
                start_time: 5_000,
                duration: 70,
                orig_pkts: 6,
                resp_pkts: 7,
                orig_l2_bytes: 600,
                resp_l2_bytes: 700,
                client_time: 1_000,
                server_time: 2_000,
                error_code: 0,
                client_realm: "EXAMPLE.COM".to_string(),
                cname_type: 1,
                cname: vec!["client".to_string()],
                realm: "EXAMPLE.COM".to_string(),
                sname_type: 2,
                sname: vec!["krbtgt".to_string(), "EXAMPLE.COM".to_string()],
                msg_type: 10,
                preauth: 2,
                req_etypes: vec![18, 17, 23],
                enc_part_etype: None,
                ticket_etype: None,
                origin: origin(),
            }
        }

        pub(super) fn ssh() -> Ssh {
            Ssh {
                orig_addr: "127.0.0.1".parse().unwrap(),
                orig_port: 1234,
                resp_addr: "127.0.0.1".parse().unwrap(),
                resp_port: 22,
                proto: 6,
                start_time: 1_000,
                duration: 100,
                orig_pkts: 1,
                resp_pkts: 1,
                orig_l2_bytes: 100,
                resp_l2_bytes: 100,
                client: "client".to_string(),
                server: "server".to_string(),
                cipher_alg: "alg".to_string(),
                mac_alg: "mac".to_string(),
                compression_alg: "comp".to_string(),
                kex_alg: "kex".to_string(),
                host_key_alg: "host".to_string(),
                hassh_algorithms: "hassh".to_string(),
                hassh: "hassh_val".to_string(),
                hassh_server_algorithms: "hassh_srv".to_string(),
                hassh_server: "hassh_srv_val".to_string(),
                client_shka: "cshka".to_string(),
                server_shka: "sshka".to_string(),
                origin: origin(),
            }
        }

        pub(super) fn dcerpc() -> DceRpc {
            DceRpc {
                orig_addr: "127.0.0.1".parse().unwrap(),
                orig_port: 1234,
                resp_addr: "127.0.0.1".parse().unwrap(),
                resp_port: 135,
                proto: 6,
                start_time: 1_000,
                duration: 100,
                orig_pkts: 1,
                resp_pkts: 1,
                orig_l2_bytes: 100,
                resp_l2_bytes: 100,
                context: vec![DceRpcContext {
                    id: 0,
                    abstract_syntax: 0x0883_AFE1_1F5D_C911_91A4_0800_2B14_A0FA,
                    abstract_major: 3,
                    abstract_minor: 0,
                    transfer_syntax: 0x045D_888A_EB1C_C911_9FE8_0800_2B10_4860,
                    transfer_major: 2,
                    transfer_minor: 0,
                    acceptance: 0,
                    reason: 0,
                }],
                request: vec!["0:0".to_string()],
                omitted_contexts: 3,
                omitted_requests: 5,
                pipe: String::new(),
                session_id: 0,
                fid: [0; 16],
                server_guid: [0; 16],
                origin: origin(),
            }
        }

        pub(super) fn tls() -> Tls {
            Tls {
                orig_addr: "203.0.113.20".parse().unwrap(),
                orig_port: 443,
                resp_addr: "203.0.113.21".parse().unwrap(),
                resp_port: 443,
                proto: 6,
                start_time: 9_000,
                duration: 55,
                orig_pkts: 13,
                resp_pkts: 14,
                orig_l2_bytes: 1_300,
                resp_l2_bytes: 1_400,
                server_name: "example.com".to_string(),
                alpn_protocol: "h2".to_string(),
                ja3: "ja3".to_string(),
                version: "TLS1.3".to_string(),
                client_cipher_suites: vec![4865, 4866],
                client_extensions: vec![0, 11],
                cipher: 4865,
                extensions: vec![0, 23],
                ja3s: "ja3s".to_string(),
                serial: "serial".to_string(),
                subject_country: "US".to_string(),
                subject_org_name: "Org".to_string(),
                subject_common_name: "example.com".to_string(),
                validity_not_before: 1_700_000_000,
                validity_not_after: 1_800_000_000,
                subject_alt_name: "example.com".to_string(),
                issuer_country: "US".to_string(),
                issuer_org_name: "CA".to_string(),
                issuer_org_unit_name: "Unit".to_string(),
                issuer_common_name: "CA".to_string(),
                last_alert: 0,
                ja4: JA4.to_string(),
                origin: origin(),
            }
        }

        pub(super) fn radius() -> Radius {
            Radius {
                orig_addr: "198.51.100.30".parse().unwrap(),
                orig_port: 1812,
                resp_addr: "198.51.100.31".parse().unwrap(),
                resp_port: 1812,
                proto: 17,
                start_time: 14_000,
                duration: 105,
                orig_pkts: 23,
                resp_pkts: 24,
                orig_l2_bytes: 2_300,
                resp_l2_bytes: 2_400,
                id: 1,
                code: 1,
                resp_code: 2,
                auth: "auth".to_string(),
                resp_auth: "resp_auth".to_string(),
                user_name: b"user".to_vec(),
                user_passwd: b"pass".to_vec(),
                chap_passwd: b"chap".to_vec(),
                nas_ip: "198.51.100.100".parse().unwrap(),
                nas_port: 0,
                state: b"state".to_vec(),
                nas_id: b"nas-id".to_vec(),
                nas_port_type: 5,
                message: "ok".to_string(),
                acct_status_type: 1,
                framed_ip: "192.0.2.99".parse().unwrap(),
                calling_station_id: b"caller".to_vec(),
                called_station_id: b"called".to_vec(),
                nas_port_id: b"port".to_vec(),
                acct_session_id: vec![0, 255, 9, 10, 44],
                acct_session_time: Some(3_600),
                acct_terminate_cause: Some(1),
                framed_ipv6_addrs: vec!["2001:db8::1".parse().unwrap()],
                framed_ipv6_prefixes: vec![("2001:db8:1::".parse().unwrap(), 48)],
                framed_interface_id: Some([0x02, 0x1a, 0x2b, 0xff, 0xfe, 0x3c, 0x4d, 0x5e]),
                origin: origin(),
            }
        }

        pub(super) fn ftp() -> Ftp {
            Ftp {
                orig_addr: "203.0.113.10".parse().unwrap(),
                orig_port: 21,
                resp_addr: "203.0.113.11".parse().unwrap(),
                resp_port: 21,
                proto: 6,
                start_time: 6_000,
                duration: 30,
                orig_pkts: 7,
                resp_pkts: 8,
                orig_l2_bytes: 700,
                resp_l2_bytes: 800,
                user: "ftp_user".to_string(),
                password: "ftp_pass".to_string(),
                commands: vec![FtpCommand {
                    command: "LIST".to_string(),
                    reply_code: "150".to_string(),
                    reply_msg: "Here comes the directory listing".to_string(),
                    data_passive: true,
                    data_orig_addr: "203.0.113.10".parse().unwrap(),
                    data_resp_addr: "203.0.113.11".parse().unwrap(),
                    data_resp_port: 2121,
                    file: "file.txt".to_string(),
                    file_size: 1024,
                    file_id: "id123".to_string(),
                    time: 6_010,
                    file_sha256: SHA256_A.to_string(),
                    user: "ftp_user".to_string(),
                }],
                part: 2,
                logins: vec![],
                omitted_logins: 0,
                origin: origin(),
            }
        }

        pub(super) fn mqtt() -> Mqtt {
            Mqtt {
                orig_addr: "192.0.2.10".parse().unwrap(),
                orig_port: 1883,
                resp_addr: "192.0.2.11".parse().unwrap(),
                resp_port: 1883,
                proto: 6,
                start_time: 7_000,
                duration: 40,
                orig_pkts: 9,
                resp_pkts: 10,
                orig_l2_bytes: 900,
                resp_l2_bytes: 1_000,
                protocol: "MQTT".to_string(),
                version: 5,
                client_id: "client-id".to_string(),
                connack_reason: 0,
                subscribe: vec!["/topic".to_string()],
                suback_reason: vec![0],
                omitted_subscriptions: 6,
                origin: origin(),
            }
        }

        pub(super) fn ldap() -> Ldap {
            Ldap {
                orig_addr: "198.51.100.10".parse().unwrap(),
                orig_port: 389,
                resp_addr: "198.51.100.11".parse().unwrap(),
                resp_port: 389,
                proto: 6,
                start_time: 8_000,
                duration: 45,
                orig_pkts: 11,
                resp_pkts: 12,
                orig_l2_bytes: 1_100,
                resp_l2_bytes: 1_200,
                message_id: 1,
                version: 3,
                opcode: vec!["bindRequest".to_string()],
                result: vec!["success".to_string()],
                diagnostic_message: vec!["diagnostic".to_string()],
                object: vec!["cn=users,dc=example,dc=com".to_string()],
                argument: vec!["arg".to_string()],
                times: vec![8_000],
                omitted_operations: 8,
                origin: origin(),
            }
        }

        pub(super) fn nfs() -> Nfs {
            Nfs {
                orig_addr: "198.51.100.20".parse().unwrap(),
                orig_port: 2049,
                resp_addr: "198.51.100.21".parse().unwrap(),
                resp_port: 2049,
                proto: 6,
                start_time: 11_000,
                duration: 75,
                orig_pkts: 17,
                resp_pkts: 18,
                orig_l2_bytes: 1_700,
                resp_l2_bytes: 1_800,
                read_files: vec!["/mnt/share/read.txt".to_string()],
                write_files: vec!["/mnt/share/write.txt".to_string()],
                part: 4,
                origin: origin(),
            }
        }

        pub(super) fn smb() -> Smb {
            Smb {
                orig_addr: "192.0.2.30".parse().unwrap(),
                orig_port: 445,
                resp_addr: "192.0.2.31".parse().unwrap(),
                resp_port: 445,
                proto: 6,
                start_time: 10_000,
                duration: 65,
                orig_pkts: 15,
                resp_pkts: 16,
                orig_l2_bytes: 1_500,
                resp_l2_bytes: 1_600,
                command: 3,
                path: r"\\server\share".to_string(),
                service: "SMB".to_string(),
                file_name: "file.txt".to_string(),
                file_size: 2_048,
                resource_type: 1,
                fid: smb1_fid(0x1234),
                create_time: 1_700_000_000,
                access_time: 1_700_000_100,
                write_time: 1_700_000_200,
                change_time: 1_700_000_300,
                dialect: 0x0311,
                status: 0,
                session_id: 0x0000_1c00_0000_0061,
                tree_id: 5,
                user: "alice".to_string(),
                domain: "EXAMPLE".to_string(),
                desired_access: 0x0012_019f,
                create_disposition: 3,
                create_action: 2,
                read_bytes: 4_096,
                write_bytes: 8_192,
                new_file_name: "renamed.txt".to_string(),
                deleted: true,
                encrypted: false,
                continued: true,
                previous_session_id: 0x0000_1c00_0000_0059,
                server_guid: SERVER_GUID,
                min_write_offset: u64::MAX,
                set_file_size: u64::MAX,
                rename_replaces: false,
                create_options: 0,
                file_attributes: 0,
                server_flags: 0,
                origin: origin(),
            }
        }

        /// An SMB1 file ID, which takes the first 2 bytes in little-endian.
        pub(super) fn smb1_fid(id: u16) -> [u8; 16] {
            let mut fid = [0; 16];
            fid[..2].copy_from_slice(&id.to_le_bytes());
            fid
        }

        pub(super) fn ndp() -> Ndp {
            Ndp {
                orig_addr: "fe80::1".parse().unwrap(),
                resp_addr: "ff02::1".parse().unwrap(),
                start_time: 19_000,
                eth_src_mac: Some([0x00, 0x0a, 0xbc, 0xde, 0xf0, 0x12]),
                eth_dst_mac: Some([0x33, 0x33, 0, 0, 0, 1]),
                icmp_type: 134,
                icmp_code: 0,
                hop_limit: 255,
                target_addr: None,
                link_addr: Some([0x00, 0x0a, 0xbc, 0xde, 0xf0, 0x12]),
                flags: 0xc0,
                router_lifetime: Some(1_800),
                prefixes: vec![],
                dns_servers: vec![],
                mtu: Some(1_500),
                origin: origin(),
            }
        }

        pub(super) fn bootp() -> Bootp {
            Bootp {
                orig_addr: "192.0.2.40".parse().unwrap(),
                orig_port: 68,
                resp_addr: "192.0.2.41".parse().unwrap(),
                resp_port: 67,
                proto: 17,
                start_time: 12_000,
                duration: 85,
                orig_pkts: 19,
                resp_pkts: 20,
                orig_l2_bytes: 1_900,
                resp_l2_bytes: 2_000,
                op: 1,
                htype: 1,
                hops: 0,
                xid: 0x1234_5678,
                ciaddr: "0.0.0.0".parse().unwrap(),
                yiaddr: "192.0.2.50".parse().unwrap(),
                siaddr: "192.0.2.1".parse().unwrap(),
                giaddr: "0.0.0.0".parse().unwrap(),
                chaddr: vec![0, 1, 2, 3, 4, 5],
                sname: "server".to_string(),
                file: "bootfile".to_string(),
                origin: origin(),
            }
        }

        pub(super) fn malformed_dns() -> MalformedDns {
            MalformedDns {
                orig_addr: "10.0.0.1".parse().unwrap(),
                orig_port: 1111,
                resp_addr: "10.0.0.2".parse().unwrap(),
                resp_port: 2222,
                proto: 17,
                start_time: 2_000,
                duration: 50,
                orig_pkts: 2,
                resp_pkts: 3,
                orig_l2_bytes: 200,
                resp_l2_bytes: 300,
                trans_id: 42,
                flags: 0x1234,
                question_count: 1,
                answer_count: 0,
                authority_count: 0,
                additional_count: 0,
                query_count: 2,
                resp_count: 1,
                query_bytes: 128,
                resp_bytes: 256,
                query_body: vec![b"query".to_vec()],
                resp_body: vec![b"resp".to_vec()],
                origin: origin(),
            }
        }

        pub(super) fn tcp_syn() -> TcpSyn {
            TcpSyn {
                orig_addr: "192.0.2.1".parse().unwrap(),
                orig_port: 50_000,
                resp_addr: "192.0.2.2".parse().unwrap(),
                resp_port: 443,
                start_time: 15_000,
                eth_src_mac: Some([0x00, 0x0a, 0xbc, 0xde, 0xf0, 0x12]),
                eth_dst_mac: None,
                ip_ttl: 64,
                df: true,
                tcp_flags: 2,
                window: 65_535,
                window_scale: Some(7),
                mss: Some(1_460),
                options: vec![2, 1, 3],
                origin: origin(),
            }
        }

        pub(super) fn mdns() -> Mdns {
            Mdns {
                orig_addr: "fe80::1".parse().unwrap(),
                orig_port: 50_001,
                resp_addr: "ff02::fb".parse().unwrap(),
                resp_port: 5_353,
                start_time: 16_000,
                eth_src_mac: None,
                trans_id: 42,
                flags: 0x8400,
                questions: vec![],
                answers: vec![],
                authorities: vec![],
                additionals: vec![],
                edns: None,
                origin: origin(),
            }
        }

        pub(super) fn llmnr() -> Llmnr {
            Llmnr {
                orig_addr: "fe80::1".parse().unwrap(),
                orig_port: 50_001,
                resp_addr: "ff02::fb".parse().unwrap(),
                resp_port: 5_355,
                start_time: 16_000,
                eth_src_mac: None,
                trans_id: 42,
                flags: 0x8400,
                questions: vec![],
                answers: vec![],
                authorities: vec![],
                additionals: vec![],
                edns: None,
                origin: origin(),
            }
        }

        pub(super) fn nbns() -> Nbns {
            Nbns {
                orig_addr: "fe80::1".parse().unwrap(),
                orig_port: 50_001,
                resp_addr: "ff02::fb".parse().unwrap(),
                resp_port: 137,
                start_time: 16_000,
                eth_src_mac: None,
                trans_id: 42,
                flags: 0x8400,
                questions: vec![],
                answers: vec![],
                authorities: vec![],
                additionals: vec![],
                origin: origin(),
            }
        }

        pub(super) fn ssdp() -> Ssdp {
            Ssdp {
                orig_addr: "192.0.2.1".parse().unwrap(),
                orig_port: 50_002,
                resp_addr: "239.255.255.250".parse().unwrap(),
                resp_port: 1_900,
                start_time: 17_000,
                eth_src_mac: None,
                start_line: "NOTIFY * HTTP/1.1".to_string(),
                headers: vec![],
                origin: origin(),
            }
        }

        pub(super) fn dhcpv6() -> Dhcpv6 {
            Dhcpv6 {
                orig_addr: "fe80::1".parse().unwrap(),
                orig_port: 546,
                resp_addr: "ff02::1:2".parse().unwrap(),
                resp_port: 547,
                start_time: 18_000,
                eth_src_mac: None,
                relays: vec![],
                msg_type: 1,
                transaction_id: 0x00ab_cdef,
                client_duid: vec![0, 171, 255],
                server_duid: vec![],
                ia_na: vec![],
                ia_pd: vec![],
                status: None,
                options: vec![],
                origin: origin(),
            }
        }
    }

    /// Checks that `origin` is the last field in bincode and the last three
    /// columns in text, after `own_columns` columns that do not depend on it.
    fn assert_origin_is_last<T>(
        mut record: T,
        set_origin: fn(&mut T, CaptureOrigin),
        own_columns: usize,
    ) where
        T: Clone
            + std::fmt::Debug
            + serde::de::DeserializeOwned
            + Display
            + PartialEq
            + ResponseRangeData
            + Serialize,
    {
        let cases = [
            (CaptureOrigin::default(), ["-", "-", "-"]),
            (fixtures::origin(), ["0000:3b:00.0", "100", "20"]),
            (
                CaptureOrigin {
                    input_port: "eth\t0".to_string(),
                    channel_vlan: None,
                    vlan: Some(4094),
                },
                ["eth 0", "-", "4094"],
            ),
        ];
        let mut own_parts = Vec::new();
        for (origin, columns) in cases {
            set_origin(&mut record, origin.clone());

            let bytes = bincode::serialize(&record).unwrap();
            assert_eq!(bincode::deserialize::<T>(&bytes).unwrap(), record);
            let own_bytes = bytes
                .strip_suffix(bincode::serialize(&origin).unwrap().as_slice())
                .unwrap()
                .to_vec();

            let fields = display_fields(&record);
            assert_eq!(fields.len(), own_columns + 3);
            let (own_fields, origin_fields) = fields.split_at(own_columns);
            assert_eq!(origin_fields, columns);
            let response = response_fields(&record, 1_000, "sensor");
            assert_eq!(response.get(2..).unwrap(), fields);

            own_parts.push((own_bytes, own_fields.to_vec()));
        }
        assert!(own_parts.windows(2).all(|pair| pair.first() == pair.last()));
    }

    #[test]
    fn test_origin_ends_every_network_record() {
        macro_rules! check {
            ($($record:expr => $own_columns:expr),+ $(,)?) => {
                $(assert_origin_is_last(
                    $record,
                    |record, origin| record.origin = origin,
                    $own_columns,
                );)+
            };
        }
        check!(
            fixtures::conn() => 18,
            fixtures::dns() => 27,
            fixtures::malformed_dns() => 23,
            fixtures::http() => 39,
            fixtures::rdp() => 12,
            fixtures::smtp() => 19,
            fixtures::ntlm() => 16,
            fixtures::kerberos() => 25,
            fixtures::ssh() => 24,
            fixtures::dcerpc() => 19,
            fixtures::ftp() => 17,
            fixtures::mqtt() => 18,
            fixtures::ldap() => 20,
            fixtures::tls() => 33,
            fixtures::smb() => 45,
            fixtures::nfs() => 14,
            fixtures::bootp() => 22,
            fixtures::dhcp(vec![]) => 42,
            fixtures::radius() => 36,
            fixtures::icmp() => 15,
            arp_fixture() => 9,
            fixtures::ndp() => 15,
            fixtures::tcp_syn() => 14,
            fixtures::mdns() => 13,
            fixtures::llmnr() => 13,
            fixtures::nbns() => 12,
            fixtures::ssdp() => 8,
            fixtures::dhcpv6() => 15,
        );
    }

    #[test]
    fn test_capture_origin_bincode_field_order() {
        let origin = fixtures::origin();
        assert_eq!(
            bincode::serialize(&origin).unwrap(),
            bincode::serialize(&("0000:3b:00.0", Some(100_u16), Some(20_u16))).unwrap()
        );
    }

    /// Checks a record's Community ID against its addresses and ports with the
    /// given protocol, in both directions.
    macro_rules! check_community_id {
        ($record:expr, $proto:expr) => {
            let mut record = $record;
            for seed in [0, 1] {
                let expected = community_id(
                    record.orig_addr,
                    record.orig_port,
                    record.resp_addr,
                    record.resp_port,
                    $proto,
                    seed,
                );
                assert_eq!(record.community_id(seed), Some(expected.clone()));
                std::mem::swap(&mut record.orig_addr, &mut record.resp_addr);
                std::mem::swap(&mut record.orig_port, &mut record.resp_port);
                assert_eq!(record.community_id(seed), Some(expected));
            }
        };
    }

    #[test]
    fn test_community_id_uses_the_proto_of_the_record() {
        macro_rules! check {
            ($($record:expr),+ $(,)?) => {
                $(for proto in [6, 17, 132] {
                    let mut record = $record;
                    record.proto = proto;
                    check_community_id!(record, proto);
                })+
            };
        }
        check!(
            fixtures::conn(),
            fixtures::dns(),
            fixtures::malformed_dns(),
            fixtures::http(),
            fixtures::rdp(),
            fixtures::smtp(),
            fixtures::ntlm(),
            fixtures::kerberos(),
            fixtures::ssh(),
            fixtures::dcerpc(),
            fixtures::ftp(),
            fixtures::mqtt(),
            fixtures::ldap(),
            fixtures::tls(),
            fixtures::smb(),
            fixtures::nfs(),
            fixtures::bootp(),
            fixtures::dhcp(vec![]),
            fixtures::radius(),
        );
    }

    #[test]
    fn test_community_id_uses_the_implied_protocol() {
        check_community_id!(fixtures::tcp_syn(), 6);
        check_community_id!(fixtures::mdns(), 17);
        check_community_id!(fixtures::llmnr(), 17);
        check_community_id!(fixtures::nbns(), 17);
        check_community_id!(fixtures::ssdp(), 17);
        check_community_id!(fixtures::dhcpv6(), 17);
    }

    #[test]
    fn test_community_id_of_icmp_flows() {
        // Reference values of the specification, for seeds 0 and 1.
        let cases = [
            (
                1,
                ["192.168.0.89", "192.168.0.1"],
                (8, 0),
                [
                    "1:X0snYXpgwiv9TZtqg64sgzUn6Dk=",
                    "1:03g6IloqVBdcZlPyX8r0hgoE7kA=",
                ],
            ),
            (
                1,
                ["10.0.0.1", "10.0.0.2"],
                (11, 0),
                [
                    "1:YHxtAirCG//0OzkcVAukqKQN9xM=",
                    "1:XjUibYHaafLQ3pxQeiMI8g25q20=",
                ],
            ),
            (
                58,
                ["3ffe:507:0:1:200:86ff:fe05:80da", "3ffe:501:0:1001::2"],
                (128, 0),
                [
                    "1:+TW+HtLHvV1xnGhV1lv7XoJrqQg=",
                    "1:GfZxjAkDk2MkegpBYHV6tadtFXQ=",
                ],
            ),
            (
                58,
                [
                    "3ffe:501:410:0:2c0:dfff:fe47:33e",
                    "3ffe:507:0:1:200:86ff:fe05:80da",
                ],
                (1, 4),
                [
                    "1:hLZd0XGWojozrvxqE0dWB1iM6R0=",
                    "1:W8MHwXpWzpoSTD+cGcaJr4u0ys8=",
                ],
            ),
        ];
        for (proto, [orig_addr, resp_addr], (icmp_type, icmp_code), ids) in cases {
            let icmp = Icmp {
                orig_addr: orig_addr.parse().unwrap(),
                resp_addr: resp_addr.parse().unwrap(),
                proto,
                icmp_type,
                icmp_code,
                ..fixtures::icmp()
            };
            let conn = Conn {
                orig_addr: icmp.orig_addr,
                orig_port: icmp_type.into(),
                resp_addr: icmp.resp_addr,
                resp_port: icmp_code.into(),
                proto,
                ..fixtures::conn()
            };
            for (seed, id) in (0..).zip(ids) {
                assert_eq!(icmp.community_id(seed).as_deref(), Some(id));
                assert_eq!(conn.community_id(seed).as_deref(), Some(id));
            }
        }
    }

    #[test]
    fn test_community_id_of_icmp_in_both_directions() {
        // A request and its reply share an ID.
        let request = fixtures::icmp();
        let reply = Icmp {
            orig_addr: request.resp_addr,
            resp_addr: request.orig_addr,
            icmp_type: 0,
            ..request.clone()
        };
        assert_eq!(request.community_id(0), reply.community_id(0));

        // Destination unreachable has no counterpart, so direction and code
        // matter.
        let unreachable = Icmp {
            icmp_type: 3,
            icmp_code: 1,
            ..request
        };
        let reversed = Icmp {
            orig_addr: unreachable.resp_addr,
            resp_addr: unreachable.orig_addr,
            ..unreachable.clone()
        };
        let other_code = Icmp {
            icmp_code: 3,
            ..unreachable.clone()
        };
        assert_ne!(unreachable.community_id(0), reversed.community_id(0));
        assert_ne!(unreachable.community_id(0), other_code.community_id(0));
    }

    /// Returns the Community ID of an `Ndp` record, which must equal that of the
    /// `Icmp` record of the same packet.
    fn ndp_community_id(
        [orig_addr, resp_addr]: [&str; 2],
        icmp_type: u8,
        icmp_code: u8,
        seed: u16,
    ) -> String {
        let ndp = Ndp {
            orig_addr: orig_addr.parse().unwrap(),
            resp_addr: resp_addr.parse().unwrap(),
            icmp_type,
            icmp_code,
            ..fixtures::ndp()
        };
        let icmp = Icmp {
            orig_addr: ndp.orig_addr,
            resp_addr: ndp.resp_addr,
            proto: 58,
            icmp_type,
            icmp_code,
            ..fixtures::icmp()
        };
        let id = ndp.community_id(seed);
        assert_eq!(id, icmp.community_id(seed));
        id.unwrap()
    }

    #[test]
    fn test_community_id_of_ndp_pairs() {
        // Reference values of the specification, for seeds 0 and 1.
        let cases = [
            (
                ["fe80::200:86ff:fe05:80da", "ff02::2"],
                (133, 134),
                [
                    "1:hO+sN4H+MG5MY/8hIrXPqc4ZQz0=",
                    "1:L7Ka0ZMYu+J3bL4ulW2PrqyXNo8=",
                ],
            ),
            (
                ["ff02::1", "fe80::260:97ff:fe07:69ea"],
                (133, 134),
                [
                    "1:pkvHqCL88/tg1k4cPigmZXUtL00=",
                    "1:K/ee5UCqAMAQXDorP5nSa2CGLjc=",
                ],
            ),
            (
                ["fe80::200:86ff:fe05:80da", "fe80::260:97ff:fe07:69ea"],
                (135, 136),
                [
                    "1:dGHyGvjMfljg6Bppwm3bg0LO8TY=",
                    "1:kHa1FhMYIT6Ym2Vm2AOtoOARDzY=",
                ],
            ),
            (
                ["fe80::260:97ff:fe07:69ea", "fe80::200:86ff:fe05:80da"],
                (135, 136),
                [
                    "1:zavyT/cezQr1fmImYCwYnMXbgck=",
                    "1:2hSqmsDZ2kdcY9kbiUzOEBic0iM=",
                ],
            ),
        ];
        for ([asker, answerer], (solicitation, advertisement), ids) in cases {
            for (seed, id) in (0..).zip(ids) {
                assert_eq!(
                    ndp_community_id([asker, answerer], solicitation, 0, seed),
                    id
                );
                assert_eq!(
                    ndp_community_id([answerer, asker], advertisement, 0, seed),
                    id
                );
            }
        }
    }

    #[test]
    fn test_community_id_of_ndp_redirect_keeps_direction() {
        let (router, host) = ("fe80::260:97ff:fe07:69ea", "fe80::200:86ff:fe05:80da");
        for (addrs, ids) in [
            (
                [router, host],
                [
                    "1:uu9wmFCkltmZ83FNrS8Nl6c7s4M=",
                    "1:vliVAkppMcwQWaKbVH9XVk5UTTY=",
                ],
            ),
            (
                [host, router],
                [
                    "1:KAwF9EkljGcWl9SKSjiiJXYlGE4=",
                    "1:SxUvkwm5gFrRIORU1rkkGPihjHM=",
                ],
            ),
        ] {
            for (seed, id) in (0..).zip(ids) {
                assert_eq!(ndp_community_id(addrs, 137, 0, seed), id);
            }
        }
    }

    #[test]
    fn test_arp_has_no_community_id() {
        for seed in [0, 1] {
            assert_eq!(arp_fixture().community_id(seed), None);
        }
    }

    #[test]
    fn test_conn_display_formats_core_fields_in_order() {
        let conn = fixtures::conn();

        let fields = display_fields(&conn);
        assert_eq!(fields.len(), 21);
        assert_field_values(
            &fields,
            &[
                (0, "192.168.4.76"),
                (1, "46378"),
                (5, "SF"),
                (8, "http"),
                (14, "27889"),
            ],
        );
        assert_eq!(fields[6], fmt_time(conn.start_time));
    }

    #[test]
    fn test_conn_display_sanitizes_string_fields() {
        let mut conn = fixtures::conn();
        conn.conn_state = "S\tF\r\n".to_string();
        conn.service = String::new();

        let output = conn.to_string();
        assert_eq!(
            output,
            "192.168.4.76\t46378\t192.168.4.76\t80\t6\tS F  \t\
             1970-01-01T00:00:00.000001+00:00\t500\t-\t77\t295\t397\t511\t21515\t27889\
             \ttrue\t7\t95\t0000:3b:00.0\t100\t20"
        );
        assert_eq!(output.split('\t').count(), 21);
        assert_eq!(output.lines().count(), 1);
        assert!(!output.contains('\r'));
    }

    #[test]
    fn test_conn_response_data_envelope() {
        let conn = fixtures::conn();

        let fields = response_fields(&conn, 1_234_567_890, "conn-sensor");
        assert_eq!(fields.len(), 23);
        assert_field_values(
            &fields,
            &[
                (1, "conn-sensor"),
                (2, "192.168.4.76"),
                (7, "SF"),
                (10, "http"),
                (16, "27889"),
            ],
        );
        assert_eq!(fields[0], fmt_time(1_234_567_890));
    }

    fn dns_data_cases() -> Vec<(DnsRecordData, &'static str)> {
        vec![
            (
                DnsRecordData::Address("1.2.3.4".parse().unwrap()),
                "1.2.3.4",
            ),
            (
                DnsRecordData::Name("Alias.Example".to_string()),
                "Alias.Example",
            ),
            (
                DnsRecordData::Mx {
                    preference: 10,
                    exchange: "mail.example".to_string(),
                },
                "10 mail.example",
            ),
            (
                DnsRecordData::Srv {
                    priority: 1,
                    weight: 2,
                    port: 443,
                    target: "srv.example".to_string(),
                },
                "1 2 443 srv.example",
            ),
            (
                DnsRecordData::Txt(vec![b"a\tb\nc,d".to_vec(), vec![0xff, b'!']]),
                "a\tb\nc,d �!",
            ),
            (
                DnsRecordData::Soa {
                    mname: "ns.example".to_string(),
                    rname: "admin.example".to_string(),
                    serial: 123,
                    refresh: 456,
                    retry: 789,
                    expire: 1000,
                    minimum: 60,
                },
                "ns.example admin.example 123 456 789 1000 60",
            ),
            (DnsRecordData::Raw(vec![0, 15, 171, 255]), "000fabff"),
            (
                DnsRecordData::Text("imported text".to_string()),
                "imported text",
            ),
        ]
    }

    fn dns_with_sections() -> Dns {
        let mut records: Vec<_> = dns_data_cases()
            .into_iter()
            .enumerate()
            .map(|(index, (data, _))| DnsResourceRecord {
                name: "Example.COM".to_string(),
                rtype: [1, 5, 15, 33, 16, 6, 0, 99].get(index).copied().unwrap(),
                class: 0x8001,
                ttl: u32::MAX - u32::try_from(index).unwrap(),
                data,
            })
            .collect();
        let additionals = records.split_off(6);
        let authorities = records.split_off(4);
        Dns {
            answers: records,
            authorities,
            additionals,
            edns: Some(DnsEdns {
                udp_payload_size: 1232,
                extended_rcode: 1,
                version: 2,
                dnssec_ok: true,
                options: vec![DnsEdnsOption {
                    code: 65001,
                    data: vec![0, 255, 9, 10, 44],
                }],
            }),
            ..fixtures::dns()
        }
    }

    #[test]
    fn test_dns_record_data_display_and_variant_order() {
        for (index, (data, expected)) in dns_data_cases().into_iter().enumerate() {
            assert_eq!(data.to_string(), expected);
            let bytes = bincode::serialize(&data).unwrap();
            let tag: u32 = bincode::deserialize_from(&mut bytes.as_slice()).unwrap();
            assert_eq!(tag, u32::try_from(index).unwrap());
        }
        for (data, expected) in [
            (
                DnsRecordData::Address("2001:db8::1".parse().unwrap()),
                "2001:db8::1",
            ),
            (DnsRecordData::Txt(vec![]), ""),
            (
                DnsRecordData::Txt(vec![vec![], b"hello".to_vec(), vec![]]),
                " hello ",
            ),
            (DnsRecordData::Raw(vec![]), ""),
        ] {
            assert_eq!(data.to_string(), expected);
        }
    }

    #[test]
    fn test_dns_bincode_round_trip() {
        let empty = Dns {
            answers: vec![],
            ..fixtures::dns()
        };
        for dns in [dns_with_sections(), empty] {
            let bytes = bincode::serialize(&dns).unwrap();
            let decoded: Dns = bincode::deserialize(&bytes).unwrap();
            assert_eq!(decoded, dns);
        }
        let question = DnsQuestion {
            name: "Example.COM".to_string(),
            qtype: 28,
            qclass: 0x8001,
        };
        let bytes = bincode::serialize(&question).unwrap();
        let decoded: DnsQuestion = bincode::deserialize(&bytes).unwrap();
        assert_eq!(decoded, question);
    }

    #[test]
    fn test_dns_answer_helpers_ignore_other_sections() {
        let mut dns = dns_with_sections();
        assert_eq!(
            dns.answer_texts(),
            [
                "1.2.3.4",
                "Alias.Example",
                "10 mail.example",
                "1 2 443 srv.example"
            ]
        );
        assert_eq!(
            dns.answer_ttls(),
            [u32::MAX, u32::MAX - 1, u32::MAX - 2, u32::MAX - 3]
        );
        dns.answers.clear();
        assert_eq!(dns.answer_texts(), Vec::<String>::new());
        assert_eq!(dns.answer_ttls(), Vec::<u32>::new());
    }

    #[test]
    fn test_dns_display_and_response_columns() {
        let dns = fixtures::dns();
        let expected = [
            "127.0.0.1".to_string(), "1234".to_string(), "127.0.0.1".to_string(), "53".to_string(),
            "17".to_string(), fmt_time(1_000), "100".to_string(), "1".to_string(), "1".to_string(),
            "100".to_string(), "100".to_string(), "example.com".to_string(), "1".to_string(),
            "10".to_string(), "C_INTERNET".to_string(), "A".to_string(), "0".to_string(),
            "true".to_string(), "false".to_string(), "true".to_string(), "true".to_string(),
            "true".to_string(), "false".to_string(),
            r#"[{"name":"example.com","rtype":1,"class":1,"ttl":3600,"data":{"Address":"1.2.3.4"}}]"#.to_string(),
            "-".to_string(), "-".to_string(), "-".to_string(),
            "0000:3b:00.0".to_string(), "100".to_string(), "20".to_string(),
        ];
        let fields = display_fields(&dns);
        assert_eq!(fields.len(), 30);
        assert_eq!(fields, expected);
        let fields = response_fields(&dns, 1_000, "dns-sensor");
        assert_eq!(fields.len(), 32);
        assert_eq!(fields.first(), Some(&fmt_time(1_000)));
        assert_eq!(fields.get(1).map(String::as_str), Some("dns-sensor"));
        assert_eq!(fields.get(13).map(String::as_str), Some("example.com"));
        assert_eq!(fields.get(25), expected.get(23));
        assert_eq!(fields.get(2..).unwrap(), expected);
    }

    #[test]
    fn test_dns_display_formats_unknown_qclass_and_nsap_ptr_qtype() {
        let dns = Dns {
            qclass: 999,
            qtype: 23,
            ..fixtures::dns()
        };
        let fields = display_fields(&dns);
        assert_field_values(&fields, &[(14, "UNKNOWN"), (15, "NSAP-PTR")]);
    }

    #[test]
    fn test_dns_structured_columns_preserve_json_and_txt_bytes() {
        let mut dns = dns_with_sections();
        // Put TXT in the answer column as well as the authority column.
        dns.answers.push(dns.authorities.first().unwrap().clone());
        for (fields, offset) in [
            (display_fields(&dns), 0),
            (response_fields(&dns, 1000, "dns-sensor"), 2),
        ] {
            assert_eq!(fields.len(), 30 + offset);
            for (index, records) in [
                (23, &dns.answers),
                (24, &dns.authorities),
                (25, &dns.additionals),
            ] {
                let column = fields.get(index + offset).unwrap();
                assert_eq!(column, &serde_json::to_string(records).unwrap());
                let decoded: Vec<DnsResourceRecord> = serde_json::from_str(column).unwrap();
                assert_eq!(&decoded, records);
                assert!(!column.contains(['\t', '\n', '\r']));
            }
            let edns_column = fields.get(26 + offset).unwrap();
            assert_eq!(edns_column, &serde_json::to_string(&dns.edns).unwrap());
            let decoded: DnsEdns = serde_json::from_str(edns_column).unwrap();
            assert_eq!(Some(decoded), dns.edns);
            let answers: serde_json::Value =
                serde_json::from_str(fields.get(23 + offset).unwrap()).unwrap();
            assert_eq!(
                answers.pointer("/4/data/Txt"),
                Some(&serde_json::json!([
                    [97, 9, 98, 10, 99, 44, 100],
                    [255, 33]
                ]))
            );
            let additionals: serde_json::Value =
                serde_json::from_str(fields.get(25 + offset).unwrap()).unwrap();
            assert_eq!(
                additionals.pointer("/0/data/Raw"),
                Some(&serde_json::json!([0, 15, 171, 255]))
            );
        }
    }

    #[test]
    fn test_dns_display_and_response_use_dash_for_empty_sections_and_edns() {
        let dns = Dns {
            answers: vec![],
            ..fixtures::dns()
        };
        for (fields, offset) in [
            (display_fields(&dns), 0),
            (response_fields(&dns, 1000, "dns-sensor"), 2),
        ] {
            assert_eq!(fields.len(), 30 + offset);
            assert_placeholder_fields(
                &fields,
                &[23 + offset, 24 + offset, 25 + offset, 26 + offset],
            );
        }
    }

    #[test]
    fn test_dns_json_preserves_text_and_edns_without_options() {
        let text = "imported\ttext\nwith\rcommas, quotes\" and \\slashes";
        let dns = Dns {
            answers: vec![DnsResourceRecord {
                name: "owner\tname\n\"\\".to_string(),
                rtype: 0,
                class: 0x8001,
                ttl: 0,
                data: DnsRecordData::Text(text.to_string()),
            }],
            edns: Some(DnsEdns {
                udp_payload_size: 512,
                extended_rcode: 0,
                version: 0,
                dnssec_ok: false,
                options: vec![],
            }),
            ..fixtures::dns()
        };
        for (fields, offset) in [
            (display_fields(&dns), 0),
            (response_fields(&dns, 1000, "dns-sensor"), 2),
        ] {
            assert_eq!(fields.len(), 30 + offset);
            let column = fields.get(23 + offset).unwrap();
            assert!(!column.contains(['\t', '\n', '\r']));
            let decoded: Vec<DnsResourceRecord> = serde_json::from_str(column).unwrap();
            assert_eq!(decoded, dns.answers);
            let edns_column = fields.get(26 + offset).unwrap();
            assert_eq!(
                edns_column,
                r#"{"udp_payload_size":512,"extended_rcode":0,"version":0,"dnssec_ok":false,"options":[]}"#
            );
            let decoded: Option<DnsEdns> = serde_json::from_str(edns_column).unwrap();
            assert_eq!(decoded, dns.edns);
        }
    }

    #[test]
    fn test_malformed_dns_response_data_envelope() {
        let malformed = fixtures::malformed_dns();

        let fields = response_fields(&malformed, 9_999, "malformed-dns");
        assert_eq!(fields.len(), 28);
        assert_eq!(fields[0], fmt_time(9_999));
        assert_eq!(fields[1], "malformed-dns");
        assert_eq!(fields[14], "4660");
        assert_eq!(fields[19], "2");
        assert_eq!(fields[20], "1");
        assert_eq!(fields[23], "[[71, 75, 65, 72, 79]]");
        assert_eq!(fields[24], "[[72, 65, 73, 70]]");
    }

    #[test]
    fn test_http_display_sanitizes_special_characters() {
        let http = Http {
            user_agent: "Mozilla/5.0\t(Windows NT\n10.0;\rWin64)".to_string(),
            body: b"username=test\tpassword=secret\nsubmit=true\r".to_vec(),
            ..fixtures::http()
        };

        let csv_output = format!("{http}");
        let fields: Vec<&str> = csv_output.split('\t').collect();

        assert_eq!(fields.len(), 42);
        assert_eq!(fields[16], "Mozilla/5.0 (Windows NT 10.0; Win64)");
        assert!(!fields[16].contains('\n'));
        assert!(!fields[16].contains('\r'));
        assert!(!fields[16].contains('\t'));

        assert_eq!(fields[29], "username=test password=secret submit=true ");
        assert!(!fields[29].contains('\t'));
        assert!(!fields[29].contains('\n'));
        assert!(!fields[29].contains('\r'));
    }

    #[test]
    fn test_http_display_uses_dash_for_empty_user_agent_and_body() {
        let http = Http {
            user_agent: String::new(),
            body: vec![],
            ..fixtures::http()
        };

        let csv_output = format!("{http}");
        let fields: Vec<&str> = csv_output.split('\t').collect();

        assert_eq!(fields.len(), 42);
        assert_eq!(fields[16], "-");
        assert_eq!(fields[29], "-");
    }

    #[test]
    fn test_http_response_data_envelope() {
        let http = Http {
            orig_addr: "127.0.0.1".parse().unwrap(),
            orig_port: 1234,
            resp_addr: "127.0.0.1".parse().unwrap(),
            resp_port: 80,
            start_time: 1000,
            duration: 100,
            resp_l2_bytes: 100,
            uri: "/".to_string(),
            response_len: 100,
            ..fixtures::http()
        };

        let fields = response_fields(&http, 1000, "http-sensor");
        assert_eq!(fields.len(), 44);
        assert_eq!(fields[0], fmt_time(1_000));
        assert_eq!(fields[1], "http-sensor");
        assert_eq!(fields[2], "127.0.0.1");
        assert_eq!(fields[5], "80");
        assert_eq!(fields[15], "/");
        assert_eq!(fields[20], "100");
        assert_eq!(fields[31], "-");
        assert_eq!(fields[32], "-");
        assert_placeholder_fields(&fields, &[33, 34, 35, 36, 37, 38]);
    }

    fn http_with_request_headers() -> Http {
        Http {
            request_header_names: vec![
                "Host".to_string(),
                "User-Agent".to_string(),
                "Accept".to_string(),
                "Cookie".to_string(),
                "accept".to_string(),
                "Cookie".to_string(),
            ],
            accept: "text/html,application/xhtml+xml;q=0.9".to_string(),
            connection: "keep-alive".to_string(),
            accept_encoding: "gzip, deflate, br".to_string(),
            accept_language: "en-US,en;q=0.5".to_string(),
            pragma: "no-cache".to_string(),
            ..fixtures::http()
        }
    }

    #[test]
    fn test_http_display_request_header_fields() {
        let http = http_with_request_headers();

        let fields = display_fields(&http);
        assert_eq!(fields.len(), 42);
        assert_field_values(
            &fields,
            &[
                (31, "Host,User-Agent,Accept,Cookie,accept,Cookie"),
                (32, "text/html,application/xhtml+xml;q=0.9"),
                (33, "keep-alive"),
                (34, "gzip, deflate, br"),
                (35, "en-US,en;q=0.5"),
                (36, "no-cache"),
            ],
        );

        // The existing columns keep their positions and values.
        let base = display_fields(&fixtures::http());
        assert_eq!(fields[..31], base[..31]);
    }

    #[test]
    fn test_http_display_uses_dash_for_empty_request_header_fields() {
        let http = Http {
            request_header_names: vec![],
            accept: String::new(),
            connection: String::new(),
            accept_encoding: String::new(),
            accept_language: String::new(),
            pragma: String::new(),
            ..http_with_request_headers()
        };

        let fields = display_fields(&http);
        assert_eq!(fields.len(), 42);
        assert_placeholder_fields(&fields, &[31, 32, 33, 34, 35, 36]);
    }

    #[test]
    fn test_http_display_sanitizes_request_header_fields() {
        let http = Http {
            request_header_names: vec!["X-A\tb".to_string(), "X-C\r\nd".to_string()],
            accept: "a\tb".to_string(),
            connection: "c\rd".to_string(),
            accept_encoding: "e\nf".to_string(),
            accept_language: "g\r\nh".to_string(),
            pragma: "\ti\n".to_string(),
            ..fixtures::http()
        };

        let fields = display_fields(&http);
        assert_eq!(fields.len(), 42);
        assert_field_values(
            &fields,
            &[
                (31, "X-A b,X-C  d"),
                (32, "a b"),
                (33, "c d"),
                (34, "e f"),
                (35, "g  h"),
                (36, " i "),
            ],
        );
        for field in &fields[31..] {
            assert!(!field.contains(['\t', '\r', '\n']));
        }
    }

    #[test]
    fn test_http_response_data_includes_request_header_fields() {
        let http = http_with_request_headers();

        let fields = response_fields(&http, 1_000, "http-sensor");
        assert_eq!(fields.len(), 44);
        assert_eq!(fields[0], fmt_time(1_000));
        assert_eq!(fields[1], "http-sensor");
        assert_field_values(
            &fields,
            &[
                (33, "Host,User-Agent,Accept,Cookie,accept,Cookie"),
                (34, "text/html,application/xhtml+xml;q=0.9"),
                (35, "keep-alive"),
                (36, "gzip, deflate, br"),
                (37, "en-US,en;q=0.5"),
                (38, "no-cache"),
            ],
        );
    }

    #[test]
    fn test_http_bincode_round_trip() {
        let http = Http {
            referer: "https://example.com/".to_string(),
            filenames: vec!["a.txt".to_string()],
            mime_types: vec!["text/plain".to_string()],
            body: b"body".to_vec(),
            state: "done".to_string(),
            ..http_with_request_headers()
        };

        let encoded = bincode::serialize(&http).unwrap();
        let decoded: Http = bincode::deserialize(&encoded).unwrap();
        assert_eq!(decoded, http);
    }

    #[test]
    fn test_http_bincode_starts_with_previous_layout() {
        /// The 31-field layout of `Http` before the request header fields
        /// were appended.
        #[derive(Serialize)]
        struct HttpPrevious {
            orig_addr: IpAddr,
            orig_port: u16,
            resp_addr: IpAddr,
            resp_port: u16,
            proto: u8,
            start_time: i64,
            duration: i64,
            orig_pkts: u64,
            resp_pkts: u64,
            orig_l2_bytes: u64,
            resp_l2_bytes: u64,
            method: String,
            host: String,
            uri: String,
            referer: String,
            version: String,
            user_agent: String,
            request_len: usize,
            response_len: usize,
            status_code: u16,
            status_msg: String,
            username: String,
            password: String,
            cookie: String,
            content_encoding: String,
            content_type: String,
            cache_control: String,
            filenames: Vec<String>,
            mime_types: Vec<String>,
            body: Vec<u8>,
            state: String,
        }

        let http = Http {
            referer: "https://example.com/".to_string(),
            username: "user".to_string(),
            password: "pass".to_string(),
            cookie: "a=b".to_string(),
            content_encoding: "gzip".to_string(),
            cache_control: "no-store".to_string(),
            filenames: vec!["a.txt".to_string()],
            mime_types: vec!["text/plain".to_string()],
            body: b"body".to_vec(),
            state: "done".to_string(),
            ..http_with_request_headers()
        };
        let previous = HttpPrevious {
            orig_addr: http.orig_addr,
            orig_port: http.orig_port,
            resp_addr: http.resp_addr,
            resp_port: http.resp_port,
            proto: http.proto,
            start_time: http.start_time,
            duration: http.duration,
            orig_pkts: http.orig_pkts,
            resp_pkts: http.resp_pkts,
            orig_l2_bytes: http.orig_l2_bytes,
            resp_l2_bytes: http.resp_l2_bytes,
            method: http.method.clone(),
            host: http.host.clone(),
            uri: http.uri.clone(),
            referer: http.referer.clone(),
            version: http.version.clone(),
            user_agent: http.user_agent.clone(),
            request_len: http.request_len,
            response_len: http.response_len,
            status_code: http.status_code,
            status_msg: http.status_msg.clone(),
            username: http.username.clone(),
            password: http.password.clone(),
            cookie: http.cookie.clone(),
            content_encoding: http.content_encoding.clone(),
            content_type: http.content_type.clone(),
            cache_control: http.cache_control.clone(),
            filenames: http.filenames.clone(),
            mime_types: http.mime_types.clone(),
            body: http.body.clone(),
            state: http.state.clone(),
        };

        let encoded = bincode::serialize(&http).unwrap();
        let previous_encoded = bincode::serialize(&previous).unwrap();
        assert!(encoded.len() > previous_encoded.len());
        assert_eq!(encoded[..previous_encoded.len()], previous_encoded[..]);
    }

    #[test]
    fn test_rdp_display_and_response_envelope() {
        let rdp = fixtures::rdp();

        let display = display_fields(&rdp);
        assert_eq!(display.len(), 15);
        assert_field_values(&display, &[(11, "cookie")]);
        assert_eq!(display[5], fmt_time(rdp.start_time));

        let fields = response_fields(&rdp, 2_000, "rdp-sensor");
        assert_eq!(fields.len(), 17);
        assert_field_values(&fields, &[(1, "rdp-sensor"), (13, "cookie")]);
        assert_eq!(fields[0], fmt_time(2_000));
    }

    #[test]
    fn test_smtp_response_data_envelope() {
        let smtp = fixtures::smtp();

        let fields = response_fields(&smtp, 3_000, "smtp-sensor");
        assert_eq!(fields.len(), 24);
        assert_field_values(
            &fields,
            &[
                (1, "smtp-sensor"),
                (2, "192.0.2.1"),
                (3, "25"),
                (4, "192.0.2.2"),
                (5, "2525"),
                (13, "sender@example.com"),
                (14, "Fri, 05 Jan 2024 12:00:00 GMT"),
                (15, "Sender"),
                (16, "recipient@example.com"),
                (17, "Hello"),
                (18, "Postfix"),
                (19, "delivered"),
            ],
        );
        assert_eq!(fields[7], fmt_time(3_000));
    }

    #[test]
    fn test_ntlm_response_data_envelope() {
        let ntlm = fixtures::ntlm();

        let fields = response_fields(&ntlm, 4_000, "ntlm-sensor");
        assert_eq!(fields.len(), 21);
        assert_field_values(
            &fields,
            &[
                (1, "ntlm-sensor"),
                (2, "203.0.113.1"),
                (3, "139"),
                (4, "203.0.113.2"),
                (5, "445"),
                (13, "NTLMSSP"),
                (14, "user"),
                (15, "host"),
                (16, "domain"),
                (17, "true"),
            ],
        );
        assert_eq!(fields[7], fmt_time(4_000));
    }

    #[test]
    fn test_kerberos_response_data_envelope() {
        let kerberos = fixtures::kerberos();

        let fields = response_fields(&kerberos, 5_000, "kerberos-sensor");
        assert_eq!(fields.len(), 30);
        assert_field_values(
            &fields,
            &[
                (1, "kerberos-sensor"),
                (16, "EXAMPLE.COM"),
                (18, "client"),
                (21, "krbtgt,EXAMPLE.COM"),
            ],
        );
        assert_eq!(fields[13], fmt_time(1_000));
        assert_eq!(fields[14], fmt_time(2_000));
    }

    #[test]
    fn test_kerberos_display_uses_dash_for_empty_string_and_vector_fields() {
        let kerberos = Kerberos {
            client_realm: String::new(),
            cname: vec![],
            realm: String::new(),
            sname: vec![],
            ..fixtures::kerberos()
        };

        let fields = display_fields(&kerberos);
        assert_eq!(fields.len(), 28);
        assert_field_values(&fields, &[(14, "-"), (16, "-"), (17, "-"), (19, "-")]);
    }

    /// The `Kerberos` field set before the identification fields were
    /// appended, used to pin bincode 1 compatibility in both directions.
    #[derive(Debug, Deserialize, PartialEq, Serialize)]
    struct KerberosOldShape {
        orig_addr: IpAddr,
        orig_port: u16,
        resp_addr: IpAddr,
        resp_port: u16,
        proto: u8,
        start_time: i64,
        duration: i64,
        orig_pkts: u64,
        resp_pkts: u64,
        orig_l2_bytes: u64,
        resp_l2_bytes: u64,
        client_time: i64,
        server_time: i64,
        error_code: u32,
        client_realm: String,
        cname_type: u8,
        cname: Vec<String>,
        realm: String,
        sname_type: u8,
        sname: Vec<String>,
    }

    impl From<&Kerberos> for KerberosOldShape {
        fn from(k: &Kerberos) -> Self {
            Self {
                orig_addr: k.orig_addr,
                orig_port: k.orig_port,
                resp_addr: k.resp_addr,
                resp_port: k.resp_port,
                proto: k.proto,
                start_time: k.start_time,
                duration: k.duration,
                orig_pkts: k.orig_pkts,
                resp_pkts: k.resp_pkts,
                orig_l2_bytes: k.orig_l2_bytes,
                resp_l2_bytes: k.resp_l2_bytes,
                client_time: k.client_time,
                server_time: k.server_time,
                error_code: k.error_code,
                client_realm: k.client_realm.clone(),
                cname_type: k.cname_type,
                cname: k.cname.clone(),
                realm: k.realm.clone(),
                sname_type: k.sname_type,
                sname: k.sname.clone(),
            }
        }
    }

    fn kerberos_with_identification_filled() -> Kerberos {
        Kerberos {
            msg_type: 11,
            preauth: 2,
            req_etypes: vec![18, 17, 23, -128],
            enc_part_etype: Some(-135),
            ticket_etype: Some(18),
            ..fixtures::kerberos()
        }
    }

    fn kerberos_with_identification_unknown() -> Kerberos {
        Kerberos {
            msg_type: 0,
            preauth: 0,
            req_etypes: vec![],
            enc_part_etype: None,
            ticket_etype: None,
            ..fixtures::kerberos()
        }
    }

    #[test]
    fn test_kerberos_bincode_round_trip_with_identification_filled() {
        let kerberos = kerberos_with_identification_filled();

        let bytes = bincode::serialize(&kerberos).unwrap();
        let decoded: Kerberos = bincode::deserialize(&bytes).unwrap();
        assert_eq!(decoded, kerberos);
        assert_eq!(decoded.msg_type, 11);
        assert_eq!(decoded.preauth, 2);
        assert_eq!(decoded.req_etypes, vec![18, 17, 23, -128]);
        assert_eq!(decoded.enc_part_etype, Some(-135));
        assert_eq!(decoded.ticket_etype, Some(18));
    }

    #[test]
    fn test_kerberos_bincode_round_trip_with_identification_unknown() {
        let kerberos = kerberos_with_identification_unknown();

        let bytes = bincode::serialize(&kerberos).unwrap();
        let decoded: Kerberos = bincode::deserialize(&bytes).unwrap();
        assert_eq!(decoded, kerberos);
    }

    #[test]
    fn test_kerberos_old_shape_reads_new_bytes() {
        for kerberos in [
            kerberos_with_identification_filled(),
            kerberos_with_identification_unknown(),
        ] {
            let bytes = bincode::serialize(&kerberos).unwrap();
            let old: KerberosOldShape = bincode::deserialize(&bytes).unwrap();
            assert_eq!(old, KerberosOldShape::from(&kerberos));
        }
    }

    #[test]
    fn test_kerberos_fails_to_read_old_shape_bytes() {
        let old = KerberosOldShape::from(&fixtures::kerberos());

        let bytes = bincode::serialize(&old).unwrap();
        assert!(bincode::deserialize::<Kerberos>(&bytes).is_err());
    }

    #[test]
    fn test_kerberos_display_appends_identification_columns() {
        let kerberos = kerberos_with_identification_filled();

        let fields = display_fields(&kerberos);
        assert_eq!(fields.len(), 28);
        let existing = [
            "198.51.100.1".to_string(),
            "88".to_string(),
            "198.51.100.2".to_string(),
            "88".to_string(),
            "6".to_string(),
            fmt_time(5_000),
            "70".to_string(),
            "6".to_string(),
            "7".to_string(),
            "600".to_string(),
            "700".to_string(),
            fmt_time(1_000),
            fmt_time(2_000),
            "0".to_string(),
            "EXAMPLE.COM".to_string(),
            "1".to_string(),
            "client".to_string(),
            "EXAMPLE.COM".to_string(),
            "2".to_string(),
            "krbtgt,EXAMPLE.COM".to_string(),
        ];
        assert_eq!(fields[..20], existing);
        assert_eq!(
            fields[20..25],
            ["11", "2", "18,17,23,-128", "-135", "18"].map(str::to_owned)
        );
    }

    #[test]
    fn test_kerberos_display_uses_dash_for_unknown_identification_columns() {
        let kerberos = kerberos_with_identification_unknown();

        let fields = display_fields(&kerberos);
        assert_eq!(fields.len(), 28);
        assert_eq!(fields[20..25], ["0", "0", "-", "-", "-"].map(str::to_owned));
    }

    #[test]
    fn test_kerberos_response_data_appends_identification_columns() {
        let kerberos = kerberos_with_identification_filled();

        let fields = response_fields(&kerberos, 5_000, "kerberos-sensor");
        assert_eq!(fields.len(), 30);
        assert_field_values(
            &fields,
            &[
                (1, "kerberos-sensor"),
                (21, "krbtgt,EXAMPLE.COM"),
                (22, "11"),
                (23, "2"),
                (24, "18,17,23,-128"),
                (25, "-135"),
                (26, "18"),
            ],
        );
    }

    #[test]
    fn test_ssh_display_and_response_envelope() {
        let ssh = fixtures::ssh();

        let display = display_fields(&ssh);
        assert_eq!(display.len(), 27);
        assert_field_values(
            &display,
            &[
                (11, "client"),
                (12, "server"),
                (18, "hassh"),
                (20, "hassh_srv"),
                (23, "sshka"),
            ],
        );

        let fields = response_fields(&ssh, 1000, "ssh-sensor");
        assert_eq!(fields.len(), 29);
        assert_field_values(
            &fields,
            &[
                (1, "ssh-sensor"),
                (13, "client"),
                (14, "server"),
                (20, "hassh"),
                (22, "hassh_srv"),
                (25, "sshka"),
            ],
        );
    }

    #[test]
    fn test_ssh_display_uses_dash_for_empty_string_fields() {
        let ssh = Ssh {
            client: String::new(),
            server: String::new(),
            cipher_alg: String::new(),
            mac_alg: String::new(),
            compression_alg: String::new(),
            kex_alg: String::new(),
            host_key_alg: String::new(),
            hassh_algorithms: String::new(),
            hassh: String::new(),
            hassh_server_algorithms: String::new(),
            hassh_server: String::new(),
            client_shka: String::new(),
            server_shka: String::new(),
            ..fixtures::ssh()
        };

        let fields = display_fields(&ssh);
        assert_eq!(fields.len(), 27);
        for (index, _) in fields.iter().enumerate().take(23 + 1).skip(11) {
            assert_eq!(
                fields[index], "-",
                "unexpected SSH placeholder field at index {index}"
            );
        }
    }

    #[test]
    fn test_dcerpc_display_and_response_envelope() {
        let dcerpc = fixtures::dcerpc();

        let display = display_fields(&dcerpc);
        assert_eq!(display.len(), 22);
        assert_field_values(
            &display,
            &[
                (
                    11,
                    "(0,0883AFE11F5DC91191A408002B14A0FA,3,0,045D888AEB1CC9119FE808002B104860,2,0,0,0)",
                ),
                (12, "0:0"),
            ],
        );

        let fields = response_fields(&dcerpc, 1000, "dcerpc-sensor");
        assert_eq!(fields.len(), 24);
        assert_field_values(
            &fields,
            &[
                (1, "dcerpc-sensor"),
                (
                    13,
                    "(0,0883AFE11F5DC91191A408002B14A0FA,3,0,045D888AEB1CC9119FE808002B104860,2,0,0,0)",
                ),
                (14, "0:0"),
            ],
        );
        assert_eq!(fields[7], fmt_time(1_000));
    }

    #[test]
    fn test_dcerpc_display_uses_dash_for_empty_vectors() {
        let dcerpc = DceRpc {
            context: vec![],
            request: vec![],
            ..fixtures::dcerpc()
        };

        let fields = display_fields(&dcerpc);
        assert_eq!(fields.len(), 22);
        assert_field_values(&fields, &[(11, "-"), (12, "-")]);
    }

    #[test]
    fn test_ftp_response_data_envelope() {
        let ftp = fixtures::ftp();

        let fields = response_fields(&ftp, 6_000, "ftp-sensor");
        assert_eq!(fields.len(), 22);
        assert_eq!(fields[1], "ftp-sensor");
        assert_eq!(fields[13], "ftp_user");
        assert_eq!(fields[14], "ftp_pass");
        assert_eq!(
            fields[15],
            format!(
                "(LIST,150,Here comes the directory listing,true,203.0.113.10,203.0.113.11,2121,\
                 file.txt,1024,id123,{},{SHA256_A},ftp_user)",
                fmt_time(6_010)
            )
        );
    }

    #[test]
    fn test_mqtt_response_data_envelope() {
        let mqtt = fixtures::mqtt();

        let fields = response_fields(&mqtt, 7_000, "mqtt-sensor");
        assert_eq!(fields.len(), 23);
        assert_field_values(
            &fields,
            &[
                (1, "mqtt-sensor"),
                (2, "192.0.2.10"),
                (3, "1883"),
                (4, "192.0.2.11"),
                (5, "1883"),
                (13, "MQTT"),
                (14, "5"),
                (15, "client-id"),
                (16, "0"),
                (17, "/topic"),
                (18, "0"),
            ],
        );
        assert_eq!(fields[7], fmt_time(7_000));
    }

    #[test]
    fn test_ldap_response_data_envelope() {
        let ldap = fixtures::ldap();

        let fields = response_fields(&ldap, 8_000, "ldap-sensor");
        assert_eq!(fields.len(), 25);
        assert_eq!(fields[1], "ldap-sensor");
        assert_eq!(fields[13], "1");
        assert_eq!(fields[14], "3");
        assert_eq!(fields[15], "bindRequest");
        assert_eq!(fields[16], "success");
        assert_eq!(fields[17], "diagnostic");
        assert_eq!(fields[18], "cn=users,dc=example,dc=com");
        assert_eq!(fields[19], "arg");
    }

    #[test]
    fn test_tls_response_data_envelope() {
        let tls = Tls {
            orig_addr: "203.0.113.20".parse().unwrap(),
            orig_port: 443,
            resp_addr: "203.0.113.21".parse().unwrap(),
            resp_port: 443,
            proto: 6,
            start_time: 9_000,
            duration: 55,
            orig_pkts: 13,
            resp_pkts: 14,
            orig_l2_bytes: 1_300,
            resp_l2_bytes: 1_400,
            server_name: "example.com".to_string(),
            alpn_protocol: "h2".to_string(),
            ja3: "ja3".to_string(),
            version: "TLS1.3".to_string(),
            client_cipher_suites: vec![4865, 4866],
            client_extensions: vec![0, 11],
            cipher: 4865,
            extensions: vec![0, 23],
            ja3s: "ja3s".to_string(),
            serial: "serial".to_string(),
            subject_country: "US".to_string(),
            subject_org_name: "Org".to_string(),
            subject_common_name: "example.com".to_string(),
            validity_not_before: 1_700_000_000,
            validity_not_after: 1_800_000_000,
            subject_alt_name: "example.com".to_string(),
            issuer_country: "US".to_string(),
            issuer_org_name: "CA".to_string(),
            issuer_org_unit_name: "Unit".to_string(),
            issuer_common_name: "CA".to_string(),
            last_alert: 0,
            ja4: JA4.to_string(),
            origin: fixtures::origin(),
        };

        let fields = response_fields(&tls, 9_000, "tls-sensor");
        assert_eq!(fields.len(), 38);
        assert_eq!(fields[1], "tls-sensor");
        assert_eq!(fields[13], "example.com");
        assert_eq!(fields[14], "h2");
        assert_eq!(fields[17], "4865,4866");
        assert_eq!(fields[18], "0,11");
        assert_eq!(fields[19], "4865");
        assert_eq!(fields[20], "0,23");
        assert_eq!(fields[26], fmt_time(1_700_000_000));
        assert_eq!(fields[27], fmt_time(1_800_000_000));
        assert_eq!(fields[33], "0");
    }

    #[test]
    fn test_smb_response_data_envelope() {
        let smb = fixtures::smb();

        let fields = response_fields(&smb, 10_000, "smb-sensor");
        assert_eq!(fields.len(), 50);
        assert_field_values(
            &fields,
            &[
                (1, "smb-sensor"),
                (13, "3"),
                (14, r"\\server\share"),
                (15, "SMB"),
                (16, "file.txt"),
                (19, "34120000000000000000000000000000"),
                (21, "1700000100"),
                (23, "1700000300"),
                (24, "785"),
                (40, "0abcdef0123456789abcdef012345678"),
            ],
        );
    }

    #[test]
    fn test_smb_display_uses_dash_for_empty_string_fields() {
        let smb = Smb {
            path: String::new(),
            service: String::new(),
            file_name: String::new(),
            user: String::new(),
            domain: String::new(),
            new_file_name: String::new(),
            ..fixtures::smb()
        };

        let fields = display_fields(&smb);
        assert_eq!(fields.len(), 48);
        assert_placeholder_fields(&fields, &[12, 13, 14, 26, 27, 33]);
    }

    /// An `Smb` whose fields between `change_time` and `origin` are all unknown.
    fn smb_with_unknown_new_fields() -> Smb {
        Smb {
            dialect: 0,
            status: u32::MAX,
            session_id: 0,
            tree_id: 0,
            user: String::new(),
            domain: String::new(),
            desired_access: 0,
            create_disposition: 0,
            create_action: u32::MAX,
            read_bytes: 0,
            write_bytes: 0,
            new_file_name: String::new(),
            deleted: false,
            encrypted: false,
            continued: false,
            previous_session_id: 0,
            server_guid: [0; 16],
            ..fixtures::smb()
        }
    }

    #[test]
    fn test_smb_command_and_fid() {
        let fids = [
            (
                fixtures::smb1_fid(0x1234),
                "34120000000000000000000000000000",
            ),
            (SMB2_FID, "0123456789abcdeffedcba9876543210"),
            ([0; 16], "00000000000000000000000000000000"),
        ];
        for (fid, fid_column) in fids {
            for (command, command_column) in [(5, "5"), (0x00a2, "162"), (u16::MAX, "65535")] {
                let smb = Smb {
                    command,
                    fid,
                    ..fixtures::smb()
                };
                let existing = format!(
                    "192.0.2.30\t445\t192.0.2.31\t445\t6\t1970-01-01T00:00:00.00001+00:00\t65\t\
                     15\t16\t1500\t1600\t{command_column}\t\\\\server\\share\tSMB\tfile.txt\t2048\t\
                     1\t{fid_column}\t1700000000\t1700000100\t1700000200\t1700000300"
                );
                // Literals pin the types and the order of all fields but the
                // unchanged ones before `command`, which the text covers.
                let fields = bincode::serialize(&(
                    command,
                    r"\\server\share",
                    "SMB",
                    "file.txt",
                    2_048_u64,
                    1_u16,
                    fid,
                    [
                        1_700_000_000_i64,
                        1_700_000_100,
                        1_700_000_200,
                        1_700_000_300,
                    ],
                    smb_new_fields(),
                ))
                .unwrap();
                assert_new_fields(&smb, &fields, &existing, &SMB_NEW_COLUMNS);
            }
        }
    }

    const SMB_NEW_COLUMNS: [&str; 23] = [
        "785",
        "0",
        "30786325577825",
        "5",
        "alice",
        "EXAMPLE",
        "1180063",
        "3",
        "2",
        "4096",
        "8192",
        "renamed.txt",
        "true",
        "false",
        "true",
        "30786325577817",
        "0abcdef0123456789abcdef012345678",
        "18446744073709551615",
        "18446744073709551615",
        "false",
        "0",
        "0",
        "0",
    ];

    /// The values `fixtures::smb` has between `change_time` and `origin`, in the
    /// order and with the types of the wire format.
    fn smb_new_fields() -> impl Serialize {
        (
            (0x0311_u16, 0_u32, 0x0000_1c00_0000_0061_u64, 5_u32),
            ("alice", "EXAMPLE"),
            (0x0012_019f_u32, 3_u32, 2_u32),
            (4_096_u64, 8_192_u64, "renamed.txt"),
            (true, false, true),
            (0x0000_1c00_0000_0059_u64, SERVER_GUID),
            (u64::MAX, u64::MAX, false, 0_u32, 0_u32, 0_u32),
        )
    }

    #[test]
    fn test_smb_new_fields() {
        let existing = "192.0.2.30\t445\t192.0.2.31\t445\t6\t1970-01-01T00:00:00.00001+00:00\t65\t\
            15\t16\t1500\t1600\t3\t\\\\server\\share\tSMB\tfile.txt\t2048\t1\t\
            34120000000000000000000000000000\t1700000000\t1700000100\t1700000200\t1700000300";
        let new_fields = bincode::serialize(&smb_new_fields()).unwrap();
        assert_new_fields(&fixtures::smb(), &new_fields, existing, &SMB_NEW_COLUMNS);

        // All flags unset, then each flag set alone, so that no two can be swapped.
        for flags in [
            [false, false, false],
            [true, false, false],
            [false, true, false],
            [false, false, true],
        ] {
            let [deleted, encrypted, continued] = flags;
            let smb = Smb {
                deleted,
                encrypted,
                continued,
                ..smb_with_unknown_new_fields()
            };
            let new_fields = bincode::serialize(&(
                (0_u16, u32::MAX, 0_u64, 0_u32),
                ("", ""),
                (0_u32, 0_u32, u32::MAX),
                (0_u64, 0_u64, ""),
                flags,
                (0_u64, [0_u8; 16]),
                (u64::MAX, u64::MAX, false, 0_u32, 0_u32, 0_u32),
            ))
            .unwrap();
            let [deleted, encrypted, continued] =
                flags.map(|flag| if flag { "true" } else { "false" });
            let columns = [
                "0",
                "4294967295",
                "0",
                "0",
                "-",
                "-",
                "0",
                "0",
                "4294967295",
                "0",
                "0",
                "-",
                deleted,
                encrypted,
                continued,
                "0",
                "00000000000000000000000000000000",
                "18446744073709551615",
                "18446744073709551615",
                "false",
                "0",
                "0",
                "0",
            ];
            assert_new_fields(&smb, &new_fields, existing, &columns);
        }
    }

    #[test]
    fn test_smb_write_open_and_server_fields() {
        let existing = display_fields(&fixtures::smb())
            .into_iter()
            .take(39)
            .collect::<Vec<_>>()
            .join("\t");
        // Distinct neighboring values pin both wire order and integer widths.
        for (offset, size, replaces, options, attributes, flags, columns) in [
            (
                17_u64,
                23_u64,
                true,
                31_u32,
                37_u32,
                41_u32,
                ["17", "23", "true", "31", "37", "41"],
            ),
            (
                u64::MAX,
                u64::MAX,
                false,
                0,
                0,
                0,
                [
                    "18446744073709551615",
                    "18446744073709551615",
                    "false",
                    "0",
                    "0",
                    "0",
                ],
            ),
            (
                u64::MAX,
                u64::MAX,
                true,
                u32::MAX,
                u32::MAX,
                u32::MAX,
                [
                    "18446744073709551615",
                    "18446744073709551615",
                    "true",
                    "4294967295",
                    "4294967295",
                    "4294967295",
                ],
            ),
        ] {
            let smb = Smb {
                min_write_offset: offset,
                set_file_size: size,
                rename_replaces: replaces,
                create_options: options,
                file_attributes: attributes,
                server_flags: flags,
                ..fixtures::smb()
            };
            let wire =
                bincode::serialize(&(offset, size, replaces, options, attributes, flags)).unwrap();
            assert_new_fields(&smb, &wire, &existing, &columns);
            let fields = display_fields(&smb);
            assert_eq!(fields.len(), 48);
            assert_eq!(fields.get(39..45).unwrap(), columns);
            let response = response_fields(&smb, 1_000, "sensor");
            assert_eq!(response.len(), 50);
            assert_eq!(response.get(41..47).unwrap(), columns);
        }
    }

    #[test]
    fn test_dcerpc_named_pipe_fields() {
        let existing = display_fields(&fixtures::dcerpc())
            .into_iter()
            .take(15)
            .collect::<Vec<_>>()
            .join("\t");
        for (pipe, session_id, fid, server_guid, columns) in [
            (
                r"\\host\pipe\srvsvc",
                43_u64,
                [0x12_u8; 16],
                [0xab_u8; 16],
                [
                    r"\\host\pipe\srvsvc",
                    "43",
                    "12121212121212121212121212121212",
                    "abababababababababababababababab",
                ],
            ),
            (
                "",
                0,
                [0; 16],
                [0; 16],
                [
                    "-",
                    "0",
                    "00000000000000000000000000000000",
                    "00000000000000000000000000000000",
                ],
            ),
            (
                "",
                u64::MAX,
                [0xff; 16],
                [0xff; 16],
                [
                    "-",
                    "18446744073709551615",
                    "ffffffffffffffffffffffffffffffff",
                    "ffffffffffffffffffffffffffffffff",
                ],
            ),
            (
                "pipe\tname\r\n",
                47,
                [0x34; 16],
                [0xcd; 16],
                [
                    "pipe name  ",
                    "47",
                    "34343434343434343434343434343434",
                    "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd",
                ],
            ),
        ] {
            let dcerpc = DceRpc {
                pipe: pipe.to_string(),
                session_id,
                fid,
                server_guid,
                ..fixtures::dcerpc()
            };
            let wire = bincode::serialize(&(pipe, session_id, fid, server_guid)).unwrap();
            assert_new_fields(&dcerpc, &wire, &existing, &columns);
            let fields = display_fields(&dcerpc);
            assert_eq!(fields.len(), 22);
            assert_eq!(fields.get(15..19).unwrap(), columns);
            let response = response_fields(&dcerpc, 1_000, "sensor");
            assert_eq!(response.len(), 24);
            assert_eq!(response.get(17..21).unwrap(), columns);
        }
    }

    #[test]
    fn test_nfs_response_data_envelope() {
        let nfs = fixtures::nfs();

        let fields = response_fields(&nfs, 11_000, "nfs-sensor");
        assert_eq!(fields.len(), 19);
        assert_eq!(fields[1], "nfs-sensor");
        assert_eq!(fields[13], "/mnt/share/read.txt");
        assert_eq!(fields[14], "/mnt/share/write.txt");
    }

    #[test]
    fn test_bootp_response_data_envelope() {
        let bootp = fixtures::bootp();

        let fields = response_fields(&bootp, 12_000, "bootp-sensor");
        assert_eq!(fields.len(), 27);
        assert_field_values(
            &fields,
            &[
                (1, "bootp-sensor"),
                (2, "192.0.2.40"),
                (3, "68"),
                (4, "192.0.2.41"),
                (5, "67"),
                (13, "1"),
                (14, "1"),
                (15, "0"),
                (16, "305419896"),
                (17, "0.0.0.0"),
                (18, "192.0.2.50"),
                (19, "192.0.2.1"),
                (20, "0.0.0.0"),
                (21, "0,1,2,3,4,5"),
                (22, "server"),
                (23, "bootfile"),
            ],
        );
        assert_eq!(fields[7], fmt_time(12_000));
    }

    /// The column of `options` in the `Dhcp` `Display` output.
    const DHCP_OPTIONS_DISPLAY_INDEX: usize = 29;
    /// The column count of the `Dhcp` `Display` output.
    const DHCP_DISPLAY_FIELD_COUNT: usize = 45;
    /// The column of `options` in the `Dhcp` range response CSV, which
    /// prefixes the timestamp and the sensor.
    const DHCP_OPTIONS_RESPONSE_INDEX: usize = DHCP_OPTIONS_DISPLAY_INDEX + 2;

    #[test]
    fn test_dhcp_response_data_includes_formatted_options() {
        let dhcp = fixtures::dhcp(vec![(12, b"myhost".to_vec()), (51, vec![0, 1, 81, 128])]);

        let fields = response_fields(&dhcp, 13_000, "dhcp-sensor");
        assert_eq!(fields.len(), DHCP_DISPLAY_FIELD_COUNT + 2);
        assert_eq!(
            fields[DHCP_OPTIONS_RESPONSE_INDEX],
            "12:6d79686f7374,51:00015180"
        );
    }

    #[test]
    fn test_dhcp_display_empty_options() {
        let dhcp = fixtures::dhcp(vec![]);

        let fields = display_fields(&dhcp);
        assert_eq!(fields.len(), DHCP_DISPLAY_FIELD_COUNT);
        assert_eq!(fields[DHCP_OPTIONS_DISPLAY_INDEX], "-");
    }

    #[test]
    fn test_dhcp_display_formats_options_as_tag_and_lowercase_hex() {
        let dhcp = fixtures::dhcp(vec![
            (12, b"myhost".to_vec()),
            (53, vec![5]),
            (61, vec![0xde, 0xad, 0xbe, 0xef]),
        ]);

        let fields = display_fields(&dhcp);
        assert_eq!(fields.len(), DHCP_DISPLAY_FIELD_COUNT);
        assert_eq!(
            fields[DHCP_OPTIONS_DISPLAY_INDEX],
            "12:6d79686f7374,53:05,61:deadbeef"
        );
    }

    #[test]
    fn test_dhcp_display_supports_empty_option_values() {
        let dhcp = fixtures::dhcp(vec![(0, vec![]), (255, vec![])]);

        let fields = display_fields(&dhcp);
        assert_eq!(fields.len(), DHCP_DISPLAY_FIELD_COUNT);
        assert_eq!(fields[DHCP_OPTIONS_DISPLAY_INDEX], "0:,255:");
    }

    #[test]
    fn test_dhcp_response_data_with_empty_options_uses_dash_placeholder() {
        let dhcp = fixtures::dhcp(vec![]);

        let fields = response_fields(&dhcp, 13_000, "dhcp-sensor");
        assert_eq!(fields.len(), DHCP_DISPLAY_FIELD_COUNT + 2);
        assert_eq!(fields[DHCP_OPTIONS_RESPONSE_INDEX], "-");
    }

    fn dhcp_with_identification_filled() -> Dhcp {
        Dhcp {
            xid: 0x8765_4321,
            chaddr: vec![0x00, 0x1a, 0x2b, 0x3c, 0x4d, 0x5e],
            src_mac: Some([0x00, 0xAA, 0xBB, 0xCC, 0xDD, 0xEF]),
            ..fixtures::dhcp(vec![(53, vec![5])])
        }
    }

    fn dhcp_with_identification_unknown() -> Dhcp {
        Dhcp {
            xid: 0,
            chaddr: vec![],
            src_mac: None,
            ..fixtures::dhcp(vec![(53, vec![5])])
        }
    }

    #[test]
    fn test_dhcp_bincode_round_trip_with_identification_filled() {
        let dhcp = dhcp_with_identification_filled();
        assert!(dhcp.xid > 1 << 31);

        let bytes = bincode::serialize(&dhcp).unwrap();
        let decoded: Dhcp = bincode::deserialize(&bytes).unwrap();
        assert_eq!(decoded, dhcp);
        assert_eq!(decoded.xid, 0x8765_4321);
        assert_eq!(decoded.chaddr, vec![0x00, 0x1a, 0x2b, 0x3c, 0x4d, 0x5e]);
        assert_eq!(decoded.src_mac, Some([0x00, 0xAA, 0xBB, 0xCC, 0xDD, 0xEF]));
    }

    #[test]
    fn test_dhcp_bincode_round_trip_with_identification_unknown() {
        let dhcp = dhcp_with_identification_unknown();

        let bytes = bincode::serialize(&dhcp).unwrap();
        let decoded: Dhcp = bincode::deserialize(&bytes).unwrap();
        assert_eq!(decoded, dhcp);
    }

    #[test]
    fn test_dhcp_display_appends_identification_columns() {
        let dhcp = dhcp_with_identification_filled();

        let fields = display_fields(&dhcp);
        assert_eq!(fields.len(), DHCP_DISPLAY_FIELD_COUNT);
        let existing = [
            "192.0.2.60".to_string(),
            "68".to_string(),
            "192.0.2.61".to_string(),
            "67".to_string(),
            "17".to_string(),
            fmt_time(13_000),
            "95".to_string(),
            "21".to_string(),
            "22".to_string(),
            "2100".to_string(),
            "2200".to_string(),
            "5".to_string(),
            "0.0.0.0".to_string(),
            "192.0.2.70".to_string(),
            "192.0.2.1".to_string(),
            "0.0.0.0".to_string(),
            "255.255.255.0".to_string(),
            "192.0.2.1".to_string(),
            "192.0.2.2".to_string(),
            "192.0.2.80".to_string(),
            "86400".to_string(),
            "192.0.2.1".to_string(),
            "1,3,6".to_string(),
            "dhcp offer".to_string(),
            "43200".to_string(),
            "64800".to_string(),
            "1,2,3".to_string(),
            "1".to_string(),
            "0,1,2,3,4,5".to_string(),
            "53:05".to_string(),
        ];
        assert_eq!(fields[..=DHCP_OPTIONS_DISPLAY_INDEX], existing);
        assert_eq!(
            fields[DHCP_OPTIONS_DISPLAY_INDEX + 1..DHCP_DISPLAY_FIELD_COUNT - 5],
            [
                "2271560481",
                "0,26,43,60,77,94",
                "00:aa:bb:cc:dd:ef",
                "2",
                "1",
                "3",
                "32768",
                "server",
                "bootfile",
                "64",
            ]
            .map(str::to_owned)
        );
    }

    #[test]
    fn test_dhcp_display_uses_dash_for_unknown_identification_columns() {
        let dhcp = dhcp_with_identification_unknown();

        let fields = display_fields(&dhcp);
        assert_eq!(fields.len(), DHCP_DISPLAY_FIELD_COUNT);
        assert_eq!(
            fields[DHCP_OPTIONS_DISPLAY_INDEX + 1..=DHCP_OPTIONS_DISPLAY_INDEX + 3],
            ["0", "-", "-"].map(str::to_owned)
        );
    }

    #[test]
    fn test_dhcp_chaddr_display_matches_bootp_chaddr() {
        let dhcp = dhcp_with_identification_filled();
        let bootp = Bootp {
            chaddr: dhcp.chaddr.clone(),
            ..fixtures::bootp()
        };

        let dhcp_fields = display_fields(&dhcp);
        let bootp_fields = display_fields(&bootp);
        assert_eq!(
            dhcp_fields[DHCP_OPTIONS_DISPLAY_INDEX + 2],
            bootp_fields[19]
        );
    }

    #[test]
    fn test_dhcp_response_data_appends_identification_columns() {
        let dhcp = dhcp_with_identification_filled();

        let fields = response_fields(&dhcp, 13_000, "dhcp-sensor");
        assert_eq!(fields.len(), DHCP_DISPLAY_FIELD_COUNT + 2);
        assert_field_values(
            &fields,
            &[
                (1, "dhcp-sensor"),
                (DHCP_OPTIONS_RESPONSE_INDEX, "53:05"),
                (DHCP_OPTIONS_RESPONSE_INDEX + 1, "2271560481"),
                (DHCP_OPTIONS_RESPONSE_INDEX + 2, "0,26,43,60,77,94"),
                (DHCP_OPTIONS_RESPONSE_INDEX + 3, "00:aa:bb:cc:dd:ef"),
                (35, "2"),
                (36, "1"),
                (37, "3"),
                (38, "32768"),
                (39, "server"),
                (40, "bootfile"),
                (41, "64"),
            ],
        );
    }

    #[test]
    fn test_dhcp_header_unknown_values_and_bootp_text_form() {
        let unknown = Dhcp {
            op: 0,
            htype: 0,
            hops: 0,
            flags: 0,
            sname: String::new(),
            file: String::new(),
            ip_ttl: None,
            ..fixtures::dhcp(vec![])
        };
        for (fields, offset) in [
            (display_fields(&unknown), 0),
            (response_fields(&unknown, 13_000, "dhcp-sensor"), 2),
        ] {
            assert_eq!(fields.len(), 45 + offset);
            assert_eq!(
                fields.get(33 + offset..40 + offset).unwrap(),
                ["0", "0", "0", "0", "-", "-", "-"]
            );
        }
        let bytes = bincode::serialize(&unknown).unwrap();
        assert_eq!(bincode::deserialize::<Dhcp>(&bytes).unwrap(), unknown);

        let dhcp = Dhcp {
            sname: "server\tname\n".to_string(),
            file: "boot,file\rname".to_string(),
            ..fixtures::dhcp(vec![])
        };
        let bootp = Bootp {
            sname: dhcp.sname.clone(),
            file: dhcp.file.clone(),
            ..fixtures::bootp()
        };
        let bootp_fields = display_fields(&bootp);
        for (fields, offset) in [
            (display_fields(&dhcp), 0),
            (response_fields(&dhcp, 13_000, "dhcp-sensor"), 2),
        ] {
            assert_eq!(fields.len(), 45 + offset);
            assert_eq!(fields.get(37 + offset), bootp_fields.get(20));
            assert_eq!(fields.get(38 + offset), bootp_fields.get(21));
            assert_eq!(
                fields.get(37 + offset).map(String::as_str),
                Some("server name ")
            );
            assert_eq!(
                fields.get(38 + offset).map(String::as_str),
                Some("boot,file name")
            );
        }
    }

    #[test]
    fn test_radius_accounting_bincode_and_display() {
        let radius = fixtures::radius();
        let bytes = bincode::serialize(&radius).unwrap();
        assert_eq!(bincode::deserialize::<Radius>(&bytes).unwrap(), radius);
        let fields = display_fields(&radius);
        assert_eq!(fields.len(), 39);
        assert_eq!(
            fields.get(24..31).unwrap(),
            [
                "ok",
                "1",
                "192.0.2.99",
                "99,97,108,108,101,114",
                "99,97,108,108,101,100",
                "112,111,114,116",
                "0,255,9,10,44",
            ]
        );
        let response = response_fields(&radius, 14_000, "radius-sensor");
        assert_eq!(response.len(), 41);
        assert_eq!(response.get(2..).unwrap(), fields);
    }

    #[test]
    fn test_radius_response_data_envelope() {
        let radius = fixtures::radius();

        let fields = response_fields(&radius, 14_000, "radius-sensor");
        assert_eq!(fields.len(), 41);
        assert_field_values(
            &fields,
            &[
                (1, "radius-sensor"),
                (2, "198.51.100.30"),
                (3, "1812"),
                (4, "198.51.100.31"),
                (5, "1812"),
                (13, "1"),
                (14, "1"),
                (15, "2"),
                (16, "auth"),
                (17, "resp_auth"),
                (18, "117,115,101,114"),
                (19, "112,97,115,115"),
                (20, "99,104,97,112"),
                (21, "198.51.100.100"),
                (22, "0"),
                (23, "115,116,97,116,101"),
                (24, "110,97,115,45,105,100"),
                (25, "5"),
                (26, "ok"),
                (27, "1"),
                (28, "192.0.2.99"),
                (29, "99,97,108,108,101,114"),
                (30, "99,97,108,108,101,100"),
                (31, "112,111,114,116"),
                (32, "0,255,9,10,44"),
            ],
        );
        assert_eq!(fields[7], fmt_time(14_000));
    }

    #[test]
    fn test_icmp_display_formats_payload_and_fields() {
        let icmp = fixtures::icmp();

        let csv_output = format!("{icmp}");
        let fields: Vec<&str> = csv_output.split('\t').collect();

        assert_eq!(fields.len(), 18);
        assert_eq!(fields[0], "192.168.1.1");
        assert_eq!(fields[1], "192.168.1.2");
        assert_eq!(fields[2], "1");
        assert_eq!(fields[5], "1");
        assert_eq!(fields[6], "1");
        assert_eq!(fields[7], "100");
        assert_eq!(fields[8], "100");
        assert_eq!(fields[9], "8");
        assert_eq!(fields[10], "0");
        assert_eq!(fields[11], "1234");
        assert_eq!(fields[12], "1");
        assert_eq!(fields[13], "56");
        assert_eq!(fields[14], "[8, 0, ff, ff]");
    }

    #[test]
    fn test_icmp_response_data_envelope() {
        let icmp = fixtures::icmp();

        let fields = response_fields(&icmp, 1_000_000_000, "icmp-sensor");
        assert_eq!(fields.len(), 20);
        assert_eq!(fields[0], fmt_time(1_000_000_000));
        assert_eq!(fields[1], "icmp-sensor");
        assert_eq!(fields[11], "8");
        assert_eq!(fields[12], "0");
        assert_eq!(fields[16], "[8, 0, ff, ff]");
    }

    #[test]
    fn test_smtp_display_uses_dash_for_empty_string_fields() {
        let smtp = Smtp {
            mailfrom: String::new(),
            date: String::new(),
            from: String::new(),
            to: String::new(),
            subject: String::new(),
            agent: String::new(),
            state: String::new(),
            ..fixtures::smtp()
        };

        let fields = display_fields(&smtp);
        assert_eq!(fields.len(), 22);
        assert_placeholder_fields(&fields, &[11, 12, 13, 14, 15, 16, 17]);
    }

    #[test]
    fn test_ntlm_display_uses_dash_for_empty_string_fields() {
        let ntlm = Ntlm {
            protocol: String::new(),
            username: String::new(),
            hostname: String::new(),
            domainname: String::new(),
            success: String::new(),
            ..fixtures::ntlm()
        };

        let fields = display_fields(&ntlm);
        assert_eq!(fields.len(), 19);
        assert_placeholder_fields(&fields, &[11, 12, 13, 14, 15]);
    }

    #[test]
    fn test_tls_display_uses_dash_for_empty_strings_and_vectors() {
        let tls = Tls {
            server_name: String::new(),
            alpn_protocol: String::new(),
            ja3: String::new(),
            version: String::new(),
            client_cipher_suites: vec![],
            client_extensions: vec![],
            extensions: vec![],
            ja3s: String::new(),
            serial: String::new(),
            subject_country: String::new(),
            subject_org_name: String::new(),
            subject_common_name: String::new(),
            subject_alt_name: String::new(),
            issuer_country: String::new(),
            issuer_org_name: String::new(),
            issuer_org_unit_name: String::new(),
            issuer_common_name: String::new(),
            ..fixtures::tls()
        };

        let fields = display_fields(&tls);
        assert_eq!(fields.len(), 36);
        assert_placeholder_fields(
            &fields,
            &[
                11, 12, 13, 14, 15, 16, 18, 19, 20, 21, 22, 23, 26, 27, 28, 29, 30,
            ],
        );
    }

    #[test]
    fn test_radius_display_uses_dash_for_empty_byte_vectors() {
        let radius = Radius {
            user_name: vec![],
            user_passwd: vec![],
            chap_passwd: vec![],
            state: vec![],
            nas_id: vec![],
            acct_status_type: 0,
            framed_ip: "0.0.0.0".parse().unwrap(),
            calling_station_id: vec![],
            called_station_id: vec![],
            nas_port_id: vec![],
            acct_session_id: vec![],
            ..fixtures::radius()
        };

        for (fields, offset) in [
            (display_fields(&radius), 0),
            (response_fields(&radius, 14_000, "radius-sensor"), 2),
        ] {
            assert_eq!(fields.len(), 39 + offset);
            assert_field_values(&fields, &[(25 + offset, "0"), (26 + offset, "0.0.0.0")]);
            let empty_columns = [16, 17, 18, 21, 22, 27, 28, 29, 30].map(|index| index + offset);
            assert_placeholder_fields(&fields, &empty_columns);
        }
    }

    #[test]
    fn test_ftp_display_uses_dash_for_empty_strings_and_commands() {
        let ftp = Ftp {
            user: String::new(),
            password: String::new(),
            commands: vec![],
            ..fixtures::ftp()
        };

        let fields = display_fields(&ftp);
        assert_eq!(fields.len(), 20);
        assert_placeholder_fields(&fields, &[11, 12, 13, 15]);
    }

    #[test]
    fn test_mqtt_display_uses_dash_for_empty_strings_and_vectors() {
        let mqtt = Mqtt {
            protocol: String::new(),
            client_id: String::new(),
            subscribe: vec![],
            suback_reason: vec![],
            ..fixtures::mqtt()
        };

        let fields = display_fields(&mqtt);
        assert_eq!(fields.len(), 21);
        assert_placeholder_fields(&fields, &[11, 13, 15, 16]);
    }

    #[test]
    fn test_ldap_display_uses_dash_for_empty_vectors() {
        let ldap = Ldap {
            opcode: vec![],
            result: vec![],
            diagnostic_message: vec![],
            object: vec![],
            argument: vec![],
            ..fixtures::ldap()
        };

        let fields = display_fields(&ldap);
        assert_eq!(fields.len(), 23);
        assert_placeholder_fields(&fields, &[13, 14, 15, 16, 17]);
    }

    #[test]
    fn test_nfs_display_uses_dash_for_empty_vectors() {
        let nfs = Nfs {
            read_files: vec![],
            write_files: vec![],
            ..fixtures::nfs()
        };

        let fields = display_fields(&nfs);
        assert_eq!(fields.len(), 17);
        assert_placeholder_fields(&fields, &[11, 12]);
    }

    #[test]
    fn test_bootp_display_uses_dash_for_empty_chaddr_and_optional_text_fields() {
        let bootp = Bootp {
            chaddr: vec![],
            sname: String::new(),
            file: String::new(),
            ..fixtures::bootp()
        };

        let fields = display_fields(&bootp);
        assert_eq!(fields.len(), 25);
        assert_placeholder_fields(&fields, &[19, 20, 21]);
    }

    fn arp_fixture() -> Arp {
        Arp {
            start_time: 1_000_000_001,
            op: 1,
            sender_mac: [0x00, 0x0a, 0xbc, 0xde, 0xf0, 0x12],
            sender_ip: IpAddr::from([192, 0, 2, 1]),
            target_mac: [0; 6],
            target_ip: IpAddr::from([192, 0, 2, 2]),
            eth_src_mac: None,
            eth_dst_mac: None,
            gratuitous: false,
            origin: CaptureOrigin::default(),
        }
    }

    #[test]
    fn test_arp_bincode_round_trip_and_field_order() {
        let fixture = arp_fixture();
        for op in [1, 2, u16::MAX] {
            for vlan in [None, Some(0), Some(4094)] {
                for eth_src_mac in [None, Some(fixture.sender_mac)] {
                    for eth_dst_mac in [None, Some([0xff; 6])] {
                        for gratuitous in [false, true] {
                            let arp = Arp {
                                op,
                                eth_src_mac,
                                eth_dst_mac,
                                gratuitous,
                                origin: CaptureOrigin {
                                    vlan,
                                    ..fixtures::origin()
                                },
                                ..fixture.clone()
                            };
                            let bytes = bincode::serialize(&arp).unwrap();
                            assert_eq!(bincode::deserialize::<Arp>(&bytes).unwrap(), arp);
                            // A tuple independently pins the fields' serialized order.
                            let fields = (
                                arp.start_time,
                                arp.op,
                                arp.sender_mac,
                                arp.sender_ip,
                                arp.target_mac,
                                arp.target_ip,
                                arp.eth_src_mac,
                                arp.eth_dst_mac,
                                arp.gratuitous,
                                &arp.origin,
                            );
                            assert_eq!(bytes, bincode::serialize(&fields).unwrap());
                        }
                    }
                }
            }
        }
    }

    fn arp_display_cases() -> [(Arp, &'static str); 4] {
        let fixture = arp_fixture();
        [
            (
                fixture.clone(),
                concat!(
                    "1970-01-01T00:00:01.000000001+00:00\t1\t00:0a:bc:de:f0:12\t",
                    "192.0.2.1\t00:00:00:00:00:00\t192.0.2.2\t-\t-\tfalse\t-\t-\t-",
                ),
            ),
            (
                Arp {
                    op: 2,
                    target_mac: [0x10, 0x20, 0x30, 0xab, 0xcd, 0xef],
                    target_ip: fixture.sender_ip,
                    eth_src_mac: Some(fixture.sender_mac),
                    eth_dst_mac: Some([0xff; 6]),
                    gratuitous: true,
                    origin: fixtures::origin(),
                    ..fixture.clone()
                },
                concat!(
                    "1970-01-01T00:00:01.000000001+00:00\t2\t00:0a:bc:de:f0:12\t",
                    "192.0.2.1\t10:20:30:ab:cd:ef\t192.0.2.1\t",
                    "00:0a:bc:de:f0:12\tff:ff:ff:ff:ff:ff\ttrue\t0000:3b:00.0\t100\t20",
                ),
            ),
            (
                Arp {
                    op: u16::MAX,
                    sender_ip: "2001:db8::1".parse().unwrap(),
                    target_ip: "2001:db8::2".parse().unwrap(),
                    eth_src_mac: Some([0; 6]),
                    origin: CaptureOrigin {
                        vlan: Some(4094),
                        ..CaptureOrigin::default()
                    },
                    ..fixture.clone()
                },
                concat!(
                    "1970-01-01T00:00:01.000000001+00:00\t65535\t00:0a:bc:de:f0:12\t",
                    "2001:db8::1\t00:00:00:00:00:00\t2001:db8::2\t",
                    "00:00:00:00:00:00\t-\tfalse\t-\t-\t4094",
                ),
            ),
            (
                Arp {
                    eth_dst_mac: Some([0xff; 6]),
                    gratuitous: true, // Preserve the flag even when the IPs differ.
                    ..fixture
                },
                concat!(
                    "1970-01-01T00:00:01.000000001+00:00\t1\t00:0a:bc:de:f0:12\t",
                    "192.0.2.1\t00:00:00:00:00:00\t192.0.2.2\t-\t",
                    "ff:ff:ff:ff:ff:ff\ttrue\t-\t-\t-",
                ),
            ),
        ]
    }

    #[test]
    fn test_arp_display_and_response_data() {
        for (arp, expected) in arp_display_cases() {
            assert_eq!(arp.to_string(), expected);
            assert_eq!(display_fields(&arp).len(), 12);
            let response = assert_response_envelope(&arp, 2_000_000_002, "arp-sensor");
            assert_eq!(
                response,
                format!("1970-01-01T00:00:02.000000002+00:00\tarp-sensor\t{expected}"),
            );
            let bytes = bincode::serialize(&arp).unwrap();
            assert_eq!(bincode::deserialize::<Arp>(&bytes).unwrap(), arp);
        }
    }

    /// Checks the fields a record gained directly before `origin`.
    ///
    /// `new_fields` is the bincode form of those fields in struct order,
    /// `existing` the text of all columns before them, and `new_columns` their
    /// own columns.
    fn assert_new_fields<T>(record: &T, new_fields: &[u8], existing: &str, new_columns: &[&str])
    where
        T: std::fmt::Debug
            + serde::de::DeserializeOwned
            + Display
            + PartialEq
            + ResponseRangeData
            + Serialize,
    {
        let bytes = bincode::serialize(record).unwrap();
        assert_eq!(&bincode::deserialize::<T>(&bytes).unwrap(), record);
        let origin = bincode::serialize(&fixtures::origin()).unwrap();
        assert!(bytes.ends_with(&[new_fields, &origin].concat()));

        let text = format!(
            "{existing}\t{}\t0000:3b:00.0\t100\t20",
            new_columns.join("\t")
        );
        assert_eq!(record.to_string(), text);
        assert_eq!(
            assert_response_envelope(record, 1_000, "sensor"),
            format!("{}\tsensor\t{text}", fmt_time(1_000))
        );
    }

    #[test]
    fn test_conn_new_fields() {
        let existing = "192.168.4.76\t46378\t192.168.4.76\t80\t6\tSF\t\
            1970-01-01T00:00:00.000001+00:00\t500\thttp\t77\t295\t397\t511\t21515\t27889";
        for (continued, orig, resp, columns) in [
            (true, 7, u64::MAX, ["true", "7", "18446744073709551615"]),
            (false, 0, 0, ["false", "0", "0"]),
        ] {
            let conn = Conn {
                continued,
                orig_missed_bytes: orig,
                resp_missed_bytes: resp,
                ..fixtures::conn()
            };
            let new_fields = bincode::serialize(&(continued, orig, resp)).unwrap();
            assert_new_fields(&conn, &new_fields, existing, &columns);
        }
    }

    #[test]
    fn test_tls_new_fields() {
        let existing = "203.0.113.20\t443\t203.0.113.21\t443\t6\t\
            1970-01-01T00:00:00.000009+00:00\t55\t13\t14\t1300\t1400\texample.com\th2\tja3\t\
            TLS1.3\t4865,4866\t0,11\t4865\t0,23\tja3s\tserial\tUS\tOrg\texample.com\t\
            1970-01-01T00:00:01.7+00:00\t1970-01-01T00:00:01.8+00:00\texample.com\tUS\tCA\t\
            Unit\tCA\t0";
        for (ja4, column) in [(JA4, JA4), ("", "-")] {
            let tls = Tls {
                ja4: ja4.to_string(),
                ..fixtures::tls()
            };
            let new_fields = bincode::serialize(ja4).unwrap();
            assert_new_fields(&tls, &new_fields, existing, &[column]);
        }
    }

    #[test]
    fn test_http_new_fields_keep_each_hash_at_its_file() {
        let a = SHA256_A;
        let b = SHA256_B;
        let cases: [(&[&str], String); 8] = [
            (&[], "-".to_string()),
            (&[a], a.to_string()),
            (&[""], String::new()),
            (&["", ""], ",".to_string()),
            (&["", a, b], format!(",{a},{b}")),
            (&[a, "", b], format!("{a},,{b}")),
            (&[a, b, ""], format!("{a},{b},")),
            (&["", a, "", b, ""], format!(",{a},,{b},")),
        ];
        for (hashes, column) in cases {
            let filenames: Vec<_> = (0..hashes.len()).map(|i| format!("{i}.txt")).collect();
            let filenames_column = if filenames.is_empty() {
                "-".to_string()
            } else {
                filenames.join(",")
            };
            let existing = format!(
                "192.168.1.1\t80\t192.168.1.2\t443\t6\t1970-01-01T00:00:01+00:00\t0\t1\t1\t100\t\
                 200\tGET\texample.com\t/path\t-\t1.1\tMozilla\t100\t200\t200\tOK\t-\t-\t-\t-\t\
                 text/html\t-\t{filenames_column}\t-\t-\t-\t-\t-\t-\t-\t-\t-"
            );
            let http = Http {
                filenames,
                file_sha256: hashes.iter().map(ToString::to_string).collect(),
                ..fixtures::http()
            };
            let new_fields = bincode::serialize(&(hashes, 9_u64)).unwrap();
            assert_new_fields(&http, &new_fields, &existing, &[&column, "9"]);
            if !hashes.is_empty() {
                assert_eq!(column.split(',').collect::<Vec<_>>(), hashes);
            }
        }
    }

    #[test]
    fn test_smtp_new_fields() {
        let existing = "192.0.2.1\t25\t192.0.2.2\t2525\t6\t1970-01-01T00:00:00.000003+00:00\t\
            120\t4\t4\t400\t450\tsender@example.com\tFri, 05 Jan 2024 12:00:00 GMT\tSender\t\
            recipient@example.com\tHello\tPostfix\tdelivered";
        for (message_sha256, column) in [(SHA256_A, SHA256_A), ("", "-")] {
            let smtp = Smtp {
                message_sha256: message_sha256.to_string(),
                ..fixtures::smtp()
            };
            let new_fields = bincode::serialize(message_sha256).unwrap();
            assert_new_fields(&smtp, &new_fields, existing, &[column]);
        }
    }

    #[test]
    fn test_ldap_new_fields() {
        let cases: [(&[i64], &str); 3] = [
            (
                &[8_000, 1_700_000_000_000_000_000],
                "1970-01-01T00:00:00.000008+00:00,2023-11-14T22:13:20+00:00",
            ),
            (&[8_000], "1970-01-01T00:00:00.000008+00:00"),
            (&[], "-"),
        ];
        let existing = "198.51.100.10\t389\t198.51.100.11\t389\t6\t\
            1970-01-01T00:00:00.000008+00:00\t45\t11\t12\t1100\t1200\t1\t3\tbindRequest\t\
            success\tdiagnostic\tcn=users,dc=example,dc=com\targ";
        for (times, column) in cases {
            let ldap = Ldap {
                times: times.to_vec(),
                ..fixtures::ldap()
            };
            let new_fields = bincode::serialize(&(times, 8_u64)).unwrap();
            assert_new_fields(&ldap, &new_fields, existing, &[column, "8"]);
        }
    }

    #[test]
    fn test_radius_new_fields() {
        let existing = "198.51.100.30\t1812\t198.51.100.31\t1812\t17\t\
            1970-01-01T00:00:00.000014+00:00\t105\t23\t24\t2300\t2400\t1\t1\t2\tauth\tresp_auth\t\
            117,115,101,114\t112,97,115,115\t99,104,97,112\t198.51.100.100\t0\t\
            115,116,97,116,101\t110,97,115,45,105,100\t5\tok\t1\t192.0.2.99\t\
            99,97,108,108,101,114\t99,97,108,108,101,100\t112,111,114,116\t0,255,9,10,44";
        let filled = Radius {
            framed_ipv6_addrs: vec![
                "2001:db8::1".parse().unwrap(),
                "2001:db8::2".parse().unwrap(),
            ],
            framed_ipv6_prefixes: vec![
                ("2001:db8:1::".parse().unwrap(), 48),
                ("::".parse().unwrap(), 0),
            ],
            ..fixtures::radius()
        };
        // Zero is a value the attributes can carry, not their unknown value.
        let zero = Radius {
            acct_session_time: Some(0),
            acct_terminate_cause: Some(0),
            framed_interface_id: Some([0; 8]),
            ..fixtures::radius()
        };
        let unknown = Radius {
            acct_session_time: None,
            acct_terminate_cause: None,
            framed_ipv6_addrs: vec![],
            framed_ipv6_prefixes: vec![],
            framed_interface_id: None,
            ..fixtures::radius()
        };
        let cases = [
            (
                filled,
                [
                    "3600",
                    "1",
                    "2001:db8::1,2001:db8::2",
                    "2001:db8:1::/48,::/0",
                    "021a2bfffe3c4d5e",
                ],
            ),
            (
                zero,
                [
                    "0",
                    "0",
                    "2001:db8::1",
                    "2001:db8:1::/48",
                    "0000000000000000",
                ],
            ),
            (unknown, ["-"; 5]),
        ];
        for (radius, columns) in cases {
            let new_fields = bincode::serialize(&(
                radius.acct_session_time,
                radius.acct_terminate_cause,
                &radius.framed_ipv6_addrs,
                &radius.framed_ipv6_prefixes,
                radius.framed_interface_id,
            ))
            .unwrap();
            assert_new_fields(&radius, &new_fields, existing, &columns);
        }
    }

    #[test]
    fn test_dhcp_new_fields() {
        let existing = "192.0.2.60\t68\t192.0.2.61\t67\t17\t1970-01-01T00:00:00.000013+00:00\t\
            95\t21\t22\t2100\t2200\t5\t0.0.0.0\t192.0.2.70\t192.0.2.1\t0.0.0.0\t255.255.255.0\t\
            192.0.2.1\t192.0.2.2\t192.0.2.80\t86400\t192.0.2.1\t1,3,6\tdhcp offer\t43200\t64800\t\
            1,2,3\t1\t0,1,2,3,4,5\t53:05\t2271560481\t0,26,43,60,77,94\t00:aa:bb:cc:dd:ef\t2\t1\t\
            3\t32768\tserver\tbootfile\t64";
        let cases: [(&[u8], Option<u16>, [&str; 2]); 2] = [
            (&[53, 61, 57, 12], Some(1_500), ["53,61,57,12", "1500"]),
            (&[], None, ["-", "-"]),
        ];
        for (option_codes, max_msg_size, columns) in cases {
            let dhcp = Dhcp {
                option_codes: option_codes.to_vec(),
                max_msg_size,
                ..fixtures::dhcp(vec![(53, vec![5])])
            };
            let new_fields = bincode::serialize(&(option_codes, max_msg_size)).unwrap();
            assert_new_fields(&dhcp, &new_fields, existing, &columns);
        }
    }

    fn ftp_command() -> FtpCommand {
        fixtures::ftp().commands.remove(0)
    }

    /// Splits a `commands` or `logins` column into its elements, as the
    /// documentation tells readers to.
    fn split_ftp_list(column: &str) -> Vec<Vec<&str>> {
        column
            .strip_prefix('(')
            .unwrap()
            .strip_suffix(')')
            .unwrap()
            .split("),(")
            .map(|command| command.split(',').collect())
            .collect()
    }

    fn unescape_ftp_element(element: &str) -> String {
        element
            .replace("%2C", ",")
            .replace("%28", "(")
            .replace("%29", ")")
            .replace("%25", "%")
    }

    #[test]
    fn test_ftp_commands_bincode_and_display() {
        let prefix = "203.0.113.10\t21\t203.0.113.11\t21\t6\t1970-01-01T00:00:00.000006+00:00\t\
            30\t7\t8\t700\t800\tftp_user\tftp_pass";
        let filled = ftp_command();
        let unknown = FtpCommand {
            reply_msg: String::new(),
            file: String::new(),
            time: 0,
            file_sha256: String::new(),
            user: String::new(),
            ..ftp_command()
        };
        let filled_text = format!(
            "(LIST,150,Here comes the directory listing,true,203.0.113.10,203.0.113.11,2121,\
             file.txt,1024,id123,1970-01-01T00:00:00.00000601+00:00,{SHA256_A},ftp_user)"
        );
        let unknown_text = "(LIST,150,-,true,203.0.113.10,203.0.113.11,2121,-,1024,id123,\
            1970-01-01T00:00:00+00:00,-,-)";

        for command in [&filled, &unknown] {
            let bytes = bincode::serialize(command).unwrap();
            assert_eq!(
                &bincode::deserialize::<FtpCommand>(&bytes).unwrap(),
                command
            );
            let new_fields =
                bincode::serialize(&(command.time, &command.file_sha256, &command.user)).unwrap();
            assert!(bytes.ends_with(&new_fields));
        }

        for (commands, column) in [
            (vec![], "-".to_string()),
            (vec![filled.clone()], filled_text.clone()),
            (vec![unknown.clone()], unknown_text.to_string()),
            (
                vec![filled, unknown],
                format!("{filled_text},{unknown_text}"),
            ),
        ] {
            let new_fields =
                bincode::serialize(&(&commands, 2_u32, Vec::<FtpLogin>::new(), 0_u64)).unwrap();
            let ftp = Ftp {
                commands,
                ..fixtures::ftp()
            };
            assert_new_fields(&ftp, &new_fields, prefix, &[&column, "2", "-", "0"]);
        }
    }

    #[test]
    fn test_ftp_command_list_is_split_and_unescaped() {
        const VALUES: [&str; 9] = [
            ",",
            "(",
            ")",
            "),(",
            "%",
            "%2C",
            "%252C%28%29%25",
            "(a),(b,c) 100%, \u{d55c}\u{ae00}",
            "",
        ];
        let set_element: [fn(&mut FtpCommand, String); 3] = [
            |command, value| command.reply_msg = value,
            |command, value| command.file = value,
            |command, value| command.user = value,
        ];
        let mut commands = Vec::new();
        for value in VALUES {
            for set in set_element {
                let mut command = ftp_command();
                set(&mut command, value.to_string());
                commands.push(command);
            }
            let mut command = ftp_command();
            for set in set_element {
                set(&mut command, value.to_string());
            }
            commands.push(command);
        }

        let mut lists: Vec<_> = commands.iter().map(|c| vec![c.clone()]).collect();
        lists.push(commands);
        for commands in lists {
            let ftp = Ftp {
                commands,
                ..fixtures::ftp()
            };
            let fields = display_fields(&ftp);
            assert_eq!(fields.len(), 20);
            let split = split_ftp_list(&fields[13]);
            assert_eq!(split.len(), ftp.commands.len());
            for (elements, command) in split.iter().zip(&ftp.commands) {
                assert_eq!(elements.len(), 13);
                for (index, original) in [
                    (2, &command.reply_msg),
                    (7, &command.file),
                    (12, &command.user),
                ] {
                    let expected = if original.is_empty() { "-" } else { original };
                    assert_eq!(unescape_ftp_element(elements[index]), expected);
                }
                assert_eq!(elements[0], "LIST");
                assert_eq!(elements[9], "id123");
                assert_eq!(elements[11], SHA256_A);
            }
        }
    }

    #[test]
    fn test_ftp_command_escapes_the_text_form_only() {
        let value = "a%,(b)\t\r\n%2C";
        let command = FtpCommand {
            reply_msg: value.to_string(),
            file: value.to_string(),
            user: value.to_string(),
            ..ftp_command()
        };

        let escaped = "a%25%2C%28b%29   %252C";
        let text = command.to_string();
        let split = split_ftp_list(&text);
        let elements = split.first().unwrap();
        for index in [2, 7, 12] {
            assert_eq!(elements[index], escaped);
        }

        let bytes = bincode::serialize(&command).unwrap();
        assert_eq!(bincode::deserialize::<FtpCommand>(&bytes).unwrap(), command);
        let raw = bincode::serialize(value).unwrap();
        let raw_count = bytes.windows(raw.len()).filter(|w| *w == raw).count();
        assert_eq!(raw_count, 3);
    }

    #[test]
    fn test_ftp_logins_bincode_and_display() {
        let existing = format!(
            "203.0.113.10\t21\t203.0.113.11\t21\t6\t1970-01-01T00:00:00.000006+00:00\t\
             30\t7\t8\t700\t800\tftp_user\tftp_pass\t{}\t2",
            ftp_command()
        );
        let attempts = vec![
            FtpLogin {
                time: 1_000,
                user: "alice".to_string(),
                reply_code: "230".to_string(),
            },
            FtpLogin {
                time: 2_000,
                user: String::new(),
                reply_code: "530".to_string(),
            },
            FtpLogin {
                time: 3_000,
                user: "bob".to_string(),
                reply_code: String::new(),
            },
            FtpLogin {
                time: 0,
                user: String::new(),
                reply_code: String::new(),
            },
        ];
        let columns = [
            "(1970-01-01T00:00:00.000001+00:00,alice,230)",
            "(1970-01-01T00:00:00.000002+00:00,-,530)",
            "(1970-01-01T00:00:00.000003+00:00,bob,-)",
            "(1970-01-01T00:00:00+00:00,-,-)",
        ];
        for (logins, column) in std::iter::once((vec![], "-".to_string()))
            .chain(
                attempts
                    .iter()
                    .zip(columns)
                    .map(|(login, text)| (vec![login.clone()], text.to_string())),
            )
            .chain(std::iter::once((attempts.clone(), columns.join(","))))
        {
            for (omitted_logins, count) in [(0, "0"), (3, "3"), MAX_COUNT] {
                let ftp = Ftp {
                    logins: logins.clone(),
                    omitted_logins,
                    ..fixtures::ftp()
                };
                let new_fields = bincode::serialize(&(&ftp.logins, ftp.omitted_logins)).unwrap();
                assert_new_fields(&ftp, &new_fields, &existing, &[&column, count]);
                let fields = display_fields(&ftp);
                assert_eq!(fields.len(), 20);
                assert_field_values(
                    &fields,
                    &[(14, "2"), (15, &column), (16, count), (17, "0000:3b:00.0")],
                );
            }
        }
        // Check the attempt's wire field order independently of its round trip.
        for login in attempts {
            assert_eq!(
                bincode::serialize(&login).unwrap(),
                bincode::serialize(&(login.time, &login.user, &login.reply_code)).unwrap()
            );
        }
    }

    #[test]
    fn test_ftp_login_list_is_split_and_unescaped() {
        const VALUES: [&str; 9] = [
            ",",
            "(",
            ")",
            "),(",
            "%",
            "%2C",
            "%252C%28%29%25",
            "(a),(b,c) 100%, 한글",
            "",
        ];
        let mut logins = Vec::new();
        for value in VALUES {
            for (user, reply_code) in [(value, "230"), ("alice", value), (value, value)] {
                logins.push(FtpLogin {
                    time: 1_000,
                    user: user.to_string(),
                    reply_code: reply_code.to_string(),
                });
            }
        }
        let mut lists: Vec<_> = logins.iter().map(|login| vec![login.clone()]).collect();
        lists.push(logins);
        for logins in lists {
            let ftp = Ftp {
                logins,
                ..fixtures::ftp()
            };
            let fields = display_fields(&ftp);
            assert_eq!(fields.len(), 20);
            let split = split_ftp_list(&fields[15]);
            assert_eq!(split.len(), ftp.logins.len());
            for (elements, login) in split.iter().zip(&ftp.logins) {
                assert_eq!(elements.len(), 3);
                assert_eq!(elements[0], fmt_time(login.time));
                for (element, original) in elements
                    .iter()
                    .skip(1)
                    .zip([&login.user, &login.reply_code])
                {
                    let decoded = unescape_ftp_element(element);
                    let decoded = if decoded == "-" { "" } else { &decoded };
                    assert_eq!(decoded, original);
                }
            }
            let bytes = bincode::serialize(&ftp).unwrap();
            assert_eq!(bincode::deserialize::<Ftp>(&bytes).unwrap(), ftp);
        }
    }

    #[test]
    fn test_ftp_login_escapes_the_text_form_only() {
        let value = "a%,(b)\t\r\n%2C";
        let login = FtpLogin {
            time: 0,
            user: value.to_string(),
            reply_code: value.to_string(),
        };
        assert_eq!(
            login.to_string(),
            "(1970-01-01T00:00:00+00:00,a%25%2C%28b%29   %252C,a%25%2C%28b%29   %252C)"
        );
        let bytes = bincode::serialize(&login).unwrap();
        assert_eq!(bincode::deserialize::<FtpLogin>(&bytes).unwrap(), login);
        let raw = bincode::serialize(value).unwrap();
        assert_eq!(bytes.windows(raw.len()).filter(|w| *w == raw).count(), 2);
    }

    /// The largest value of a count and its column.
    const MAX_COUNT: (u64, &str) = (u64::MAX, "18446744073709551615");

    /// Values of `part` and their columns: the unknown value, then filled ones.
    const PARTS: [(u32, &str); 3] = [(1, "1"), (2, "2"), (u32::MAX, "4294967295")];

    #[test]
    fn test_ftp_part() {
        let existing = format!(
            "203.0.113.10\t21\t203.0.113.11\t21\t6\t1970-01-01T00:00:00.000006+00:00\t\
             30\t7\t8\t700\t800\tftp_user\tftp_pass\t{}",
            ftp_command()
        );
        for (part, column) in PARTS {
            let ftp = Ftp {
                part,
                ..fixtures::ftp()
            };
            let new_fields = bincode::serialize(&(part, &ftp.logins, ftp.omitted_logins)).unwrap();
            assert_new_fields(&ftp, &new_fields, &existing, &[column, "-", "0"]);
        }
    }

    #[test]
    fn test_nfs_part() {
        let existing = "198.51.100.20\t2049\t198.51.100.21\t2049\t6\t\
            1970-01-01T00:00:00.000011+00:00\t75\t17\t18\t1700\t1800\t/mnt/share/read.txt\t\
            /mnt/share/write.txt";
        for (part, column) in PARTS {
            let nfs = Nfs {
                part,
                ..fixtures::nfs()
            };
            let new_fields = bincode::serialize(&part).unwrap();
            assert_new_fields(&nfs, &new_fields, existing, &[column]);
        }
    }

    #[test]
    fn test_dcerpc_omitted_counts() {
        let existing = "127.0.0.1\t1234\t127.0.0.1\t135\t6\t1970-01-01T00:00:00.000001+00:00\t\
            100\t1\t1\t100\t100\t\
            (0,0883AFE11F5DC91191A408002B14A0FA,3,0,045D888AEB1CC9119FE808002B104860,2,0,0,0)\t0:0";
        // The two counts differ in every filled case, so that they cannot be swapped.
        for (contexts, requests) in [
            ((0, "0"), (0, "0")),
            ((3, "3"), (5, "5")),
            ((0, "0"), MAX_COUNT),
            (MAX_COUNT, (0, "0")),
        ] {
            let dcerpc = DceRpc {
                omitted_contexts: contexts.0,
                omitted_requests: requests.0,
                ..fixtures::dcerpc()
            };
            let new_fields =
                bincode::serialize(&(contexts.0, requests.0, "", 0_u64, [0_u8; 16], [0_u8; 16]))
                    .unwrap();
            assert_new_fields(
                &dcerpc,
                &new_fields,
                existing,
                &[
                    contexts.1,
                    requests.1,
                    "-",
                    "0",
                    "00000000000000000000000000000000",
                    "00000000000000000000000000000000",
                ],
            );
        }
    }

    #[test]
    fn test_ldap_omitted_operations() {
        let existing = "198.51.100.10\t389\t198.51.100.11\t389\t6\t\
            1970-01-01T00:00:00.000008+00:00\t45\t11\t12\t1100\t1200\t1\t3\tbindRequest\t\
            success\tdiagnostic\tcn=users,dc=example,dc=com\targ\t\
            1970-01-01T00:00:00.000008+00:00";
        for (omitted_operations, column) in [(0, "0"), (8, "8"), MAX_COUNT] {
            let ldap = Ldap {
                omitted_operations,
                ..fixtures::ldap()
            };
            let new_fields = bincode::serialize(&omitted_operations).unwrap();
            assert_new_fields(&ldap, &new_fields, existing, &[column]);
        }
    }

    #[test]
    fn test_mqtt_omitted_subscriptions() {
        let existing = "192.0.2.10\t1883\t192.0.2.11\t1883\t6\t\
            1970-01-01T00:00:00.000007+00:00\t40\t9\t10\t900\t1000\tMQTT\t5\tclient-id\t0\t\
            /topic\t0";
        for (omitted_subscriptions, column) in [(0, "0"), (6, "6"), MAX_COUNT] {
            let mqtt = Mqtt {
                omitted_subscriptions,
                ..fixtures::mqtt()
            };
            let new_fields = bincode::serialize(&omitted_subscriptions).unwrap();
            assert_new_fields(&mqtt, &new_fields, existing, &[column]);
        }
    }

    #[test]
    fn test_http_omitted_files() {
        let existing = format!(
            "192.168.1.1\t80\t192.168.1.2\t443\t6\t1970-01-01T00:00:01+00:00\t0\t1\t1\t100\t\
             200\tGET\texample.com\t/path\t-\t1.1\tMozilla\t100\t200\t200\tOK\t-\t-\t-\t-\t\
             text/html\t-\ta.txt\ttext/plain\t-\t-\t-\t-\t-\t-\t-\t-\t{SHA256_A}"
        );
        for (omitted_files, column) in [(0, "0"), (9, "9"), MAX_COUNT] {
            let http = Http {
                filenames: vec!["a.txt".to_string()],
                mime_types: vec!["text/plain".to_string()],
                file_sha256: vec![SHA256_A.to_string()],
                omitted_files,
                ..fixtures::http()
            };
            let new_fields = bincode::serialize(&omitted_files).unwrap();
            assert_new_fields(&http, &new_fields, &existing, &[column]);
        }
    }
}

use std::net::IpAddr;

use num_enum::{IntoPrimitive, TryFromPrimitive};
use serde::{Deserialize, Serialize};
use strum::IntoEnumIterator;
use strum_macros::{Display, EnumIter, EnumString};

use crate::{RawEventKind, publish::PcapFilter};

pub const STREAM_REQUEST_ALL_SENSOR: &str = "all";

#[derive(
    Clone,
    Copy,
    Debug,
    Deserialize,
    Eq,
    IntoPrimitive,
    PartialEq,
    Serialize,
    TryFromPrimitive,
    EnumString,
    Display,
    EnumIter,
)]
#[repr(u32)]
#[strum(serialize_all = "snake_case")]
pub enum RequestStreamRecord {
    Conn = 0,
    Dns = 1,
    Rdp = 2,
    Http = 3,
    Log = 4,
    Smtp = 5,
    Ntlm = 6,
    Kerberos = 7,
    Ssh = 8,
    #[strum(serialize = "dce rpc")]
    DceRpc = 9,
    Pcap = 10,
    Ftp = 11,
    Mqtt = 12,
    Ldap = 13,
    Tls = 14,
    Smb = 15,
    Nfs = 16,
    Bootp = 17,
    Dhcp = 18,
    Radius = 19,
    MalformedDns = 20,
    Icmp = 21,

    // sysmon
    FileCreate = 31,
    FileDelete = 32,

    Arp = 22,

    EndpointHostState = 33,
    /// A `TcpSyn` stream record.
    TcpSyn = 34,
    /// A `Mdns` stream record.
    Mdns = 35,
    /// A `Nbns` stream record.
    Nbns = 36,
    /// A `Ssdp` stream record.
    Ssdp = 37,
    /// A `Dhcpv6` stream record.
    Dhcpv6 = 38,
    /// A `Llmnr` stream record.
    Llmnr = 39,

    // sysmon (host record kinds forwarded in real time)
    /// A `ProcessCreate` stream record.
    ProcessCreate = 40,
    /// A `FileCreateTime` stream record.
    FileCreateTime = 41,
    /// A `NetworkConnect` stream record.
    NetworkConnect = 42,
    /// A `ProcessTerminate` stream record.
    ProcessTerminate = 43,
    /// An `ImageLoad` stream record.
    ImageLoad = 44,
    /// A `RegistryValueSet` stream record.
    RegistryValueSet = 45,
    /// A `RegistryKeyRename` stream record.
    RegistryKeyRename = 46,
    /// A `FileCreateStreamHash` stream record.
    FileCreateStreamHash = 47,
    /// A `PipeEvent` stream record.
    PipeEvent = 48,
    /// A `DnsQuery` stream record.
    DnsQuery = 49,
    /// A `ProcessTamper` stream record.
    ProcessTamper = 50,
    /// A `FileDeleteDetected` stream record.
    FileDeleteDetected = 51,
    /// A `DriverLoad` stream record.
    DriverLoad = 52,
    /// A `CreateRemoteThread` stream record.
    CreateRemoteThread = 53,
    /// A `RawAccessRead` stream record.
    RawAccessRead = 54,
    /// A `ProcessAccess` stream record.
    ProcessAccess = 55,
    /// A `RegistryObjectAddDel` stream record.
    RegistryObjectAddDel = 56,
    /// A `SysmonServiceStateChange` stream record.
    SysmonServiceStateChange = 57,
    /// A `SysmonConfigChange` stream record.
    SysmonConfigChange = 58,
    /// A `SysmonError` stream record.
    SysmonError = 59,

    // endpoint logs and AMSI. The names carry the `endpoint_` prefix of the
    // matching `RawEventKind` names.
    /// A `WindowsEventLog` stream record.
    #[strum(serialize = "endpoint_windows_event_log")]
    WindowsEventLog = 60,
    /// A `Journald` stream record.
    #[strum(serialize = "endpoint_journald")]
    Journald = 61,
    /// An `Auditd` stream record.
    #[strum(serialize = "endpoint_auditd")]
    Auditd = 62,
    /// An `Amsi` stream record.
    #[strum(serialize = "endpoint_amsi")]
    Amsi = 63,
    /// An endpoint verdict stream record.
    EndpointVerdict = 64,
    /// An `Ndp` stream record.
    Ndp = 65,

    // macOS endpoint records, named like the matching `RawEventKind`.
    /// A `MacosProcessExec` stream record.
    #[strum(serialize = "endpoint_macos_process_exec")]
    MacosProcessExec = 66,
    /// A `MacosProcessExit` stream record.
    #[strum(serialize = "endpoint_macos_process_exit")]
    MacosProcessExit = 67,
    /// A `MacosFile` stream record.
    #[strum(serialize = "endpoint_macos_file")]
    MacosFile = 68,
    /// A `MacosNetwork` stream record.
    #[strum(serialize = "endpoint_macos_network")]
    MacosNetwork = 69,
    /// A `MacosEvent` stream record.
    #[strum(serialize = "endpoint_macos_event")]
    MacosEvent = 70,
}

impl RequestStreamRecord {
    #[must_use]
    pub fn all() -> Vec<RequestStreamRecord> {
        RequestStreamRecord::iter().collect()
    }

    /// Returns the [`RawEventKind`] describing the same raw event as this
    /// record type.
    ///
    /// The two enums use different discriminants for the same events, so
    /// this maps by meaning rather than by number: `FileCreate` (31) maps to
    /// [`RawEventKind::FileCreate`] (41), and `FileDelete` (32) to
    /// [`RawEventKind::FileDelete`] (53). The other host record kinds map
    /// the same way to the [`RawEventKind`] of the same name.
    ///
    /// Returns `None` for [`RequestStreamRecord::Pcap`], which has no raw
    /// event counterpart.
    #[must_use]
    pub fn raw_event_kind(self) -> Option<RawEventKind> {
        // No wildcard arm: a new variant must not compile until its mapping
        // is written here.
        match self {
            RequestStreamRecord::Conn => Some(RawEventKind::Conn),
            RequestStreamRecord::Dns => Some(RawEventKind::Dns),
            RequestStreamRecord::Rdp => Some(RawEventKind::Rdp),
            RequestStreamRecord::Http => Some(RawEventKind::Http),
            RequestStreamRecord::Log => Some(RawEventKind::Log),
            RequestStreamRecord::Smtp => Some(RawEventKind::Smtp),
            RequestStreamRecord::Ntlm => Some(RawEventKind::Ntlm),
            RequestStreamRecord::Kerberos => Some(RawEventKind::Kerberos),
            RequestStreamRecord::Ssh => Some(RawEventKind::Ssh),
            RequestStreamRecord::DceRpc => Some(RawEventKind::DceRpc),
            RequestStreamRecord::Pcap => None,
            RequestStreamRecord::Ftp => Some(RawEventKind::Ftp),
            RequestStreamRecord::Mqtt => Some(RawEventKind::Mqtt),
            RequestStreamRecord::Ldap => Some(RawEventKind::Ldap),
            RequestStreamRecord::Tls => Some(RawEventKind::Tls),
            RequestStreamRecord::Smb => Some(RawEventKind::Smb),
            RequestStreamRecord::Nfs => Some(RawEventKind::Nfs),
            RequestStreamRecord::Bootp => Some(RawEventKind::Bootp),
            RequestStreamRecord::Dhcp => Some(RawEventKind::Dhcp),
            RequestStreamRecord::Radius => Some(RawEventKind::Radius),
            RequestStreamRecord::MalformedDns => Some(RawEventKind::MalformedDns),
            RequestStreamRecord::Icmp => Some(RawEventKind::Icmp),
            RequestStreamRecord::FileCreate => Some(RawEventKind::FileCreate),
            RequestStreamRecord::FileDelete => Some(RawEventKind::FileDelete),
            RequestStreamRecord::Arp => Some(RawEventKind::Arp),
            RequestStreamRecord::EndpointHostState => Some(RawEventKind::HostState),
            RequestStreamRecord::TcpSyn => Some(RawEventKind::TcpSyn),
            RequestStreamRecord::Mdns => Some(RawEventKind::Mdns),
            RequestStreamRecord::Nbns => Some(RawEventKind::Nbns),
            RequestStreamRecord::Ssdp => Some(RawEventKind::Ssdp),
            RequestStreamRecord::Dhcpv6 => Some(RawEventKind::Dhcpv6),
            RequestStreamRecord::Llmnr => Some(RawEventKind::Llmnr),
            RequestStreamRecord::ProcessCreate => Some(RawEventKind::ProcessCreate),
            RequestStreamRecord::FileCreateTime => Some(RawEventKind::FileCreateTime),
            RequestStreamRecord::NetworkConnect => Some(RawEventKind::NetworkConnect),
            RequestStreamRecord::ProcessTerminate => Some(RawEventKind::ProcessTerminate),
            RequestStreamRecord::ImageLoad => Some(RawEventKind::ImageLoad),
            RequestStreamRecord::RegistryValueSet => Some(RawEventKind::RegistryValueSet),
            RequestStreamRecord::RegistryKeyRename => Some(RawEventKind::RegistryKeyRename),
            RequestStreamRecord::FileCreateStreamHash => Some(RawEventKind::FileCreateStreamHash),
            RequestStreamRecord::PipeEvent => Some(RawEventKind::PipeEvent),
            RequestStreamRecord::DnsQuery => Some(RawEventKind::DnsQuery),
            RequestStreamRecord::ProcessTamper => Some(RawEventKind::ProcessTamper),
            RequestStreamRecord::FileDeleteDetected => Some(RawEventKind::FileDeleteDetected),
            RequestStreamRecord::DriverLoad => Some(RawEventKind::DriverLoad),
            RequestStreamRecord::CreateRemoteThread => Some(RawEventKind::CreateRemoteThread),
            RequestStreamRecord::RawAccessRead => Some(RawEventKind::RawAccessRead),
            RequestStreamRecord::ProcessAccess => Some(RawEventKind::ProcessAccess),
            RequestStreamRecord::RegistryObjectAddDel => Some(RawEventKind::RegistryObjectAddDel),
            RequestStreamRecord::SysmonServiceStateChange => {
                Some(RawEventKind::SysmonServiceStateChange)
            }
            RequestStreamRecord::SysmonConfigChange => Some(RawEventKind::SysmonConfigChange),
            RequestStreamRecord::SysmonError => Some(RawEventKind::SysmonError),
            RequestStreamRecord::WindowsEventLog => Some(RawEventKind::WindowsEventLog),
            RequestStreamRecord::Journald => Some(RawEventKind::Journald),
            RequestStreamRecord::Auditd => Some(RawEventKind::Auditd),
            RequestStreamRecord::Amsi => Some(RawEventKind::Amsi),
            RequestStreamRecord::EndpointVerdict => Some(RawEventKind::EndpointVerdict),
            RequestStreamRecord::Ndp => Some(RawEventKind::Ndp),
            RequestStreamRecord::MacosProcessExec => Some(RawEventKind::MacosProcessExec),
            RequestStreamRecord::MacosProcessExit => Some(RawEventKind::MacosProcessExit),
            RequestStreamRecord::MacosFile => Some(RawEventKind::MacosFile),
            RequestStreamRecord::MacosNetwork => Some(RawEventKind::MacosNetwork),
            RequestStreamRecord::MacosEvent => Some(RawEventKind::MacosEvent),
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[allow(clippy::module_name_repetitions)]
pub struct RequestSemiSupervisedStream {
    pub start: i64,
    pub sensor: Option<Vec<String>>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[allow(clippy::module_name_repetitions)]
pub struct RequestTimeSeriesGeneratorStream {
    pub start: i64,
    /// The policy id and the order of the request, in the form
    /// `<policy id>/<order>`, for example `7/0`: two `u32` numbers, each
    /// written in decimal digits only, separated by one `/`.
    ///
    /// The order tells apart the requests of one policy. The requester chooses
    /// it, and this crate gives it no further meaning.
    ///
    /// Giganto returns this text verbatim as the stream start message. The
    /// form is not checked when a request is built or received, but a
    /// requester must send it to be able to read the start message with
    /// [`receive_time_series_generator_stream_start_message`].
    ///
    /// [`receive_time_series_generator_stream_start_message`]: super::receive_time_series_generator_stream_start_message
    pub id: String,
    pub src_ip: Option<IpAddr>,
    pub dst_ip: Option<IpAddr>,
    pub sensor: Option<String>,
}

/// A unified payload enum that encapsulates all stream request types.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub enum StreamRequestPayload {
    /// Request for semi-supervised stream with record type
    SemiSupervised {
        record_type: RequestStreamRecord,
        request: RequestSemiSupervisedStream,
    },
    /// Request for time series generator stream with record type
    TimeSeriesGenerator {
        record_type: RequestStreamRecord,
        request: RequestTimeSeriesGeneratorStream,
    },
    /// Request for pcap extraction
    PcapExtraction { filter: Vec<PcapFilter> },
}

impl StreamRequestPayload {
    /// Get the record type for this request
    /// Returns `None` for `PcapExtractRequest` as it doesn't have a specific record type
    #[must_use]
    pub fn record_type(&self) -> Option<RequestStreamRecord> {
        match self {
            StreamRequestPayload::TimeSeriesGenerator { record_type, .. }
            | StreamRequestPayload::SemiSupervised { record_type, .. } => Some(*record_type),
            StreamRequestPayload::PcapExtraction { .. } => None,
        }
    }

    /// Create a new semi-supervised stream request
    #[must_use]
    pub fn new_semi_supervised(
        record_type: RequestStreamRecord,
        request: RequestSemiSupervisedStream,
    ) -> Self {
        StreamRequestPayload::SemiSupervised {
            record_type,
            request,
        }
    }

    /// Create a new time series generator stream request
    #[must_use]
    pub fn new_time_series_generator(
        record_type: RequestStreamRecord,
        request: RequestTimeSeriesGeneratorStream,
    ) -> Self {
        StreamRequestPayload::TimeSeriesGenerator {
            record_type,
            request,
        }
    }

    /// Create a new pcap extract request
    #[must_use]
    pub fn new_pcap_extraction(filter: Vec<PcapFilter>) -> Self {
        StreamRequestPayload::PcapExtraction { filter }
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn test_node_stream_record_type() {
    use std::str::FromStr;

    // test RequestStreamRecord
    assert_eq!(
        RequestStreamRecord::Conn,
        RequestStreamRecord::from_str("conn").unwrap()
    );
    assert_eq!(RequestStreamRecord::Conn.to_string(), "conn");

    assert_eq!(
        RequestStreamRecord::Dns,
        RequestStreamRecord::from_str("dns").unwrap()
    );
    assert_eq!(RequestStreamRecord::Dns.to_string(), "dns");

    assert_eq!(
        RequestStreamRecord::Rdp,
        RequestStreamRecord::from_str("rdp").unwrap()
    );
    assert_eq!(RequestStreamRecord::Rdp.to_string(), "rdp");

    assert_eq!(
        RequestStreamRecord::Http,
        RequestStreamRecord::from_str("http").unwrap()
    );
    assert_eq!(RequestStreamRecord::Http.to_string(), "http");

    assert_eq!(
        RequestStreamRecord::Log,
        RequestStreamRecord::from_str("log").unwrap()
    );
    assert_eq!(RequestStreamRecord::Log.to_string(), "log");

    assert_eq!(
        RequestStreamRecord::Smtp,
        RequestStreamRecord::from_str("smtp").unwrap()
    );
    assert_eq!(RequestStreamRecord::Smtp.to_string(), "smtp");

    assert_eq!(
        RequestStreamRecord::Ntlm,
        RequestStreamRecord::from_str("ntlm").unwrap()
    );
    assert_eq!(RequestStreamRecord::Ntlm.to_string(), "ntlm");

    assert_eq!(
        RequestStreamRecord::Kerberos,
        RequestStreamRecord::from_str("kerberos").unwrap()
    );
    assert_eq!(RequestStreamRecord::Kerberos.to_string(), "kerberos");

    assert_eq!(
        RequestStreamRecord::Ssh,
        RequestStreamRecord::from_str("ssh").unwrap()
    );
    assert_eq!(RequestStreamRecord::Ssh.to_string(), "ssh");

    assert_eq!(
        RequestStreamRecord::DceRpc,
        RequestStreamRecord::from_str("dce rpc").unwrap(),
    );
    assert_eq!(RequestStreamRecord::DceRpc.to_string(), "dce rpc");

    assert_eq!(
        RequestStreamRecord::Pcap,
        RequestStreamRecord::from_str("pcap").unwrap()
    );
    assert_eq!(RequestStreamRecord::Pcap.to_string(), "pcap");

    assert_eq!(
        RequestStreamRecord::Ftp,
        RequestStreamRecord::from_str("ftp").unwrap()
    );
    assert_eq!(RequestStreamRecord::Ftp.to_string(), "ftp");

    assert_eq!(
        RequestStreamRecord::Mqtt,
        RequestStreamRecord::from_str("mqtt").unwrap()
    );
    assert_eq!(RequestStreamRecord::Mqtt.to_string(), "mqtt");

    assert_eq!(
        RequestStreamRecord::Ldap,
        RequestStreamRecord::from_str("ldap").unwrap()
    );
    assert_eq!(RequestStreamRecord::Ldap.to_string(), "ldap");

    assert_eq!(
        RequestStreamRecord::Tls,
        RequestStreamRecord::from_str("tls").unwrap()
    );
    assert_eq!(RequestStreamRecord::Tls.to_string(), "tls");

    assert_eq!(
        RequestStreamRecord::Smb,
        RequestStreamRecord::from_str("smb").unwrap()
    );
    assert_eq!(RequestStreamRecord::Smb.to_string(), "smb");

    assert_eq!(
        RequestStreamRecord::Nfs,
        RequestStreamRecord::from_str("nfs").unwrap()
    );
    assert_eq!(RequestStreamRecord::Nfs.to_string(), "nfs");

    assert_eq!(
        RequestStreamRecord::Bootp,
        RequestStreamRecord::from_str("bootp").unwrap()
    );
    assert_eq!(RequestStreamRecord::Bootp.to_string(), "bootp");

    assert_eq!(
        RequestStreamRecord::Dhcp,
        RequestStreamRecord::from_str("dhcp").unwrap()
    );
    assert_eq!(RequestStreamRecord::Dhcp.to_string(), "dhcp");

    assert_eq!(
        RequestStreamRecord::Radius,
        RequestStreamRecord::from_str("radius").unwrap()
    );
    assert_eq!(RequestStreamRecord::Radius.to_string(), "radius");

    assert_eq!(
        RequestStreamRecord::MalformedDns,
        RequestStreamRecord::from_str("malformed_dns").unwrap()
    );
    assert_eq!(
        RequestStreamRecord::MalformedDns.to_string(),
        "malformed_dns"
    );

    assert_eq!(
        RequestStreamRecord::Icmp,
        RequestStreamRecord::from_str("icmp").unwrap()
    );
    assert_eq!(RequestStreamRecord::Icmp.to_string(), "icmp");

    assert_eq!(
        RequestStreamRecord::FileCreate,
        RequestStreamRecord::from_str("file_create").unwrap(),
    );
    assert_eq!(RequestStreamRecord::FileCreate.to_string(), "file_create");

    assert_eq!(
        RequestStreamRecord::FileDelete,
        RequestStreamRecord::from_str("file_delete").unwrap(),
    );
    assert_eq!(RequestStreamRecord::FileDelete.to_string(), "file_delete");

    assert_eq!(
        RequestStreamRecord::Arp,
        RequestStreamRecord::from_str("arp").unwrap(),
    );
    assert_eq!(RequestStreamRecord::Arp.to_string(), "arp");

    assert_eq!(
        RequestStreamRecord::EndpointHostState,
        RequestStreamRecord::from_str("endpoint_host_state").unwrap(),
    );
    assert_eq!(
        RequestStreamRecord::EndpointHostState.to_string(),
        "endpoint_host_state"
    );

    for (record, name) in [
        (RequestStreamRecord::TcpSyn, "tcp_syn"),
        (RequestStreamRecord::Mdns, "mdns"),
        (RequestStreamRecord::Nbns, "nbns"),
        (RequestStreamRecord::Ssdp, "ssdp"),
        (RequestStreamRecord::Dhcpv6, "dhcpv6"),
        (RequestStreamRecord::Llmnr, "llmnr"),
        (RequestStreamRecord::ProcessCreate, "process_create"),
        (RequestStreamRecord::FileCreateTime, "file_create_time"),
        (RequestStreamRecord::NetworkConnect, "network_connect"),
        (RequestStreamRecord::ProcessTerminate, "process_terminate"),
        (RequestStreamRecord::ImageLoad, "image_load"),
        (RequestStreamRecord::RegistryValueSet, "registry_value_set"),
        (
            RequestStreamRecord::RegistryKeyRename,
            "registry_key_rename",
        ),
        (
            RequestStreamRecord::FileCreateStreamHash,
            "file_create_stream_hash",
        ),
        (RequestStreamRecord::PipeEvent, "pipe_event"),
        (RequestStreamRecord::DnsQuery, "dns_query"),
        (RequestStreamRecord::ProcessTamper, "process_tamper"),
        (
            RequestStreamRecord::FileDeleteDetected,
            "file_delete_detected",
        ),
        (RequestStreamRecord::DriverLoad, "driver_load"),
        (
            RequestStreamRecord::CreateRemoteThread,
            "create_remote_thread",
        ),
        (RequestStreamRecord::RawAccessRead, "raw_access_read"),
        (RequestStreamRecord::ProcessAccess, "process_access"),
        (
            RequestStreamRecord::RegistryObjectAddDel,
            "registry_object_add_del",
        ),
        (
            RequestStreamRecord::SysmonServiceStateChange,
            "sysmon_service_state_change",
        ),
        (
            RequestStreamRecord::SysmonConfigChange,
            "sysmon_config_change",
        ),
        (RequestStreamRecord::SysmonError, "sysmon_error"),
        (
            RequestStreamRecord::WindowsEventLog,
            "endpoint_windows_event_log",
        ),
        (RequestStreamRecord::Journald, "endpoint_journald"),
        (RequestStreamRecord::Auditd, "endpoint_auditd"),
        (RequestStreamRecord::Amsi, "endpoint_amsi"),
        (RequestStreamRecord::EndpointVerdict, "endpoint_verdict"),
        (RequestStreamRecord::Ndp, "ndp"),
        (
            RequestStreamRecord::MacosProcessExec,
            "endpoint_macos_process_exec",
        ),
        (
            RequestStreamRecord::MacosProcessExit,
            "endpoint_macos_process_exit",
        ),
        (RequestStreamRecord::MacosFile, "endpoint_macos_file"),
        (RequestStreamRecord::MacosNetwork, "endpoint_macos_network"),
        (RequestStreamRecord::MacosEvent, "endpoint_macos_event"),
    ] {
        assert_eq!(RequestStreamRecord::from_str(name).unwrap(), record);
        assert_eq!(record.to_string(), name);
        assert!(RequestStreamRecord::all().contains(&record));
    }

    let all_request_stream_records = RequestStreamRecord::all();
    assert_eq!(all_request_stream_records.len(), 63);
    assert_eq!(
        all_request_stream_records.last(),
        Some(&RequestStreamRecord::MacosEvent)
    );
    assert_eq!(
        all_request_stream_records.first(),
        Some(&RequestStreamRecord::Conn)
    );
}

#[test]
fn test_pcap_extract_request_payload() {
    use std::net::IpAddr;

    use crate::ingest::network::CaptureOrigin;

    let pcap_filters = vec![
        PcapFilter {
            start_time: 1_234_567_890,
            sensor: "sensor1".to_string(),
            src_addr: IpAddr::V4([192, 168, 1, 1].into()),
            src_port: 80,
            dst_addr: IpAddr::V4([192, 168, 1, 2].into()),
            dst_port: 443,
            proto: 6, // TCP
            end_time: 1_234_567_950,
            origin: None,
        },
        PcapFilter {
            start_time: 1_234_567_900,
            sensor: "sensor2".to_string(),
            src_addr: IpAddr::V6("::1".parse().unwrap()),
            src_port: 22,
            dst_addr: IpAddr::V6("::2".parse().unwrap()),
            dst_port: 2222,
            proto: 6, // TCP
            end_time: 1_234_567_960,
            origin: Some(CaptureOrigin {
                input_port: "0000:3b:00.0".to_string(),
                channel_vlan: Some(100),
                vlan: None,
            }),
        },
    ];

    let payload = StreamRequestPayload::new_pcap_extraction(pcap_filters.clone());

    // The variant index and the bare filters pin the encoding.
    assert_eq!(
        bincode::serialize(&payload).unwrap(),
        bincode::serialize(&(2_u32, pcap_filters)).unwrap()
    );

    // Test that record_type returns None for PcapExtractRequest
    assert_eq!(payload.record_type(), None);

    // Test pattern matching
    match payload {
        StreamRequestPayload::PcapExtraction { filter } => {
            assert_eq!(filter.len(), 2);
            assert_eq!(filter[0].sensor, "sensor1");
            assert_eq!(filter[1].sensor, "sensor2");
        }
        _ => panic!("Expected PcapExtractRequest variant"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_record_type_all() {
        let all = RequestStreamRecord::all();
        assert!(all.contains(&RequestStreamRecord::Conn));
        assert!(all.contains(&RequestStreamRecord::Dns));
        assert!(all.contains(&RequestStreamRecord::FileCreate));
        assert!(all.contains(&RequestStreamRecord::Arp));
        assert!(all.contains(&RequestStreamRecord::EndpointHostState));

        // The host record kinds are appended after every earlier variant,
        // in this order.
        let host_kinds = [
            RequestStreamRecord::ProcessCreate,
            RequestStreamRecord::FileCreateTime,
            RequestStreamRecord::NetworkConnect,
            RequestStreamRecord::ProcessTerminate,
            RequestStreamRecord::ImageLoad,
            RequestStreamRecord::RegistryValueSet,
            RequestStreamRecord::RegistryKeyRename,
            RequestStreamRecord::FileCreateStreamHash,
            RequestStreamRecord::PipeEvent,
            RequestStreamRecord::DnsQuery,
            RequestStreamRecord::ProcessTamper,
            RequestStreamRecord::FileDeleteDetected,
            RequestStreamRecord::DriverLoad,
            RequestStreamRecord::CreateRemoteThread,
            RequestStreamRecord::RawAccessRead,
            RequestStreamRecord::ProcessAccess,
            RequestStreamRecord::RegistryObjectAddDel,
            RequestStreamRecord::SysmonServiceStateChange,
            RequestStreamRecord::SysmonConfigChange,
            RequestStreamRecord::SysmonError,
            RequestStreamRecord::WindowsEventLog,
            RequestStreamRecord::Journald,
            RequestStreamRecord::Auditd,
            RequestStreamRecord::Amsi,
            RequestStreamRecord::EndpointVerdict,
            RequestStreamRecord::Ndp,
            RequestStreamRecord::MacosProcessExec,
            RequestStreamRecord::MacosProcessExit,
            RequestStreamRecord::MacosFile,
            RequestStreamRecord::MacosNetwork,
            RequestStreamRecord::MacosEvent,
        ];
        let tail = all
            .get(all.len() - host_kinds.len()..)
            .expect("all() holds at least the host record kinds");
        assert_eq!(tail, host_kinds);
    }

    #[test]
    fn test_stream_request_payload_record_type() {
        let req = RequestSemiSupervisedStream {
            start: 0,
            sensor: None,
        };
        let payload = StreamRequestPayload::new_semi_supervised(RequestStreamRecord::Conn, req);
        assert_eq!(payload.record_type(), Some(RequestStreamRecord::Conn));

        let payload = StreamRequestPayload::new_pcap_extraction(vec![]);
        assert_eq!(payload.record_type(), None);
    }

    #[test]
    // The expected table lists every variant, so its length tracks the enum.
    #[allow(clippy::too_many_lines)]
    fn test_raw_event_kind() {
        let expected = [
            (RequestStreamRecord::Conn, Some(RawEventKind::Conn)),
            (RequestStreamRecord::Dns, Some(RawEventKind::Dns)),
            (RequestStreamRecord::Rdp, Some(RawEventKind::Rdp)),
            (RequestStreamRecord::Http, Some(RawEventKind::Http)),
            (RequestStreamRecord::Log, Some(RawEventKind::Log)),
            (RequestStreamRecord::Smtp, Some(RawEventKind::Smtp)),
            (RequestStreamRecord::Ntlm, Some(RawEventKind::Ntlm)),
            (RequestStreamRecord::Kerberos, Some(RawEventKind::Kerberos)),
            (RequestStreamRecord::Ssh, Some(RawEventKind::Ssh)),
            (RequestStreamRecord::DceRpc, Some(RawEventKind::DceRpc)),
            (RequestStreamRecord::Pcap, None),
            (RequestStreamRecord::Ftp, Some(RawEventKind::Ftp)),
            (RequestStreamRecord::Mqtt, Some(RawEventKind::Mqtt)),
            (RequestStreamRecord::Ldap, Some(RawEventKind::Ldap)),
            (RequestStreamRecord::Tls, Some(RawEventKind::Tls)),
            (RequestStreamRecord::Smb, Some(RawEventKind::Smb)),
            (RequestStreamRecord::Nfs, Some(RawEventKind::Nfs)),
            (RequestStreamRecord::Bootp, Some(RawEventKind::Bootp)),
            (RequestStreamRecord::Dhcp, Some(RawEventKind::Dhcp)),
            (RequestStreamRecord::Radius, Some(RawEventKind::Radius)),
            (
                RequestStreamRecord::MalformedDns,
                Some(RawEventKind::MalformedDns),
            ),
            (RequestStreamRecord::Icmp, Some(RawEventKind::Icmp)),
            (
                RequestStreamRecord::FileCreate,
                Some(RawEventKind::FileCreate),
            ),
            (
                RequestStreamRecord::FileDelete,
                Some(RawEventKind::FileDelete),
            ),
            (RequestStreamRecord::Arp, Some(RawEventKind::Arp)),
            (
                RequestStreamRecord::EndpointHostState,
                Some(RawEventKind::HostState),
            ),
            (RequestStreamRecord::TcpSyn, Some(RawEventKind::TcpSyn)),
            (RequestStreamRecord::Mdns, Some(RawEventKind::Mdns)),
            (RequestStreamRecord::Nbns, Some(RawEventKind::Nbns)),
            (RequestStreamRecord::Ssdp, Some(RawEventKind::Ssdp)),
            (RequestStreamRecord::Dhcpv6, Some(RawEventKind::Dhcpv6)),
            (RequestStreamRecord::Llmnr, Some(RawEventKind::Llmnr)),
            (
                RequestStreamRecord::ProcessCreate,
                Some(RawEventKind::ProcessCreate),
            ),
            (
                RequestStreamRecord::FileCreateTime,
                Some(RawEventKind::FileCreateTime),
            ),
            (
                RequestStreamRecord::NetworkConnect,
                Some(RawEventKind::NetworkConnect),
            ),
            (
                RequestStreamRecord::ProcessTerminate,
                Some(RawEventKind::ProcessTerminate),
            ),
            (
                RequestStreamRecord::ImageLoad,
                Some(RawEventKind::ImageLoad),
            ),
            (
                RequestStreamRecord::RegistryValueSet,
                Some(RawEventKind::RegistryValueSet),
            ),
            (
                RequestStreamRecord::RegistryKeyRename,
                Some(RawEventKind::RegistryKeyRename),
            ),
            (
                RequestStreamRecord::FileCreateStreamHash,
                Some(RawEventKind::FileCreateStreamHash),
            ),
            (
                RequestStreamRecord::PipeEvent,
                Some(RawEventKind::PipeEvent),
            ),
            (RequestStreamRecord::DnsQuery, Some(RawEventKind::DnsQuery)),
            (
                RequestStreamRecord::ProcessTamper,
                Some(RawEventKind::ProcessTamper),
            ),
            (
                RequestStreamRecord::FileDeleteDetected,
                Some(RawEventKind::FileDeleteDetected),
            ),
            (
                RequestStreamRecord::DriverLoad,
                Some(RawEventKind::DriverLoad),
            ),
            (
                RequestStreamRecord::CreateRemoteThread,
                Some(RawEventKind::CreateRemoteThread),
            ),
            (
                RequestStreamRecord::RawAccessRead,
                Some(RawEventKind::RawAccessRead),
            ),
            (
                RequestStreamRecord::ProcessAccess,
                Some(RawEventKind::ProcessAccess),
            ),
            (
                RequestStreamRecord::RegistryObjectAddDel,
                Some(RawEventKind::RegistryObjectAddDel),
            ),
            (
                RequestStreamRecord::SysmonServiceStateChange,
                Some(RawEventKind::SysmonServiceStateChange),
            ),
            (
                RequestStreamRecord::SysmonConfigChange,
                Some(RawEventKind::SysmonConfigChange),
            ),
            (
                RequestStreamRecord::SysmonError,
                Some(RawEventKind::SysmonError),
            ),
            (
                RequestStreamRecord::WindowsEventLog,
                Some(RawEventKind::WindowsEventLog),
            ),
            (RequestStreamRecord::Journald, Some(RawEventKind::Journald)),
            (RequestStreamRecord::Auditd, Some(RawEventKind::Auditd)),
            (RequestStreamRecord::Amsi, Some(RawEventKind::Amsi)),
            (
                RequestStreamRecord::EndpointVerdict,
                Some(RawEventKind::EndpointVerdict),
            ),
            (RequestStreamRecord::Ndp, Some(RawEventKind::Ndp)),
            (
                RequestStreamRecord::MacosProcessExec,
                Some(RawEventKind::MacosProcessExec),
            ),
            (
                RequestStreamRecord::MacosProcessExit,
                Some(RawEventKind::MacosProcessExit),
            ),
            (
                RequestStreamRecord::MacosFile,
                Some(RawEventKind::MacosFile),
            ),
            (
                RequestStreamRecord::MacosNetwork,
                Some(RawEventKind::MacosNetwork),
            ),
            (
                RequestStreamRecord::MacosEvent,
                Some(RawEventKind::MacosEvent),
            ),
        ];

        // Every variant must have exactly one expected entry, so a variant
        // added later fails here until the table covers it.
        let all = RequestStreamRecord::all();
        assert_eq!(expected.len(), all.len());
        for record in all {
            let entries: Vec<_> = expected.iter().filter(|(r, _)| *r == record).collect();
            assert_eq!(
                entries.len(),
                1,
                "expected exactly one entry for {record:?}"
            );
            let (_, kind) = entries[0];
            assert_eq!(record.raw_event_kind(), *kind, "mapping for {record:?}");
        }

        // ETW has no stream variant.
        assert!(
            RequestStreamRecord::all()
                .into_iter()
                .all(|record| record.raw_event_kind() != Some(RawEventKind::Etw))
        );

        // The sysmon kinds map by meaning, not by discriminant.
        assert_eq!(u32::from(RequestStreamRecord::FileCreate), 31);
        assert_eq!(u32::from(RawEventKind::FileCreate), 41);
        assert_eq!(u32::from(RequestStreamRecord::FileDelete), 32);
        assert_eq!(u32::from(RawEventKind::FileDelete), 53);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn test_stream_request_wire_contract() {
        // Literal bincode indices pin declaration order independently of numeric kinds.
        let expected = [
            (RequestStreamRecord::Conn, 0, [0, 0, 0, 0]),
            (RequestStreamRecord::Dns, 1, [1, 0, 0, 0]),
            (RequestStreamRecord::Rdp, 2, [2, 0, 0, 0]),
            (RequestStreamRecord::Http, 3, [3, 0, 0, 0]),
            (RequestStreamRecord::Log, 4, [4, 0, 0, 0]),
            (RequestStreamRecord::Smtp, 5, [5, 0, 0, 0]),
            (RequestStreamRecord::Ntlm, 6, [6, 0, 0, 0]),
            (RequestStreamRecord::Kerberos, 7, [7, 0, 0, 0]),
            (RequestStreamRecord::Ssh, 8, [8, 0, 0, 0]),
            (RequestStreamRecord::DceRpc, 9, [9, 0, 0, 0]),
            (RequestStreamRecord::Pcap, 10, [10, 0, 0, 0]),
            (RequestStreamRecord::Ftp, 11, [11, 0, 0, 0]),
            (RequestStreamRecord::Mqtt, 12, [12, 0, 0, 0]),
            (RequestStreamRecord::Ldap, 13, [13, 0, 0, 0]),
            (RequestStreamRecord::Tls, 14, [14, 0, 0, 0]),
            (RequestStreamRecord::Smb, 15, [15, 0, 0, 0]),
            (RequestStreamRecord::Nfs, 16, [16, 0, 0, 0]),
            (RequestStreamRecord::Bootp, 17, [17, 0, 0, 0]),
            (RequestStreamRecord::Dhcp, 18, [18, 0, 0, 0]),
            (RequestStreamRecord::Radius, 19, [19, 0, 0, 0]),
            (RequestStreamRecord::MalformedDns, 20, [20, 0, 0, 0]),
            (RequestStreamRecord::Icmp, 21, [21, 0, 0, 0]),
            (RequestStreamRecord::FileCreate, 31, [22, 0, 0, 0]),
            (RequestStreamRecord::FileDelete, 32, [23, 0, 0, 0]),
            (RequestStreamRecord::Arp, 22, [24, 0, 0, 0]),
            (RequestStreamRecord::EndpointHostState, 33, [25, 0, 0, 0]),
            (RequestStreamRecord::TcpSyn, 34, [26, 0, 0, 0]),
            (RequestStreamRecord::Mdns, 35, [27, 0, 0, 0]),
            (RequestStreamRecord::Nbns, 36, [28, 0, 0, 0]),
            (RequestStreamRecord::Ssdp, 37, [29, 0, 0, 0]),
            (RequestStreamRecord::Dhcpv6, 38, [30, 0, 0, 0]),
            (RequestStreamRecord::Llmnr, 39, [31, 0, 0, 0]),
            (RequestStreamRecord::ProcessCreate, 40, [32, 0, 0, 0]),
            (RequestStreamRecord::FileCreateTime, 41, [33, 0, 0, 0]),
            (RequestStreamRecord::NetworkConnect, 42, [34, 0, 0, 0]),
            (RequestStreamRecord::ProcessTerminate, 43, [35, 0, 0, 0]),
            (RequestStreamRecord::ImageLoad, 44, [36, 0, 0, 0]),
            (RequestStreamRecord::RegistryValueSet, 45, [37, 0, 0, 0]),
            (RequestStreamRecord::RegistryKeyRename, 46, [38, 0, 0, 0]),
            (RequestStreamRecord::FileCreateStreamHash, 47, [39, 0, 0, 0]),
            (RequestStreamRecord::PipeEvent, 48, [40, 0, 0, 0]),
            (RequestStreamRecord::DnsQuery, 49, [41, 0, 0, 0]),
            (RequestStreamRecord::ProcessTamper, 50, [42, 0, 0, 0]),
            (RequestStreamRecord::FileDeleteDetected, 51, [43, 0, 0, 0]),
            (RequestStreamRecord::DriverLoad, 52, [44, 0, 0, 0]),
            (RequestStreamRecord::CreateRemoteThread, 53, [45, 0, 0, 0]),
            (RequestStreamRecord::RawAccessRead, 54, [46, 0, 0, 0]),
            (RequestStreamRecord::ProcessAccess, 55, [47, 0, 0, 0]),
            (RequestStreamRecord::RegistryObjectAddDel, 56, [48, 0, 0, 0]),
            (
                RequestStreamRecord::SysmonServiceStateChange,
                57,
                [49, 0, 0, 0],
            ),
            (RequestStreamRecord::SysmonConfigChange, 58, [50, 0, 0, 0]),
            (RequestStreamRecord::SysmonError, 59, [51, 0, 0, 0]),
            (RequestStreamRecord::WindowsEventLog, 60, [52, 0, 0, 0]),
            (RequestStreamRecord::Journald, 61, [53, 0, 0, 0]),
            (RequestStreamRecord::Auditd, 62, [54, 0, 0, 0]),
            (RequestStreamRecord::Amsi, 63, [55, 0, 0, 0]),
            (RequestStreamRecord::EndpointVerdict, 64, [56, 0, 0, 0]),
            (RequestStreamRecord::Ndp, 65, [57, 0, 0, 0]),
            (RequestStreamRecord::MacosProcessExec, 66, [58, 0, 0, 0]),
            (RequestStreamRecord::MacosProcessExit, 67, [59, 0, 0, 0]),
            (RequestStreamRecord::MacosFile, 68, [60, 0, 0, 0]),
            (RequestStreamRecord::MacosNetwork, 69, [61, 0, 0, 0]),
            (RequestStreamRecord::MacosEvent, 70, [62, 0, 0, 0]),
        ];
        assert_eq!(RequestStreamRecord::all().len(), expected.len());
        for (record, number, bytes) in expected {
            assert_eq!(u32::from(record), number);
            assert_eq!(RequestStreamRecord::try_from(number).unwrap(), record);
            assert_eq!(bincode::serialize(&record).unwrap(), bytes, "{record:?}");
            assert_eq!(
                bincode::deserialize::<RequestStreamRecord>(&bytes).unwrap(),
                record
            );

            let semi_supervised = StreamRequestPayload::new_semi_supervised(
                record,
                RequestSemiSupervisedStream {
                    start: 42,
                    sensor: Some(vec!["s".to_string()]),
                },
            );
            let semi_bytes = [
                &[0, 0, 0, 0][..], // SemiSupervised
                &bytes,
                &[
                    42, 0, 0, 0, 0, 0, 0, 0, // start
                    1, // Some(sensor)
                    1, 0, 0, 0, 0, 0, 0, 0, // one sensor
                    1, 0, 0, 0, 0, 0, 0, 0, 115, // "s"
                ],
            ]
            .concat();
            assert_eq!(
                bincode::serialize(&semi_supervised).unwrap(),
                semi_bytes,
                "{record:?}"
            );
            assert_eq!(
                bincode::deserialize::<StreamRequestPayload>(&semi_bytes).unwrap(),
                semi_supervised
            );

            let time_series = StreamRequestPayload::new_time_series_generator(
                record,
                RequestTimeSeriesGeneratorStream {
                    start: 42,
                    id: "i".to_string(),
                    src_ip: Some(IpAddr::from([192, 0, 2, 1])),
                    dst_ip: None,
                    sensor: Some("s".to_string()),
                },
            );
            let time_series_bytes = [
                &[1, 0, 0, 0][..], // TimeSeriesGenerator
                &bytes,
                &[
                    42, 0, 0, 0, 0, 0, 0, 0, // start
                    1, 0, 0, 0, 0, 0, 0, 0, 105, // "i"
                    1, 0, 0, 0, 0, 192, 0, 2, 1, // Some(IPv4)
                    0, // no destination IP
                    1, 1, 0, 0, 0, 0, 0, 0, 0, 115, // Some("s")
                ],
            ]
            .concat();
            assert_eq!(
                bincode::serialize(&time_series).unwrap(),
                time_series_bytes,
                "{record:?}"
            );
            assert_eq!(
                bincode::deserialize::<StreamRequestPayload>(&time_series_bytes).unwrap(),
                time_series
            );
        }
    }
}

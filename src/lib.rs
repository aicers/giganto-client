pub mod connection;
pub mod frame;
pub mod ingest;
pub mod publish;

pub use ingest::RFC3339_RANGE_DATA_FORMAT;
#[cfg(test)]
mod test;

use std::default::Default;

use num_enum::{IntoPrimitive, TryFromPrimitive};
use serde::{Deserialize, Serialize};
use strum_macros::{EnumString, IntoStaticStr};

/// A raw data type for sending/receiving raw events with Giganto server.
/// `RawEventKind` can be used in any communication modes (i.e. ingest, publish)
///
/// No kind may take the value of
/// [`PACKET_SOURCE_ANNOUNCEMENT_CODE`](ingest::packet_source::PACKET_SOURCE_ANNOUNCEMENT_CODE),
/// which opens a stream that carries no records.
#[derive(
    Default,
    Clone,
    Copy,
    Debug,
    Hash,
    Deserialize,
    Eq,
    IntoPrimitive,
    PartialEq,
    Serialize,
    TryFromPrimitive,
    EnumString,
    IntoStaticStr,
)]
#[repr(u32)]
#[non_exhaustive]
#[strum(serialize_all = "snake_case")]
pub enum RawEventKind {
    Conn = 0,
    Dns = 1,
    #[default]
    Log = 2,
    Http = 3,
    Rdp = 4,
    PeriodicTimeSeries = 5,
    Smtp = 6,
    Ntlm = 7,
    Kerberos = 8,
    Ssh = 9,
    #[strum(serialize = "dce_rpc", serialize = "dce rpc")]
    DceRpc = 10,
    Statistics = 11,
    OpLog = 12,
    Packet = 13,
    Ftp = 14,
    Mqtt = 15,
    Ldap = 16,
    Tls = 17,
    Smb = 18,
    Nfs = 19,
    SecuLog = 20,
    Bootp = 21,
    Dhcp = 22,
    Radius = 23,
    MalformedDns = 24,
    Icmp = 25,

    // Windows Sysmon
    ProcessCreate = 31,
    FileCreateTime = 32,
    NetworkConnect = 33,
    ProcessTerminate = 35,
    DriverLoad = 36,
    ImageLoad = 37,
    CreateRemoteThread = 38,
    RawAccessRead = 39,
    ProcessAccess = 40,
    FileCreate = 41,
    RegistryObjectAddDel = 42,
    RegistryValueSet = 43,
    RegistryKeyRename = 44,
    FileCreateStreamHash = 45,
    PipeEvent = 47,
    #[strum(serialize = "dns_query", serialize = "dns_event")]
    DnsQuery = 52,
    FileDelete = 53,
    ProcessTamper = 55,
    FileDeleteDetected = 56,

    Netflow5 = 60,
    Netflow9 = 61,

    // Endpoint logs. The names are set explicitly so that they never take
    // `windows_event_log`, `journald` or `auditd`, which operators use as
    // log kinds.
    #[strum(serialize = "endpoint_windows_event_log")]
    WindowsEventLog = 80,
    #[strum(serialize = "endpoint_journald")]
    Journald = 81,
    #[strum(serialize = "endpoint_auditd")]
    Auditd = 82,

    Arp = 70,

    #[strum(serialize = "endpoint_host_state")]
    HostState = 83,

    SysmonServiceStateChange = 34,
    SysmonConfigChange = 46,
    SysmonError = 285,
    #[strum(serialize = "endpoint_amsi")]
    Amsi = 84,
    #[strum(serialize = "endpoint_etw")]
    Etw = 85,
    /// A `TcpSyn` raw record.
    TcpSyn = 71,
    /// A `Mdns` raw record.
    Mdns = 72,
    /// A `Nbns` raw record.
    Nbns = 73,
    /// A `Ssdp` raw record.
    Ssdp = 74,
    /// A `Dhcpv6` raw record.
    Dhcpv6 = 75,
    /// A `Llmnr` raw record.
    Llmnr = 76,
    /// An endpoint rule verdict or per-minute summary.
    EndpointVerdict = 86,
    /// An `Ndp` raw record.
    Ndp = 77,

    // macOS endpoint records. The names are set explicitly so that the names
    // without the `endpoint_` prefix stay available as log kinds.
    /// A macOS process execution or fork.
    #[strum(serialize = "endpoint_macos_process_exec")]
    MacosProcessExec = 87,
    /// A macOS process exit.
    #[strum(serialize = "endpoint_macos_process_exit")]
    MacosProcessExit = 88,
    /// A macOS file creation, rename or deletion.
    #[strum(serialize = "endpoint_macos_file")]
    MacosFile = 89,
    /// A macOS network connection or disconnection.
    #[strum(serialize = "endpoint_macos_network")]
    MacosNetwork = 90,
    /// Any other macOS endpoint event, such as a mount, a login or a unified log
    /// entry.
    #[strum(serialize = "endpoint_macos_event")]
    MacosEvent = 91,
}

#[test]
fn test_record_type() {
    use std::str::FromStr;

    assert_eq!(RawEventKind::Log, RawEventKind::from_str("log").unwrap());
    assert_eq!(
        RawEventKind::Log,
        RawEventKind::from_str("custom_log").unwrap_or(RawEventKind::Log)
    );
    assert_eq!(
        RawEventKind::Log,
        RawEventKind::from_str("custom_log").unwrap_or_default()
    );

    assert_eq!(
        RawEventKind::from_str("dce rpc").unwrap(),
        RawEventKind::DceRpc
    );

    assert_eq!(
        RawEventKind::from_str("process_create").unwrap(),
        RawEventKind::ProcessCreate
    );

    assert_eq!(
        RawEventKind::from_str("periodic_time_series").unwrap(),
        RawEventKind::PeriodicTimeSeries
    );
    assert!(RawEventKind::from_str("timeseries").is_err());

    assert_eq!(
        RawEventKind::from_str("dns_query").unwrap(),
        RawEventKind::DnsQuery,
    );
    assert_eq!(
        RawEventKind::from_str("dns_event").unwrap(),
        RawEventKind::DnsQuery,
    );

    assert_eq!(
        RawEventKind::from_str("netflow5").unwrap(),
        RawEventKind::Netflow5
    );

    assert_eq!(RawEventKind::from_str("icmp").unwrap(), RawEventKind::Icmp);
}

#[test]
#[allow(clippy::too_many_lines)]
fn test_fixed_record_kinds_wire_contract() {
    use std::{collections::HashSet, str::FromStr};

    // Literal bincode indices pin declaration order independently of numeric kinds.
    let expected = [
        (RawEventKind::Conn, 0, &["conn"][..], [0, 0, 0, 0]),
        (RawEventKind::Dns, 1, &["dns"], [1, 0, 0, 0]),
        (RawEventKind::Log, 2, &["log"], [2, 0, 0, 0]),
        (RawEventKind::Http, 3, &["http"], [3, 0, 0, 0]),
        (RawEventKind::Rdp, 4, &["rdp"], [4, 0, 0, 0]),
        (
            RawEventKind::PeriodicTimeSeries,
            5,
            &["periodic_time_series"],
            [5, 0, 0, 0],
        ),
        (RawEventKind::Smtp, 6, &["smtp"], [6, 0, 0, 0]),
        (RawEventKind::Ntlm, 7, &["ntlm"], [7, 0, 0, 0]),
        (RawEventKind::Kerberos, 8, &["kerberos"], [8, 0, 0, 0]),
        (RawEventKind::Ssh, 9, &["ssh"], [9, 0, 0, 0]),
        (
            RawEventKind::DceRpc,
            10,
            &["dce_rpc", "dce rpc"],
            [10, 0, 0, 0],
        ),
        (RawEventKind::Statistics, 11, &["statistics"], [11, 0, 0, 0]),
        (RawEventKind::OpLog, 12, &["op_log"], [12, 0, 0, 0]),
        (RawEventKind::Packet, 13, &["packet"], [13, 0, 0, 0]),
        (RawEventKind::Ftp, 14, &["ftp"], [14, 0, 0, 0]),
        (RawEventKind::Mqtt, 15, &["mqtt"], [15, 0, 0, 0]),
        (RawEventKind::Ldap, 16, &["ldap"], [16, 0, 0, 0]),
        (RawEventKind::Tls, 17, &["tls"], [17, 0, 0, 0]),
        (RawEventKind::Smb, 18, &["smb"], [18, 0, 0, 0]),
        (RawEventKind::Nfs, 19, &["nfs"], [19, 0, 0, 0]),
        (RawEventKind::SecuLog, 20, &["secu_log"], [20, 0, 0, 0]),
        (RawEventKind::Bootp, 21, &["bootp"], [21, 0, 0, 0]),
        (RawEventKind::Dhcp, 22, &["dhcp"], [22, 0, 0, 0]),
        (RawEventKind::Radius, 23, &["radius"], [23, 0, 0, 0]),
        (
            RawEventKind::MalformedDns,
            24,
            &["malformed_dns"],
            [24, 0, 0, 0],
        ),
        (RawEventKind::Icmp, 25, &["icmp"], [25, 0, 0, 0]),
        (
            RawEventKind::ProcessCreate,
            31,
            &["process_create"],
            [26, 0, 0, 0],
        ),
        (
            RawEventKind::FileCreateTime,
            32,
            &["file_create_time"],
            [27, 0, 0, 0],
        ),
        (
            RawEventKind::NetworkConnect,
            33,
            &["network_connect"],
            [28, 0, 0, 0],
        ),
        (
            RawEventKind::ProcessTerminate,
            35,
            &["process_terminate"],
            [29, 0, 0, 0],
        ),
        (
            RawEventKind::DriverLoad,
            36,
            &["driver_load"],
            [30, 0, 0, 0],
        ),
        (RawEventKind::ImageLoad, 37, &["image_load"], [31, 0, 0, 0]),
        (
            RawEventKind::CreateRemoteThread,
            38,
            &["create_remote_thread"],
            [32, 0, 0, 0],
        ),
        (
            RawEventKind::RawAccessRead,
            39,
            &["raw_access_read"],
            [33, 0, 0, 0],
        ),
        (
            RawEventKind::ProcessAccess,
            40,
            &["process_access"],
            [34, 0, 0, 0],
        ),
        (
            RawEventKind::FileCreate,
            41,
            &["file_create"],
            [35, 0, 0, 0],
        ),
        (
            RawEventKind::RegistryObjectAddDel,
            42,
            &["registry_object_add_del"],
            [36, 0, 0, 0],
        ),
        (
            RawEventKind::RegistryValueSet,
            43,
            &["registry_value_set"],
            [37, 0, 0, 0],
        ),
        (
            RawEventKind::RegistryKeyRename,
            44,
            &["registry_key_rename"],
            [38, 0, 0, 0],
        ),
        (
            RawEventKind::FileCreateStreamHash,
            45,
            &["file_create_stream_hash"],
            [39, 0, 0, 0],
        ),
        (RawEventKind::PipeEvent, 47, &["pipe_event"], [40, 0, 0, 0]),
        (
            RawEventKind::DnsQuery,
            52,
            &["dns_query", "dns_event"],
            [41, 0, 0, 0],
        ),
        (
            RawEventKind::FileDelete,
            53,
            &["file_delete"],
            [42, 0, 0, 0],
        ),
        (
            RawEventKind::ProcessTamper,
            55,
            &["process_tamper"],
            [43, 0, 0, 0],
        ),
        (
            RawEventKind::FileDeleteDetected,
            56,
            &["file_delete_detected"],
            [44, 0, 0, 0],
        ),
        (RawEventKind::Netflow5, 60, &["netflow5"], [45, 0, 0, 0]),
        (RawEventKind::Netflow9, 61, &["netflow9"], [46, 0, 0, 0]),
        (
            RawEventKind::WindowsEventLog,
            80,
            &["endpoint_windows_event_log"],
            [47, 0, 0, 0],
        ),
        (
            RawEventKind::Journald,
            81,
            &["endpoint_journald"],
            [48, 0, 0, 0],
        ),
        (
            RawEventKind::Auditd,
            82,
            &["endpoint_auditd"],
            [49, 0, 0, 0],
        ),
        (RawEventKind::Arp, 70, &["arp"], [50, 0, 0, 0]),
        (
            RawEventKind::HostState,
            83,
            &["endpoint_host_state"],
            [51, 0, 0, 0],
        ),
        (
            RawEventKind::SysmonServiceStateChange,
            34,
            &["sysmon_service_state_change"],
            [52, 0, 0, 0],
        ),
        (
            RawEventKind::SysmonConfigChange,
            46,
            &["sysmon_config_change"],
            [53, 0, 0, 0],
        ),
        (
            RawEventKind::SysmonError,
            285,
            &["sysmon_error"],
            [54, 0, 0, 0],
        ),
        (RawEventKind::Amsi, 84, &["endpoint_amsi"], [55, 0, 0, 0]),
        (RawEventKind::Etw, 85, &["endpoint_etw"], [56, 0, 0, 0]),
        (RawEventKind::TcpSyn, 71, &["tcp_syn"], [57, 0, 0, 0]),
        (RawEventKind::Mdns, 72, &["mdns"], [58, 0, 0, 0]),
        (RawEventKind::Nbns, 73, &["nbns"], [59, 0, 0, 0]),
        (RawEventKind::Ssdp, 74, &["ssdp"], [60, 0, 0, 0]),
        (RawEventKind::Dhcpv6, 75, &["dhcpv6"], [61, 0, 0, 0]),
        (RawEventKind::Llmnr, 76, &["llmnr"], [62, 0, 0, 0]),
        (
            RawEventKind::EndpointVerdict,
            86,
            &["endpoint_verdict"],
            [63, 0, 0, 0],
        ),
        (RawEventKind::Ndp, 77, &["ndp"], [64, 0, 0, 0]),
        (
            RawEventKind::MacosProcessExec,
            87,
            &["endpoint_macos_process_exec"],
            [65, 0, 0, 0],
        ),
        (
            RawEventKind::MacosProcessExit,
            88,
            &["endpoint_macos_process_exit"],
            [66, 0, 0, 0],
        ),
        (
            RawEventKind::MacosFile,
            89,
            &["endpoint_macos_file"],
            [67, 0, 0, 0],
        ),
        (
            RawEventKind::MacosNetwork,
            90,
            &["endpoint_macos_network"],
            [68, 0, 0, 0],
        ),
        (
            RawEventKind::MacosEvent,
            91,
            &["endpoint_macos_event"],
            [69, 0, 0, 0],
        ),
    ];
    let mut numbers = HashSet::new();
    let mut names_seen = HashSet::new();
    for (kind, number, names, bytes) in expected {
        assert!(numbers.insert(number), "duplicate kind number {number}");
        assert_eq!(u32::from(kind), number);
        assert_eq!(RawEventKind::try_from(number).unwrap(), kind);
        for name in names {
            assert!(names_seen.insert(name), "duplicate kind name {name}");
            assert_eq!(RawEventKind::from_str(name).unwrap(), kind);
        }
        assert!(names.contains(&<&'static str>::from(kind)), "{kind:?}");
        assert_eq!(bincode::serialize(&kind).unwrap(), bytes, "{kind:?}");
        assert_eq!(bincode::deserialize::<RawEventKind>(&bytes).unwrap(), kind);
    }

    // These defaults are operator-defined log kinds, not fixed endpoint kinds.
    for name in [
        "journald",
        "auditd",
        "windows_event_log",
        "amsi",
        "etw",
        "macos_process_exec",
        "macos_process_exit",
        "macos_file",
        "macos_network",
        "macos_event",
    ] {
        assert!(RawEventKind::from_str(name).is_err(), "{name}");
    }
}

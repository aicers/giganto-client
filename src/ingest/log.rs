use std::{
    fmt::{Display, Formatter},
    net::IpAddr,
};

use anyhow::Result;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{
    ingest::{
        bytes_to_hex_or_default, convert_time_format,
        endpoint::{EndpointHeader, endpoint_columns},
        sanitize_csv_field, to_string_or_empty,
    },
    publish::range::ResponseRangeData,
};

/// The separator between the elements of a list column of an endpoint log.
const LOG_LIST_SEPARATOR: &str = ";";

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Log {
    pub kind: String,
    pub log: Vec<u8>,
}

impl Display for Log {
    fn fmt(&self, f: &mut Formatter) -> std::fmt::Result {
        write!(
            f,
            "{}\t{}",
            sanitize_csv_field(&self.kind),
            String::from_utf8_lossy(&self.log)
        )
    }
}

impl ResponseRangeData for Log {
    fn response_data(&self, timestamp: i64, sensor: &str) -> Result<Vec<u8>, bincode::Error> {
        bincode::serialize(&Some((timestamp, sensor, &self.log)))
    }
}

#[allow(clippy::module_name_repetitions)]
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct OpLog {
    pub sensor: String,
    pub service_name: String,
    pub log_level: OpLogLevel,
    pub contents: String,
    // Category, id
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum OpLogLevel {
    Info,
    Warn,
    Error,
}

impl Display for OpLog {
    fn fmt(&self, f: &mut Formatter) -> std::fmt::Result {
        write!(
            f,
            "{}\t{}\t{:?}\t{}",
            sanitize_csv_field(&self.sensor),
            sanitize_csv_field(&self.service_name),
            self.log_level,
            sanitize_csv_field(&self.contents)
        )
    }
}

#[allow(clippy::module_name_repetitions)]
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct SecuLog {
    pub kind: String,
    pub log_type: String,
    pub version: String,
    pub orig_addr: Option<IpAddr>,
    pub orig_port: Option<u16>,
    pub resp_addr: Option<IpAddr>,
    pub resp_port: Option<u16>,
    pub proto: Option<u8>,
    pub contents: String,
}

impl Display for SecuLog {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
            sanitize_csv_field(&self.kind),
            sanitize_csv_field(&self.log_type),
            sanitize_csv_field(&self.version),
            to_string_or_empty(self.orig_addr),
            to_string_or_empty(self.orig_port),
            to_string_or_empty(self.resp_addr),
            to_string_or_empty(self.resp_port),
            to_string_or_empty(self.proto),
            sanitize_csv_field(&self.contents)
        )
    }
}

/// A Windows event log record from an endpoint.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct WindowsEventLog {
    pub channel: Option<String>,
    pub provider: Option<String>,
    pub event_id: Option<u16>,
    pub version: Option<u8>,
    pub level: Option<u8>,
    pub task: Option<u16>,
    pub opcode: Option<u8>,
    pub keywords: Option<u64>,
    pub record_id: Option<u64>,
    pub computer: Option<String>,
    pub user_sid: Option<String>,
    pub event_data: Option<Vec<EventData>>,
    pub user_data_xml: Option<String>,
    pub endpoint: EndpointHeader,
}

/// An `EventData` element of a Windows event log record.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct EventData {
    pub name: Option<String>,
    pub value: String,
}

/// A systemd journal entry from an endpoint.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Journald {
    pub fields: Option<Vec<LogField>>,
    pub endpoint: EndpointHeader,
}

/// A Linux audit event from an endpoint, made of the audit records that
/// share one serial number.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Auditd {
    pub serial: Option<u64>,
    pub records: Option<Vec<AuditRecord>>,
    pub endpoint: EndpointHeader,
}

/// A single audit record of an [`Auditd`] event.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct AuditRecord {
    pub record_type: String,
    pub fields: Vec<LogField>,
}

/// A named field of an endpoint log record.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct LogField {
    pub name: String,
    pub value: LogValue,
}

/// A value of a [`LogField`]: text, or bytes that are not text.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum LogValue {
    Text(String),
    Bytes(Vec<u8>),
}

impl Display for LogValue {
    /// Writes the text, or the bytes as lowercase hexadecimal; `-` when the
    /// value is empty.
    fn fmt(&self, f: &mut Formatter) -> std::fmt::Result {
        match self {
            Self::Text(text) => f.write_str(&sanitize_csv_field(text)),
            Self::Bytes(bytes) => f.write_str(&bytes_to_hex_or_default(bytes)),
        }
    }
}

impl Display for LogField {
    /// Writes `name=value`, with `-` for an empty name or value.
    fn fmt(&self, f: &mut Formatter) -> std::fmt::Result {
        write!(f, "{}={}", sanitize_csv_field(&self.name), self.value)
    }
}

impl Display for EventData {
    /// Writes `name=value`, or `=value` when the element has no name, with
    /// `-` for an empty name or value.
    fn fmt(&self, f: &mut Formatter) -> std::fmt::Result {
        let name = self.name.as_deref().map_or_default(sanitize_csv_field);
        write!(f, "{name}={}", sanitize_csv_field(&self.value))
    }
}

impl Display for AuditRecord {
    /// Writes `record_type:` followed by the fields, separated by spaces, with
    /// `-` for an empty record type or no fields.
    fn fmt(&self, f: &mut Formatter) -> std::fmt::Result {
        let fields = if self.fields.is_empty() {
            "-".to_string()
        } else {
            join(&self.fields, " ")
        };
        write!(f, "{}:{fields}", sanitize_csv_field(&self.record_type))
    }
}

/// Joins the elements' `Display` with `separator`.
fn join<T: Display>(items: &[T], separator: &str) -> String {
    items
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(separator)
}

/// Formats an optional list column of an endpoint log, or `-` when the list
/// is absent or empty.
pub(super) fn log_list_or_default<T: Display>(items: Option<&[T]>) -> String {
    match items {
        Some(items) if !items.is_empty() => join(items, LOG_LIST_SEPARATOR),
        _ => "-".to_string(),
    }
}

/// Formats an optional string column, or `-` when it is absent or empty.
pub(super) fn optional_str_or_default(value: Option<&str>) -> String {
    sanitize_csv_field(value.unwrap_or_default())
}

impl Display for WindowsEventLog {
    fn fmt(&self, f: &mut Formatter) -> std::fmt::Result {
        write!(
            f,
            "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
            optional_str_or_default(self.channel.as_deref()),
            optional_str_or_default(self.provider.as_deref()),
            to_string_or_empty(self.event_id),
            to_string_or_empty(self.version),
            to_string_or_empty(self.level),
            to_string_or_empty(self.task),
            to_string_or_empty(self.opcode),
            to_string_or_empty(self.keywords),
            to_string_or_empty(self.record_id),
            optional_str_or_default(self.computer.as_deref()),
            optional_str_or_default(self.user_sid.as_deref()),
            log_list_or_default(self.event_data.as_deref()),
            optional_str_or_default(self.user_data_xml.as_deref()),
            endpoint_columns(Some(&self.endpoint)),
        )
    }
}

impl ResponseRangeData for WindowsEventLog {
    fn response_data(&self, timestamp: i64, sensor: &str) -> Result<Vec<u8>, bincode::Error> {
        let windows_event_log_csv = format!("{}\t{sensor}\t{self}", convert_time_format(timestamp));

        bincode::serialize(&Some((
            timestamp,
            sensor,
            &windows_event_log_csv.as_bytes(),
        )))
    }
}

impl Display for Journald {
    fn fmt(&self, f: &mut Formatter) -> std::fmt::Result {
        write!(
            f,
            "{}\t{}",
            log_list_or_default(self.fields.as_deref()),
            endpoint_columns(Some(&self.endpoint)),
        )
    }
}

impl ResponseRangeData for Journald {
    fn response_data(&self, timestamp: i64, sensor: &str) -> Result<Vec<u8>, bincode::Error> {
        let journald_csv = format!("{}\t{sensor}\t{self}", convert_time_format(timestamp));

        bincode::serialize(&Some((timestamp, sensor, &journald_csv.as_bytes())))
    }
}

impl Display for Auditd {
    fn fmt(&self, f: &mut Formatter) -> std::fmt::Result {
        write!(
            f,
            "{}\t{}\t{}",
            to_string_or_empty(self.serial),
            log_list_or_default(self.records.as_deref()),
            endpoint_columns(Some(&self.endpoint)),
        )
    }
}

impl ResponseRangeData for Auditd {
    fn response_data(&self, timestamp: i64, sensor: &str) -> Result<Vec<u8>, bincode::Error> {
        let auditd_csv = format!("{}\t{sensor}\t{self}", convert_time_format(timestamp));

        bincode::serialize(&Some((timestamp, sensor, &auditd_csv.as_bytes())))
    }
}

/// An AMSI scan content record from an endpoint.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Amsi {
    pub app_name: String,
    /// The application family, including values unknown to this crate.
    pub app_family: String,
    pub content_name: Option<String>,
    pub session: Option<u64>,
    pub process_id: Option<u32>,
    /// The process start time, in nanoseconds since the Unix epoch.
    pub process_start_time: Option<i64>,
    pub process_image: Option<String>,
    pub user_sid: Option<String>,
    /// The content state, including values unknown to this crate.
    pub content_state: String,
    pub content_text: Option<String>,
    pub content_bytes: Option<Vec<u8>>,
    pub original_size: u64,
    pub truncated: bool,
    pub content_sha256: String,
    pub stored_sha256: Option<String>,
    pub suppressed_count: Option<u64>,
    pub provider_dropped: u64,
    pub endpoint: EndpointHeader,
}

impl Display for Amsi {
    /// Writes field columns and the header, replacing content with byte lengths.
    fn fmt(&self, f: &mut Formatter) -> std::fmt::Result {
        write!(
            f,
            "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
            sanitize_csv_field(&self.app_name),
            sanitize_csv_field(&self.app_family),
            optional_str_or_default(self.content_name.as_deref()),
            to_string_or_empty(self.session),
            to_string_or_empty(self.process_id),
            to_string_or_empty(self.process_start_time.map(convert_time_format)),
            optional_str_or_default(self.process_image.as_deref()),
            optional_str_or_default(self.user_sid.as_deref()),
            sanitize_csv_field(&self.content_state),
            to_string_or_empty(self.content_text.as_deref().map(str::len)),
            to_string_or_empty(self.content_bytes.as_deref().map(<[u8]>::len)),
            self.original_size,
            self.truncated,
            sanitize_csv_field(&self.content_sha256),
            optional_str_or_default(self.stored_sha256.as_deref()),
            to_string_or_empty(self.suppressed_count),
            self.provider_dropped,
            self.endpoint,
        )
    }
}

impl ResponseRangeData for Amsi {
    fn response_data(&self, timestamp: i64, sensor: &str) -> Result<Vec<u8>, bincode::Error> {
        let amsi_csv = format!("{}\t{sensor}\t{self}", convert_time_format(timestamp));
        bincode::serialize(&Some((timestamp, sensor, &amsi_csv.as_bytes())))
    }
}

/// A user-mode ETW event from an endpoint.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Etw {
    pub provider: String,
    pub provider_guid: Uuid,
    pub event_id: u16,
    pub version: u8,
    pub level: u8,
    pub opcode: u8,
    pub task: u16,
    pub keywords: u64,
    pub process_id: u32,
    pub thread_id: u32,
    /// The process start time, in nanoseconds since the Unix epoch.
    pub process_start_time: Option<i64>,
    pub process_image: Option<String>,
    pub properties: Vec<LogField>,
    pub endpoint: EndpointHeader,
}

impl Display for Etw {
    fn fmt(&self, f: &mut Formatter) -> std::fmt::Result {
        write!(
            f,
            "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
            sanitize_csv_field(&self.provider),
            self.provider_guid,
            self.event_id,
            self.version,
            self.level,
            self.opcode,
            self.task,
            self.keywords,
            self.process_id,
            self.thread_id,
            to_string_or_empty(self.process_start_time.map(convert_time_format)),
            optional_str_or_default(self.process_image.as_deref()),
            log_list_or_default(Some(&self.properties)),
            self.endpoint,
        )
    }
}

impl ResponseRangeData for Etw {
    fn response_data(&self, timestamp: i64, sensor: &str) -> Result<Vec<u8>, bincode::Error> {
        let etw_csv = format!("{}\t{sensor}\t{self}", convert_time_format(timestamp));
        bincode::serialize(&Some((timestamp, sensor, &etw_csv.as_bytes())))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_log_display() {
        let log = Log {
            kind: "test".to_string(),
            log: b"test log".to_vec(),
        };
        assert_eq!(format!("{log}"), "test\ttest log");
    }

    #[test]
    fn test_log_response_data() {
        let log = Log {
            kind: "test".to_string(),
            log: b"test log".to_vec(),
        };
        let res = log.response_data(100, "sensor").unwrap();
        let decoded: Option<(i64, String, Vec<u8>)> = bincode::deserialize(&res).unwrap();
        let (timestamp, sensor, log_data) = decoded.unwrap();
        assert_eq!(timestamp, 100);
        assert_eq!(sensor, "sensor");
        assert_eq!(log_data, b"test log".to_vec());
    }

    #[test]
    fn test_op_log_display() {
        let op_log = OpLog {
            sensor: "sensor".to_string(),
            service_name: "giganto".to_string(),
            log_level: OpLogLevel::Info,
            contents: "content".to_string(),
        };
        assert_eq!(format!("{op_log}"), "sensor\tgiganto\tInfo\tcontent");
    }

    #[test]
    fn test_op_log_display_sanitizes_string_fields() {
        let op_log = OpLog {
            sensor: "sensor\tname".to_string(),
            service_name: String::new(),
            log_level: OpLogLevel::Warn,
            contents: "first\nsecond\r\nlast".to_string(),
        };

        let output = op_log.to_string();
        assert_eq!(output, "sensor name\t-\tWarn\tfirst second  last");
        assert_eq!(output.split('\t').count(), 4);
        assert_eq!(output.lines().count(), 1);
        assert!(!output.contains('\r'));
    }

    #[test]
    fn test_secu_log_display() {
        let secu_log = SecuLog {
            kind: "kind".to_string(),
            log_type: "type".to_string(),
            version: "v1".to_string(),
            orig_addr: Some(IpAddr::from([127, 0, 0, 1])),
            orig_port: Some(8080),
            resp_addr: None,
            resp_port: None,
            proto: Some(6),
            contents: "content".to_string(),
        };
        assert_eq!(
            format!("{secu_log}"),
            "kind\ttype\tv1\t127.0.0.1\t8080\t-\t-\t6\tcontent"
        );
    }

    // ==================== Endpoint logs ====================

    use serde::de::DeserializeOwned;

    use crate::ingest::endpoint::{
        ENDPOINT_HEADER_COLUMNS,
        fixtures::{ENDPOINT_HEADER_CSV, endpoint_header},
    };

    fn assert_round_trip<T>(value: &T)
    where
        T: Serialize + DeserializeOwned + PartialEq + std::fmt::Debug,
    {
        let bytes = bincode::serialize(value).unwrap();
        let decoded: T = bincode::deserialize(&bytes).unwrap();
        assert_eq!(&decoded, value);
    }

    fn assert_response_data<T>(value: &T, timestamp: i64, sensor: &str)
    where
        T: ResponseRangeData + Display,
    {
        let res = value.response_data(timestamp, sensor).unwrap();
        let decoded: Option<(i64, String, Vec<u8>)> = bincode::deserialize(&res).unwrap();
        let (decoded_ts, decoded_sensor, decoded_csv) = decoded.expect("expected Some payload");
        assert_eq!(decoded_ts, timestamp);
        assert_eq!(decoded_sensor, sensor);
        let expected_csv = format!("{}\t{sensor}\t{value}", convert_time_format(timestamp));
        assert_eq!(decoded_csv, expected_csv.as_bytes());
        let csv = String::from_utf8(decoded_csv).unwrap();
        crate::test::assert_canonical_time(csv.split('\t').next().unwrap(), timestamp);
    }

    /// Asserts that `output` is `fields`, then the 15 header columns.
    fn assert_fields_then_header(output: &str, fields: &str) {
        assert_eq!(output, format!("{fields}\t{ENDPOINT_HEADER_CSV}"));
        assert_eq!(
            output.split('\t').count(),
            fields.split('\t').count() + ENDPOINT_HEADER_COLUMNS
        );
        assert_eq!(output.lines().count(), 1);
    }

    fn text(name: &str, value: &str) -> LogField {
        LogField {
            name: name.to_string(),
            value: LogValue::Text(value.to_string()),
        }
    }

    fn windows_event_log() -> WindowsEventLog {
        WindowsEventLog {
            channel: Some("Security".to_string()),
            provider: Some("Microsoft-Windows-Security-Auditing".to_string()),
            event_id: Some(4624),
            version: Some(2),
            level: Some(0),
            task: Some(12544),
            opcode: Some(0),
            keywords: Some(0x8020_0000_0000_0000),
            record_id: Some(123_456),
            computer: Some("host-01".to_string()),
            user_sid: Some("S-1-5-18".to_string()),
            event_data: Some(vec![
                EventData {
                    name: Some("SubjectUserName".to_string()),
                    value: "SYSTEM".to_string(),
                },
                EventData {
                    name: None,
                    value: "unnamed".to_string(),
                },
                EventData {
                    name: Some("Empty".to_string()),
                    value: String::new(),
                },
            ]),
            user_data_xml: Some("<UserData>\n  <x/>\n</UserData>".to_string()),
            endpoint: endpoint_header(),
        }
    }

    fn empty_windows_event_log() -> WindowsEventLog {
        WindowsEventLog {
            channel: None,
            provider: None,
            event_id: None,
            version: None,
            level: None,
            task: None,
            opcode: None,
            keywords: None,
            record_id: None,
            computer: None,
            user_sid: None,
            event_data: None,
            user_data_xml: None,
            endpoint: endpoint_header(),
        }
    }

    fn journald() -> Journald {
        Journald {
            fields: Some(vec![
                text("MESSAGE", "Started\tsession"),
                LogField {
                    name: "BINARY".to_string(),
                    value: LogValue::Bytes(vec![0x00, 0x1f, 0xa0, 0xff]),
                },
                text("_PID", "1"),
            ]),
            endpoint: endpoint_header(),
        }
    }

    fn auditd() -> Auditd {
        Auditd {
            serial: Some(8_731),
            records: Some(vec![
                AuditRecord {
                    record_type: "SYSCALL".to_string(),
                    fields: vec![text("arch", "c000003e"), text("syscall", "59")],
                },
                AuditRecord {
                    record_type: "EXECVE".to_string(),
                    fields: vec![
                        text("argc", "1"),
                        LogField {
                            name: "a0".to_string(),
                            value: LogValue::Bytes(b"ls".to_vec()),
                        },
                    ],
                },
                AuditRecord {
                    record_type: "EOE".to_string(),
                    fields: Vec::new(),
                },
            ]),
            endpoint: endpoint_header(),
        }
    }

    #[test]
    fn test_log_value_round_trips_text_and_bytes() {
        for value in [
            LogValue::Text("text".to_string()),
            LogValue::Text(String::new()),
            LogValue::Bytes(vec![0x00, 0xff, 0x10]),
            LogValue::Bytes(Vec::new()),
        ] {
            assert_round_trip(&value);
        }
    }

    #[test]
    fn test_log_value_display() {
        assert_eq!(LogValue::Text("a b".to_string()).to_string(), "a b");
        assert_eq!(LogValue::Text("a\tb\n".to_string()).to_string(), "a b ");
        assert_eq!(
            LogValue::Bytes(vec![0x00, 0x0a, 0xab, 0xff]).to_string(),
            "000aabff"
        );
        assert_eq!(LogValue::Text(String::new()).to_string(), "-");
        assert_eq!(LogValue::Bytes(Vec::new()).to_string(), "-");
    }

    #[test]
    fn test_log_elements_display_empty_values_as_dash() {
        assert_eq!(text("KEY", "").to_string(), "KEY=-");
        assert_eq!(
            LogField {
                name: "KEY".to_string(),
                value: LogValue::Bytes(Vec::new()),
            }
            .to_string(),
            "KEY=-"
        );
        assert_eq!(text("", "v").to_string(), "-=v");
        assert_eq!(
            EventData {
                name: Some("Empty".to_string()),
                value: String::new(),
            }
            .to_string(),
            "Empty=-"
        );
        assert_eq!(
            EventData {
                name: None,
                value: "unnamed".to_string(),
            }
            .to_string(),
            "=unnamed"
        );
        assert_eq!(
            EventData {
                name: None,
                value: String::new(),
            }
            .to_string(),
            "=-"
        );
        assert_eq!(
            EventData {
                name: Some(String::new()),
                value: "v".to_string(),
            }
            .to_string(),
            "-=v"
        );
        assert_eq!(
            AuditRecord {
                record_type: String::new(),
                fields: vec![text("a", "")],
            }
            .to_string(),
            "-:a=-"
        );
        assert_eq!(
            AuditRecord {
                record_type: "EOE".to_string(),
                fields: Vec::new(),
            }
            .to_string(),
            "EOE:-"
        );
    }

    #[test]
    fn test_windows_event_log_round_trips() {
        assert_round_trip(&windows_event_log());
        assert_round_trip(&empty_windows_event_log());
        assert_round_trip(&WindowsEventLog {
            event_data: Some(Vec::new()),
            ..empty_windows_event_log()
        });
    }

    #[test]
    fn test_journald_round_trips() {
        assert_round_trip(&journald());
        assert_round_trip(&Journald {
            fields: None,
            endpoint: endpoint_header(),
        });
    }

    #[test]
    fn test_auditd_round_trips() {
        assert_round_trip(&auditd());
        assert_round_trip(&Auditd {
            serial: None,
            records: None,
            endpoint: endpoint_header(),
        });
    }

    #[test]
    fn test_windows_event_log_display() {
        assert_fields_then_header(
            &windows_event_log().to_string(),
            "Security\tMicrosoft-Windows-Security-Auditing\t4624\t2\t0\t12544\t0\
             \t9232379236109516800\t123456\thost-01\tS-1-5-18\
             \tSubjectUserName=SYSTEM;=unnamed;Empty=-\t<UserData>   <x/> </UserData>",
        );
        assert_fields_then_header(
            &empty_windows_event_log().to_string(),
            "-\t-\t-\t-\t-\t-\t-\t-\t-\t-\t-\t-\t-",
        );
        let empty_strings = WindowsEventLog {
            channel: Some(String::new()),
            event_data: Some(Vec::new()),
            ..empty_windows_event_log()
        };
        assert_fields_then_header(
            &empty_strings.to_string(),
            "-\t-\t-\t-\t-\t-\t-\t-\t-\t-\t-\t-\t-",
        );
    }

    #[test]
    fn test_journald_display() {
        assert_fields_then_header(
            &journald().to_string(),
            "MESSAGE=Started session;BINARY=001fa0ff;_PID=1",
        );
        assert_fields_then_header(
            &Journald {
                fields: None,
                endpoint: endpoint_header(),
            }
            .to_string(),
            "-",
        );
    }

    #[test]
    fn test_auditd_display() {
        assert_fields_then_header(
            &auditd().to_string(),
            "8731\tSYSCALL:arch=c000003e syscall=59;EXECVE:argc=1 a0=6c73;EOE:-",
        );
        assert_fields_then_header(
            &Auditd {
                serial: None,
                records: Some(Vec::new()),
                endpoint: endpoint_header(),
            }
            .to_string(),
            "-\t-",
        );
    }

    #[test]
    fn test_endpoint_log_response_data() {
        assert_response_data(&windows_event_log(), 13_000, "endpoint-sensor");
        assert_response_data(&journald(), 14_000, "endpoint-sensor");
        assert_response_data(&auditd(), 15_000, "endpoint-sensor");
    }

    fn amsi() -> Amsi {
        Amsi {
            app_name: "Power\tShell\n".to_string(),
            app_family: "future\tfamily\n".to_string(),
            content_name: Some("script\tname\n".to_string()),
            session: Some(u64::MAX),
            process_id: Some(u32::MAX),
            process_start_time: Some(-1_000_000_001),
            process_image: Some("process\timage\n".to_string()),
            user_sid: Some("user\tsid\n".to_string()),
            content_state: "future\tstate\n".to_string(),
            content_text: Some("비밀\tAMSI\nBODY".to_string()),
            content_bytes: Some(b"PRIVATE_BINARY_BODY".to_vec()),
            original_size: 4096,
            truncated: true,
            content_sha256: "abcdef0123456789".to_string(),
            stored_sha256: Some("0123456789abcdef".to_string()),
            suppressed_count: Some(12),
            provider_dropped: 34,
            endpoint: endpoint_header(),
        }
    }

    fn minimal_amsi() -> Amsi {
        Amsi {
            app_name: String::new(),
            app_family: String::new(),
            content_name: None,
            session: None,
            process_id: None,
            process_start_time: None,
            process_image: None,
            user_sid: None,
            content_state: String::new(),
            content_text: None,
            content_bytes: None,
            original_size: 0,
            truncated: false,
            content_sha256: String::new(),
            stored_sha256: None,
            suppressed_count: None,
            provider_dropped: 0,
            endpoint: endpoint_header(),
        }
    }

    #[test]
    fn amsi_wire_contract_and_response() {
        for value in [amsi(), minimal_amsi()] {
            assert_round_trip(&value);
            assert_response_data(&value, -1_000_000_001, "sensor");
            // Nested tuples add no framing in bincode and pin the stored field order.
            let fields = (
                (
                    &value.app_name,
                    &value.app_family,
                    &value.content_name,
                    &value.session,
                    &value.process_id,
                    &value.process_start_time,
                    &value.process_image,
                    &value.user_sid,
                    &value.content_state,
                ),
                (
                    &value.content_text,
                    &value.content_bytes,
                    &value.original_size,
                    &value.truncated,
                    &value.content_sha256,
                    &value.stored_sha256,
                    &value.suppressed_count,
                    &value.provider_dropped,
                    &value.endpoint,
                ),
            );
            assert_eq!(
                bincode::serialize(&value).unwrap(),
                bincode::serialize(&fields).unwrap()
            );
        }
        let value = amsi();
        let decoded: Amsi = bincode::deserialize(&bincode::serialize(&value).unwrap()).unwrap();
        assert_eq!(decoded.app_family, "future\tfamily\n");
        assert_eq!(decoded.content_state, "future\tstate\n");
        assert_eq!(decoded.content_sha256, "abcdef0123456789");
    }

    #[test]
    fn amsi_display_redacts_content_and_keeps_byte_lengths() {
        let value = amsi();
        let output = value.to_string();
        assert_fields_then_header(
            &output,
            "Power Shell \tfuture family \tscript name \t18446744073709551615\t4294967295\t\
             1969-12-31T23:59:58.999999999+00:00\tprocess image \tuser sid \tfuture state \t\
             16\t19\t4096\ttrue\tabcdef0123456789\t0123456789abcdef\t12\t34",
        );
        assert_eq!(output.split('\t').count(), 17 + ENDPOINT_HEADER_COLUMNS);
        for content in [
            "비밀",
            "AMSI",
            "BODY",
            "PRIVATE_BINARY_BODY",
            "505249564154455f42494e4152595f424f4459",
        ] {
            assert!(!output.contains(content), "CSV leaked content: {content}");
        }
        crate::test::assert_canonical_time(output.split('\t').nth(5).unwrap(), -1_000_000_001);
    }

    #[test]
    fn amsi_display_absent_and_empty_values() {
        assert_fields_then_header(
            &minimal_amsi().to_string(),
            "-\t-\t-\t-\t-\t-\t-\t-\t-\t-\t-\t0\tfalse\t-\t-\t-\t0",
        );
        let empty = Amsi {
            content_name: Some(String::new()),
            session: Some(0),
            process_id: Some(0),
            process_start_time: Some(0),
            process_image: Some(String::new()),
            user_sid: Some(String::new()),
            content_text: Some(String::new()),
            content_bytes: Some(Vec::new()),
            content_sha256: "hash\ttext\n".to_string(),
            stored_sha256: Some(String::new()),
            suppressed_count: Some(0),
            ..minimal_amsi()
        };
        assert_round_trip(&empty);
        assert_fields_then_header(
            &empty.to_string(),
            "-\t-\t-\t0\t0\t1970-01-01T00:00:00+00:00\t-\t-\t-\t0\t0\t0\tfalse\thash text \t-\t0\t0",
        );
    }

    fn etw() -> Etw {
        Etw {
            provider: "provider\tname\n".to_string(),
            provider_guid: "ABCDEF01-2345-6789-ABCD-EF0123456789".parse().unwrap(),
            event_id: u16::MAX,
            version: 2,
            level: 3,
            opcode: 4,
            task: 5,
            keywords: u64::MAX,
            process_id: 123,
            thread_id: 456,
            process_start_time: Some(1_000_000_001),
            process_image: Some("process\timage\n".to_string()),
            properties: vec![
                text("name\tkey\n", "value\ttext\n"),
                LogField {
                    name: "binary".to_string(),
                    value: LogValue::Bytes(vec![0, 0xab, 0xff]),
                },
                text("", ""),
                LogField {
                    name: "empty_bytes".to_string(),
                    value: LogValue::Bytes(Vec::new()),
                },
            ],
            endpoint: endpoint_header(),
        }
    }

    #[test]
    fn etw_wire_display_and_response() {
        let full = etw();
        let minimal = Etw {
            provider: String::new(),
            process_start_time: None,
            process_image: None,
            properties: Vec::new(),
            ..full.clone()
        };
        for value in [&full, &minimal] {
            assert_round_trip(value);
            assert_response_data(value, 1_000_000_001, "sensor");
            let fields = (
                &value.provider,
                &value.provider_guid,
                &value.event_id,
                &value.version,
                &value.level,
                &value.opcode,
                &value.task,
                &value.keywords,
                &value.process_id,
                &value.thread_id,
                &value.process_start_time,
                &value.process_image,
                &value.properties,
                &value.endpoint,
            );
            assert_eq!(
                bincode::serialize(value).unwrap(),
                bincode::serialize(&fields).unwrap()
            );
        }
        let output = full.to_string();
        assert_fields_then_header(
            &output,
            "provider name \tabcdef01-2345-6789-abcd-ef0123456789\t65535\t2\t3\t4\t5\t\
             18446744073709551615\t123\t456\t1970-01-01T00:00:01.000000001+00:00\t\
             process image \tname key =value text ;binary=00abff;-=-;empty_bytes=-",
        );
        assert_eq!(output.split('\t').count(), 13 + ENDPOINT_HEADER_COLUMNS);
        crate::test::assert_canonical_time(output.split('\t').nth(10).unwrap(), 1_000_000_001);
        assert_fields_then_header(
            &minimal.to_string(),
            "-\tabcdef01-2345-6789-abcd-ef0123456789\t65535\t2\t3\t4\t5\t\
             18446744073709551615\t123\t456\t-\t-\t-",
        );
        let empty_image = Etw {
            process_image: Some(String::new()),
            ..minimal
        };
        assert_eq!(empty_image.to_string().split('\t').nth(11), Some("-"));
    }
}

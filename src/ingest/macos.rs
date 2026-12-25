//! Records of macOS endpoints.
//!
//! An endpoint (Clumit Endpoint) sends macOS records of kinds 1200 to 1211.
//! They are stored as the five structures here, each with the
//! [`EndpointHeader`] of the endpoint that sent it.
//!
//! A field that is an `Option` is absent when it does not apply or was excluded
//! from collection. Content is not validated: unknown words and unusual hash or
//! key lengths are stored as received. Field order is part of the stored
//! bincode format.

use std::{
    fmt::{Display, Formatter},
    net::IpAddr,
};

use anyhow::Result;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{
    ingest::{
        bytes_to_hex_or_default, convert_time_format, display_json_list,
        endpoint::EndpointHeader,
        log::{LogField, log_list_or_default, optional_str_or_default},
        sanitize_csv_field, to_string_or_empty,
    },
    publish::range::ResponseRangeData,
};

/// A process execution or fork on a macOS endpoint (senta kind 1200).
///
/// The process fields, `process_id` to `user`, describe the process that was
/// executed or forked.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct MacosProcessExec {
    /// The action: `exec` or `fork`. Unknown values are kept.
    pub action: String,
    /// The ID of the process that was executed or forked.
    pub process_id: Option<u32>,
    /// The path of the process's executable.
    pub image: Option<String>,
    /// The signing identifier of the executable's code signature.
    pub signing_id: Option<String>,
    /// The team identifier of the executable's code signature.
    pub team_id: Option<String>,
    /// Whether the binary is part of macOS.
    pub platform_binary: Option<bool>,
    /// The effective user ID of the process.
    pub user_id: Option<u32>,
    /// The name of the user `user_id` identifies.
    pub user: Option<String>,
    /// The arguments joined with spaces.
    pub command_line: Option<String>,
    /// The arguments; empty when absent.
    pub args: Vec<String>,
    /// Whether the endpoint cut `args` or `command_line`.
    pub args_truncated: Option<bool>,
    pub current_directory: Option<String>,
    /// The script that was run through its shebang line.
    pub script_path: Option<String>,
    pub tty: Option<String>,
    /// The code directory hash of the executable, as lowercase hexadecimal
    /// text.
    pub cdhash: Option<String>,
    /// The SHA-256 of the executable, as lowercase hexadecimal text.
    pub sha256: Option<String>,
    /// Whether the executable carried the macOS quarantine attribute.
    pub quarantined: Option<bool>,
    /// The key of the earlier execution under the same process ID. It has the
    /// same form as [`EndpointHeader::process_key`].
    pub previous_process_key: Option<Vec<u8>>,
    /// The key of the parent process. It has the same form as
    /// [`EndpointHeader::process_key`].
    pub parent_process_key: Option<Vec<u8>>,
    pub parent_process_id: Option<u32>,
    pub parent_image: Option<String>,
    pub parent_command_line: Option<String>,
    /// The key of the responsible process. It has the same form as
    /// [`EndpointHeader::process_key`].
    pub responsible_process_key: Option<Vec<u8>>,
    pub responsible_image: Option<String>,
    pub endpoint: EndpointHeader,
}

impl Display for MacosProcessExec {
    /// Writes one tab-separated column per field, then the header's columns.
    ///
    /// `args` is a JSON array, which keeps the argument boundaries. As in the
    /// other columns, tabs and line breaks in it are replaced with spaces.
    fn fmt(&self, f: &mut Formatter) -> std::fmt::Result {
        write!(
            f,
            "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t\
             {}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
            sanitize_csv_field(&self.action),
            to_string_or_empty(self.process_id),
            optional_str_or_default(self.image.as_deref()),
            optional_str_or_default(self.signing_id.as_deref()),
            optional_str_or_default(self.team_id.as_deref()),
            to_string_or_empty(self.platform_binary),
            to_string_or_empty(self.user_id),
            optional_str_or_default(self.user.as_deref()),
            optional_str_or_default(self.command_line.as_deref()),
            display_args(&self.args)?,
            to_string_or_empty(self.args_truncated),
            optional_str_or_default(self.current_directory.as_deref()),
            optional_str_or_default(self.script_path.as_deref()),
            optional_str_or_default(self.tty.as_deref()),
            optional_str_or_default(self.cdhash.as_deref()),
            optional_str_or_default(self.sha256.as_deref()),
            to_string_or_empty(self.quarantined),
            bytes_to_hex_or_default(self.previous_process_key.as_deref().unwrap_or_default()),
            bytes_to_hex_or_default(self.parent_process_key.as_deref().unwrap_or_default()),
            to_string_or_empty(self.parent_process_id),
            optional_str_or_default(self.parent_image.as_deref()),
            optional_str_or_default(self.parent_command_line.as_deref()),
            bytes_to_hex_or_default(self.responsible_process_key.as_deref().unwrap_or_default()),
            optional_str_or_default(self.responsible_image.as_deref()),
            self.endpoint,
        )
    }
}

/// Formats arguments as a JSON array, or `-` when there are none.
///
/// Tabs and line breaks in an argument are replaced with spaces. An empty
/// argument stays an empty string, unlike with [`sanitize_csv_field`].
fn display_args(args: &[String]) -> Result<String, std::fmt::Error> {
    let args: Vec<_> = args
        .iter()
        .map(|arg| arg.replace(['\t', '\n', '\r'], " "))
        .collect();
    display_json_list(&args)
}

impl ResponseRangeData for MacosProcessExec {
    fn response_data(&self, timestamp: i64, sensor: &str) -> Result<Vec<u8>, bincode::Error> {
        let csv = format!("{}\t{sensor}\t{self}", convert_time_format(timestamp));
        bincode::serialize(&Some((timestamp, sensor, csv.as_bytes())))
    }
}

/// A process exit on a macOS endpoint (senta kind 1201).
///
/// The process fields, `process_id` to `user`, describe the process that
/// exited.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct MacosProcessExit {
    /// The action: `exit`. Unknown values are kept.
    pub action: String,
    /// The ID of the process that exited.
    pub process_id: Option<u32>,
    /// The path of the process's executable.
    pub image: Option<String>,
    /// The signing identifier of the executable's code signature.
    pub signing_id: Option<String>,
    /// The team identifier of the executable's code signature.
    pub team_id: Option<String>,
    /// Whether the binary is part of macOS.
    pub platform_binary: Option<bool>,
    /// The effective user ID of the process.
    pub user_id: Option<u32>,
    /// The name of the user `user_id` identifies.
    pub user: Option<String>,
    pub exit_code: Option<i32>,
    pub signal: Option<i32>,
    pub endpoint: EndpointHeader,
}

impl Display for MacosProcessExit {
    /// Writes one tab-separated column per field, then the header's columns.
    fn fmt(&self, f: &mut Formatter) -> std::fmt::Result {
        write!(
            f,
            "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
            sanitize_csv_field(&self.action),
            to_string_or_empty(self.process_id),
            optional_str_or_default(self.image.as_deref()),
            optional_str_or_default(self.signing_id.as_deref()),
            optional_str_or_default(self.team_id.as_deref()),
            to_string_or_empty(self.platform_binary),
            to_string_or_empty(self.user_id),
            optional_str_or_default(self.user.as_deref()),
            to_string_or_empty(self.exit_code),
            to_string_or_empty(self.signal),
            self.endpoint,
        )
    }
}

impl ResponseRangeData for MacosProcessExit {
    fn response_data(&self, timestamp: i64, sensor: &str) -> Result<Vec<u8>, bincode::Error> {
        let csv = format!("{}\t{sensor}\t{self}", convert_time_format(timestamp));
        bincode::serialize(&Some((timestamp, sensor, csv.as_bytes())))
    }
}

/// A file creation, rename or deletion on a macOS endpoint (senta kind 1202).
///
/// The process fields, `process_id` to `user`, describe the process that
/// touched the file.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct MacosFile {
    /// The action: `create`, `rename` or `delete`. Unknown values are kept.
    pub action: String,
    /// The ID of the process that touched the file.
    pub process_id: Option<u32>,
    /// The path of the process's executable.
    pub image: Option<String>,
    /// The signing identifier of the executable's code signature.
    pub signing_id: Option<String>,
    /// The team identifier of the executable's code signature.
    pub team_id: Option<String>,
    /// Whether the binary is part of macOS.
    pub platform_binary: Option<bool>,
    /// The effective user ID of the process.
    pub user_id: Option<u32>,
    /// The name of the user `user_id` identifies.
    pub user: Option<String>,
    /// The file acted on; the new name for a rename.
    pub target_filename: Option<String>,
    /// The old name for a rename.
    pub previous_filename: Option<String>,
    pub endpoint: EndpointHeader,
}

impl Display for MacosFile {
    /// Writes one tab-separated column per field, then the header's columns.
    fn fmt(&self, f: &mut Formatter) -> std::fmt::Result {
        write!(
            f,
            "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
            sanitize_csv_field(&self.action),
            to_string_or_empty(self.process_id),
            optional_str_or_default(self.image.as_deref()),
            optional_str_or_default(self.signing_id.as_deref()),
            optional_str_or_default(self.team_id.as_deref()),
            to_string_or_empty(self.platform_binary),
            to_string_or_empty(self.user_id),
            optional_str_or_default(self.user.as_deref()),
            optional_str_or_default(self.target_filename.as_deref()),
            optional_str_or_default(self.previous_filename.as_deref()),
            self.endpoint,
        )
    }
}

impl ResponseRangeData for MacosFile {
    fn response_data(&self, timestamp: i64, sensor: &str) -> Result<Vec<u8>, bincode::Error> {
        let csv = format!("{}\t{sensor}\t{self}", convert_time_format(timestamp));
        bincode::serialize(&Some((timestamp, sensor, csv.as_bytes())))
    }
}

/// The start or end of a network flow on a macOS endpoint (senta kind 1203).
///
/// The process fields, `process_id` to `user`, describe the process that owns
/// the flow.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct MacosNetwork {
    /// The action: `connect` or `disconnect`. Unknown values are kept.
    pub action: String,
    /// The flow identifier, the same in the `connect` and `disconnect` records
    /// of one flow.
    pub flow_id: Uuid,
    /// The ID of the process that owns the flow.
    pub process_id: Option<u32>,
    /// The path of the process's executable.
    pub image: Option<String>,
    /// The signing identifier of the executable's code signature.
    pub signing_id: Option<String>,
    /// The team identifier of the executable's code signature.
    pub team_id: Option<String>,
    /// Whether the binary is part of macOS.
    pub platform_binary: Option<bool>,
    /// The effective user ID of the process.
    pub user_id: Option<u32>,
    /// The name of the user `user_id` identifies.
    pub user: Option<String>,
    /// The ID of the process that opened the flow on behalf of the main
    /// process.
    pub via_process_id: Option<u32>,
    /// The executable path of the process that opened the flow on behalf of the
    /// main process.
    pub via_image: Option<String>,
    /// The IP protocol number.
    pub protocol: Option<u8>,
    /// Whether this Mac opened the connection.
    pub initiated: Option<bool>,
    pub local_ip: Option<IpAddr>,
    pub local_port: Option<u16>,
    pub remote_ip: Option<IpAddr>,
    pub remote_port: Option<u16>,
    pub remote_hostname: Option<String>,
    pub dns_query: Option<String>,
    /// The number of DNS flows merged into the record.
    pub dns_count: Option<u32>,
    /// The time the flow ended, in nanoseconds since the Unix epoch.
    pub ended_at: Option<i64>,
    pub bytes_in: Option<u64>,
    pub bytes_out: Option<u64>,
    pub endpoint: EndpointHeader,
}

impl Display for MacosNetwork {
    /// Writes one tab-separated column per field, then the header's columns.
    fn fmt(&self, f: &mut Formatter) -> std::fmt::Result {
        write!(
            f,
            "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t\
             {}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
            sanitize_csv_field(&self.action),
            self.flow_id,
            to_string_or_empty(self.process_id),
            optional_str_or_default(self.image.as_deref()),
            optional_str_or_default(self.signing_id.as_deref()),
            optional_str_or_default(self.team_id.as_deref()),
            to_string_or_empty(self.platform_binary),
            to_string_or_empty(self.user_id),
            optional_str_or_default(self.user.as_deref()),
            to_string_or_empty(self.via_process_id),
            optional_str_or_default(self.via_image.as_deref()),
            to_string_or_empty(self.protocol),
            to_string_or_empty(self.initiated),
            to_string_or_empty(self.local_ip),
            to_string_or_empty(self.local_port),
            to_string_or_empty(self.remote_ip),
            to_string_or_empty(self.remote_port),
            optional_str_or_default(self.remote_hostname.as_deref()),
            optional_str_or_default(self.dns_query.as_deref()),
            to_string_or_empty(self.dns_count),
            to_string_or_empty(self.ended_at.map(convert_time_format)),
            to_string_or_empty(self.bytes_in),
            to_string_or_empty(self.bytes_out),
            self.endpoint,
        )
    }
}

impl ResponseRangeData for MacosNetwork {
    fn response_data(&self, timestamp: i64, sensor: &str) -> Result<Vec<u8>, bincode::Error> {
        let csv = format!("{}\t{sensor}\t{self}", convert_time_format(timestamp));
        bincode::serialize(&Some((timestamp, sensor, csv.as_bytes())))
    }
}

/// Any other event on a macOS endpoint (senta kinds 1204 to 1211).
///
/// The process fields, `process_id` to `user`, describe the process that
/// requested the action.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct MacosEvent {
    /// The original record kind: 1204 mount, 1205 login, 1206 account, 1207
    /// launch item, 1208 injection, 1209 library, 1210 security or 1211 unified
    /// log. Unknown values are kept.
    pub senta_kind: u16,
    /// The event name within `senta_kind`. Unknown values are kept.
    pub event: String,
    /// The ID of the process that requested the action.
    pub process_id: Option<u32>,
    /// The path of the process's executable.
    pub image: Option<String>,
    /// The signing identifier of the executable's code signature.
    pub signing_id: Option<String>,
    /// The team identifier of the executable's code signature.
    pub team_id: Option<String>,
    /// Whether the binary is part of macOS.
    pub platform_binary: Option<bool>,
    /// The effective user ID of the process.
    pub user_id: Option<u32>,
    /// The name of the user `user_id` identifies.
    pub user: Option<String>,
    /// The system daemon that reported the event, when it is not the main
    /// process.
    pub submitter_image: Option<String>,
    /// The event's own fields; empty when absent. Every value is a
    /// [`LogValue::Text`](super::log::LogValue::Text). Order is kept and a name
    /// may repeat.
    pub fields: Vec<LogField>,
    pub endpoint: EndpointHeader,
}

impl Display for MacosEvent {
    /// Writes one tab-separated column per field, then the header's columns.
    fn fmt(&self, f: &mut Formatter) -> std::fmt::Result {
        write!(
            f,
            "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
            self.senta_kind,
            sanitize_csv_field(&self.event),
            to_string_or_empty(self.process_id),
            optional_str_or_default(self.image.as_deref()),
            optional_str_or_default(self.signing_id.as_deref()),
            optional_str_or_default(self.team_id.as_deref()),
            to_string_or_empty(self.platform_binary),
            to_string_or_empty(self.user_id),
            optional_str_or_default(self.user.as_deref()),
            optional_str_or_default(self.submitter_image.as_deref()),
            log_list_or_default(Some(&self.fields)),
            self.endpoint,
        )
    }
}

impl ResponseRangeData for MacosEvent {
    fn response_data(&self, timestamp: i64, sensor: &str) -> Result<Vec<u8>, bincode::Error> {
        let csv = format!("{}\t{sensor}\t{self}", convert_time_format(timestamp));
        bincode::serialize(&Some((timestamp, sensor, csv.as_bytes())))
    }
}

#[cfg(test)]
mod tests {
    use std::fmt::Debug;

    use serde::de::DeserializeOwned;

    use super::*;
    use crate::ingest::{
        endpoint::{
            ENDPOINT_HEADER_COLUMNS,
            fixtures::{ENDPOINT_HEADER_CSV, endpoint_header},
        },
        log::LogValue,
    };

    const FLOW_ID: &str = "ABCDEF01-2345-6789-ABCD-EF0123456789";

    /// Asserts that `record` is stored as `stored` and read back unchanged,
    /// that its line is `columns` and then the header, and that its response
    /// carries the timestamp, the sensor and that line.
    ///
    /// `stored` is written with its own types, so it pins the types as well as
    /// the order. Nested tuples add no framing in bincode.
    fn assert_record<T, S>(record: &T, stored: &S, columns: &[&str])
    where
        T: Serialize + DeserializeOwned + PartialEq + Debug + Display + ResponseRangeData,
        S: Serialize,
    {
        let bytes = bincode::serialize(record).unwrap();
        assert_eq!(bytes, bincode::serialize(stored).unwrap());
        assert_eq!(&bincode::deserialize::<T>(&bytes).unwrap(), record);

        let line = record.to_string();
        assert_eq!(
            line,
            format!("{}\t{ENDPOINT_HEADER_CSV}", columns.join("\t"))
        );
        assert_eq!(
            line.split('\t').count(),
            columns.len() + ENDPOINT_HEADER_COLUMNS
        );
        assert!(!line.contains(['\n', '\r']));

        let response = record.response_data(1_000_000_001, "sensor").unwrap();
        assert_eq!(
            bincode::deserialize::<Option<(i64, String, Vec<u8>)>>(&response).unwrap(),
            Some((
                1_000_000_001,
                "sensor".to_string(),
                format!("1970-01-01T00:00:01.000000001+00:00\tsensor\t{line}").into_bytes(),
            ))
        );
    }

    fn text(name: &str, value: &str) -> LogField {
        LogField {
            name: name.to_string(),
            value: LogValue::Text(value.to_string()),
        }
    }

    type StoredProcess = (
        Option<u32>,
        Option<&'static str>,
        Option<&'static str>,
        Option<&'static str>,
        Option<bool>,
        Option<u32>,
        Option<&'static str>,
    );

    /// The stored process fields of the filled records.
    const PROCESS: StoredProcess = (
        Some(501),
        Some("/bin/my\ttool"),
        Some("com.example.tool"),
        Some("TEAM123456"),
        Some(true),
        Some(0),
        Some("root\r\n"),
    );
    const PROCESS_COLUMNS: [&str; 7] = [
        "501",
        "/bin/my tool",
        "com.example.tool",
        "TEAM123456",
        "true",
        "0",
        "root  ",
    ];
    const NO_PROCESS: StoredProcess = (None, None, None, None, None, None, None);
    /// The stored process fields of the records with empty strings.
    const EMPTY_PROCESS: StoredProcess = (None, Some(""), Some(""), Some(""), None, None, Some(""));
    const NONE: Option<&str> = None;
    const EMPTY: Option<&str> = Some("");

    /// Joins the leading, process and remaining columns.
    fn with_process<'a>(before: &[&'a str], after: &[&'a str]) -> Vec<&'a str> {
        [before, &PROCESS_COLUMNS, after].concat()
    }

    fn process_exec() -> MacosProcessExec {
        MacosProcessExec {
            action: "exec".to_string(),
            process_id: Some(501),
            image: Some("/bin/my\ttool".to_string()),
            signing_id: Some("com.example.tool".to_string()),
            team_id: Some("TEAM123456".to_string()),
            platform_binary: Some(true),
            user_id: Some(0),
            user: Some("root\r\n".to_string()),
            command_line: Some("tool a\tb c\nd".to_string()),
            args: ["tool", "a\tb", "c\r\nd", "", "say \"hi\""]
                .map(ToString::to_string)
                .to_vec(),
            args_truncated: Some(false),
            current_directory: Some("/tmp".to_string()),
            script_path: Some("/tmp/run.sh".to_string()),
            tty: Some("/dev/ttys001".to_string()),
            cdhash: Some("00ff".to_string()),
            sha256: Some("abcdef".to_string()),
            quarantined: Some(true),
            previous_process_key: Some(vec![0x00, 0xab]),
            parent_process_key: Some(vec![0x01, 0xcd]),
            parent_process_id: Some(1),
            parent_image: Some("/sbin/launchd".to_string()),
            parent_command_line: Some("launchd\t-s".to_string()),
            responsible_process_key: Some(vec![0x02, 0xef]),
            responsible_image: Some("/Applications/Terminal".to_string()),
            endpoint: endpoint_header(),
        }
    }

    fn minimal_process_exec() -> MacosProcessExec {
        MacosProcessExec {
            action: "fork".to_string(),
            process_id: None,
            image: None,
            signing_id: None,
            team_id: None,
            platform_binary: None,
            user_id: None,
            user: None,
            command_line: None,
            args: Vec::new(),
            args_truncated: None,
            current_directory: None,
            script_path: None,
            tty: None,
            cdhash: None,
            sha256: None,
            quarantined: None,
            previous_process_key: None,
            parent_process_key: None,
            parent_process_id: None,
            parent_image: None,
            parent_command_line: None,
            responsible_process_key: None,
            responsible_image: None,
            endpoint: endpoint_header(),
        }
    }

    #[test]
    fn process_exec_filled() {
        assert_record(
            &process_exec(),
            &(
                "exec",
                PROCESS,
                (
                    Some("tool a\tb c\nd"),
                    vec!["tool", "a\tb", "c\r\nd", "", "say \"hi\""],
                    Some(false),
                    Some("/tmp"),
                    Some("/tmp/run.sh"),
                    Some("/dev/ttys001"),
                    Some("00ff"),
                    Some("abcdef"),
                    Some(true),
                ),
                (
                    Some(vec![0x00_u8, 0xab]),
                    Some(vec![0x01_u8, 0xcd]),
                    Some(1_u32),
                    Some("/sbin/launchd"),
                    Some("launchd\t-s"),
                    Some(vec![0x02_u8, 0xef]),
                    Some("/Applications/Terminal"),
                ),
                endpoint_header(),
            ),
            &with_process(
                &["exec"],
                &[
                    "tool a b c d",
                    r#"["tool","a b","c  d","","say \"hi\""]"#,
                    "false",
                    "/tmp",
                    "/tmp/run.sh",
                    "/dev/ttys001",
                    "00ff",
                    "abcdef",
                    "true",
                    "00ab",
                    "01cd",
                    "1",
                    "/sbin/launchd",
                    "launchd -s",
                    "02ef",
                    "/Applications/Terminal",
                ],
            ),
        );
    }

    #[test]
    fn process_exec_args_column_keeps_argument_boundaries() {
        let record = process_exec();
        let line = record.to_string();
        let column = line.split('\t').nth(9).unwrap();
        assert_eq!(
            serde_json::from_str::<Vec<String>>(column).unwrap(),
            ["tool", "a b", "c  d", "", "say \"hi\""]
        );
    }

    #[test]
    fn process_exec_absent_and_empty() {
        let columns = [&["fork"][..], &["-"; 23]].concat();
        assert_record(
            &minimal_process_exec(),
            &(
                "fork",
                NO_PROCESS,
                (
                    NONE,
                    Vec::<&str>::new(),
                    None::<bool>,
                    NONE,
                    NONE,
                    NONE,
                    NONE,
                    NONE,
                    None::<bool>,
                ),
                (
                    None::<Vec<u8>>,
                    None::<Vec<u8>>,
                    None::<u32>,
                    NONE,
                    NONE,
                    None::<Vec<u8>>,
                    NONE,
                ),
                endpoint_header(),
            ),
            &columns,
        );
        assert_record(
            &MacosProcessExec {
                image: Some(String::new()),
                signing_id: Some(String::new()),
                team_id: Some(String::new()),
                user: Some(String::new()),
                command_line: Some(String::new()),
                current_directory: Some(String::new()),
                script_path: Some(String::new()),
                tty: Some(String::new()),
                cdhash: Some(String::new()),
                sha256: Some(String::new()),
                previous_process_key: Some(Vec::new()),
                parent_process_key: Some(Vec::new()),
                parent_image: Some(String::new()),
                parent_command_line: Some(String::new()),
                responsible_process_key: Some(Vec::new()),
                responsible_image: Some(String::new()),
                ..minimal_process_exec()
            },
            &(
                "fork",
                EMPTY_PROCESS,
                (
                    EMPTY,
                    Vec::<&str>::new(),
                    None::<bool>,
                    EMPTY,
                    EMPTY,
                    EMPTY,
                    EMPTY,
                    EMPTY,
                    None::<bool>,
                ),
                (
                    Some(Vec::<u8>::new()),
                    Some(Vec::<u8>::new()),
                    None::<u32>,
                    EMPTY,
                    EMPTY,
                    Some(Vec::<u8>::new()),
                    EMPTY,
                ),
                endpoint_header(),
            ),
            &columns,
        );
    }

    fn minimal_process_exit() -> MacosProcessExit {
        MacosProcessExit {
            action: "exit".to_string(),
            process_id: None,
            image: None,
            signing_id: None,
            team_id: None,
            platform_binary: None,
            user_id: None,
            user: None,
            exit_code: None,
            signal: None,
            endpoint: endpoint_header(),
        }
    }

    #[test]
    fn process_exit_filled() {
        assert_record(
            &MacosProcessExit {
                action: "exit".to_string(),
                process_id: Some(501),
                image: Some("/bin/my\ttool".to_string()),
                signing_id: Some("com.example.tool".to_string()),
                team_id: Some("TEAM123456".to_string()),
                platform_binary: Some(true),
                user_id: Some(0),
                user: Some("root\r\n".to_string()),
                exit_code: Some(-1),
                signal: Some(9),
                endpoint: endpoint_header(),
            },
            &(
                "exit",
                PROCESS,
                Some(-1_i32),
                Some(9_i32),
                endpoint_header(),
            ),
            &with_process(&["exit"], &["-1", "9"]),
        );
    }

    #[test]
    fn process_exit_absent_and_empty() {
        let columns = [&["exit"][..], &["-"; 9]].concat();
        assert_record(
            &minimal_process_exit(),
            &(
                "exit",
                NO_PROCESS,
                None::<i32>,
                None::<i32>,
                endpoint_header(),
            ),
            &columns,
        );
        assert_record(
            &MacosProcessExit {
                image: Some(String::new()),
                signing_id: Some(String::new()),
                team_id: Some(String::new()),
                user: Some(String::new()),
                ..minimal_process_exit()
            },
            &(
                "exit",
                EMPTY_PROCESS,
                None::<i32>,
                None::<i32>,
                endpoint_header(),
            ),
            &columns,
        );
    }

    fn minimal_file() -> MacosFile {
        MacosFile {
            action: "create".to_string(),
            process_id: None,
            image: None,
            signing_id: None,
            team_id: None,
            platform_binary: None,
            user_id: None,
            user: None,
            target_filename: None,
            previous_filename: None,
            endpoint: endpoint_header(),
        }
    }

    #[test]
    fn file_filled() {
        assert_record(
            &MacosFile {
                action: "rename".to_string(),
                process_id: Some(501),
                image: Some("/bin/my\ttool".to_string()),
                signing_id: Some("com.example.tool".to_string()),
                team_id: Some("TEAM123456".to_string()),
                platform_binary: Some(true),
                user_id: Some(0),
                user: Some("root\r\n".to_string()),
                target_filename: Some("/tmp/new\nname".to_string()),
                previous_filename: Some("/tmp/old\tname".to_string()),
                endpoint: endpoint_header(),
            },
            &(
                "rename",
                PROCESS,
                Some("/tmp/new\nname"),
                Some("/tmp/old\tname"),
                endpoint_header(),
            ),
            &with_process(&["rename"], &["/tmp/new name", "/tmp/old name"]),
        );
    }

    #[test]
    fn file_absent_and_empty() {
        let columns = [&["create"][..], &["-"; 9]].concat();
        assert_record(
            &minimal_file(),
            &("create", NO_PROCESS, NONE, NONE, endpoint_header()),
            &columns,
        );
        assert_record(
            &MacosFile {
                image: Some(String::new()),
                signing_id: Some(String::new()),
                team_id: Some(String::new()),
                user: Some(String::new()),
                target_filename: Some(String::new()),
                previous_filename: Some(String::new()),
                ..minimal_file()
            },
            &("create", EMPTY_PROCESS, EMPTY, EMPTY, endpoint_header()),
            &columns,
        );
    }

    fn minimal_network() -> MacosNetwork {
        MacosNetwork {
            action: "connect".to_string(),
            flow_id: FLOW_ID.parse().unwrap(),
            process_id: None,
            image: None,
            signing_id: None,
            team_id: None,
            platform_binary: None,
            user_id: None,
            user: None,
            via_process_id: None,
            via_image: None,
            protocol: None,
            initiated: None,
            local_ip: None,
            local_port: None,
            remote_ip: None,
            remote_port: None,
            remote_hostname: None,
            dns_query: None,
            dns_count: None,
            ended_at: None,
            bytes_in: None,
            bytes_out: None,
            endpoint: endpoint_header(),
        }
    }

    #[test]
    fn network_filled() {
        assert_record(
            &MacosNetwork {
                action: "disconnect".to_string(),
                flow_id: FLOW_ID.parse().unwrap(),
                process_id: Some(501),
                image: Some("/bin/my\ttool".to_string()),
                signing_id: Some("com.example.tool".to_string()),
                team_id: Some("TEAM123456".to_string()),
                platform_binary: Some(true),
                user_id: Some(0),
                user: Some("root\r\n".to_string()),
                via_process_id: Some(77),
                via_image: Some("/usr/libexec/via\tproxy".to_string()),
                protocol: Some(17),
                initiated: Some(false),
                local_ip: Some("192.0.2.1".parse().unwrap()),
                local_port: Some(50_000),
                remote_ip: Some("2001:db8::1".parse().unwrap()),
                remote_port: Some(443),
                remote_hostname: Some("www.example.com".to_string()),
                dns_query: Some("example.com\n".to_string()),
                dns_count: Some(3),
                ended_at: Some(2_500_000_000),
                bytes_in: Some(u64::MAX),
                bytes_out: Some(0),
                endpoint: endpoint_header(),
            },
            &(
                ("disconnect", FLOW_ID.parse::<Uuid>().unwrap()),
                PROCESS,
                (
                    Some(77_u32),
                    Some("/usr/libexec/via\tproxy"),
                    Some(17_u8),
                    Some(false),
                    Some(IpAddr::from([192, 0, 2, 1])),
                    Some(50_000_u16),
                    Some(IpAddr::from([0x2001, 0xdb8, 0, 0, 0, 0, 0, 1])),
                    Some(443_u16),
                ),
                (
                    Some("www.example.com"),
                    Some("example.com\n"),
                    Some(3_u32),
                    Some(2_500_000_000_i64),
                    Some(u64::MAX),
                    Some(0_u64),
                ),
                endpoint_header(),
            ),
            &with_process(
                &["disconnect", "abcdef01-2345-6789-abcd-ef0123456789"],
                &[
                    "77",
                    "/usr/libexec/via proxy",
                    "17",
                    "false",
                    "192.0.2.1",
                    "50000",
                    "2001:db8::1",
                    "443",
                    "www.example.com",
                    "example.com ",
                    "3",
                    "1970-01-01T00:00:02.5+00:00",
                    "18446744073709551615",
                    "0",
                ],
            ),
        );
    }

    #[test]
    fn network_absent_and_empty() {
        let columns = [
            &["connect", "abcdef01-2345-6789-abcd-ef0123456789"][..],
            &["-"; 21],
        ]
        .concat();
        let stored = |process: StoredProcess, string: Option<&'static str>| {
            (
                ("connect", FLOW_ID.parse::<Uuid>().unwrap()),
                process,
                (
                    None::<u32>,
                    string,
                    None::<u8>,
                    None::<bool>,
                    None::<IpAddr>,
                    None::<u16>,
                    None::<IpAddr>,
                    None::<u16>,
                ),
                (
                    string,
                    string,
                    None::<u32>,
                    None::<i64>,
                    None::<u64>,
                    None::<u64>,
                ),
                endpoint_header(),
            )
        };
        assert_record(&minimal_network(), &stored(NO_PROCESS, NONE), &columns);
        assert_record(
            &MacosNetwork {
                image: Some(String::new()),
                signing_id: Some(String::new()),
                team_id: Some(String::new()),
                user: Some(String::new()),
                via_image: Some(String::new()),
                remote_hostname: Some(String::new()),
                dns_query: Some(String::new()),
                ..minimal_network()
            },
            &stored(EMPTY_PROCESS, EMPTY),
            &columns,
        );
    }

    fn minimal_event() -> MacosEvent {
        MacosEvent {
            senta_kind: 1211,
            event: "log".to_string(),
            process_id: None,
            image: None,
            signing_id: None,
            team_id: None,
            platform_binary: None,
            user_id: None,
            user: None,
            submitter_image: None,
            fields: Vec::new(),
            endpoint: endpoint_header(),
        }
    }

    #[test]
    fn event_filled_keeps_field_order_and_repeated_names() {
        let fields = vec![
            text("path", "/z"),
            text("arg", "b\tc"),
            text("path", "/a"),
            text("empty", ""),
        ];
        assert_record(
            &MacosEvent {
                senta_kind: 1204,
                event: "mount".to_string(),
                process_id: Some(501),
                image: Some("/bin/my\ttool".to_string()),
                signing_id: Some("com.example.tool".to_string()),
                team_id: Some("TEAM123456".to_string()),
                platform_binary: Some(true),
                user_id: Some(0),
                user: Some("root\r\n".to_string()),
                submitter_image: Some("/usr/libexec/submit\nd".to_string()),
                fields: fields.clone(),
                endpoint: endpoint_header(),
            },
            &(
                (1204_u16, "mount"),
                PROCESS,
                Some("/usr/libexec/submit\nd"),
                fields,
                endpoint_header(),
            ),
            &with_process(
                &["1204", "mount"],
                &["/usr/libexec/submit d", "path=/z;arg=b c;path=/a;empty=-"],
            ),
        );
    }

    #[test]
    fn event_absent_and_empty() {
        let columns = [&["1211", "log"][..], &["-"; 9]].concat();
        let no_fields = Vec::<LogField>::new();
        assert_record(
            &minimal_event(),
            &(
                (1211_u16, "log"),
                NO_PROCESS,
                NONE,
                &no_fields,
                endpoint_header(),
            ),
            &columns,
        );
        assert_record(
            &MacosEvent {
                image: Some(String::new()),
                signing_id: Some(String::new()),
                team_id: Some(String::new()),
                user: Some(String::new()),
                submitter_image: Some(String::new()),
                ..minimal_event()
            },
            &(
                (1211_u16, "log"),
                EMPTY_PROCESS,
                EMPTY,
                &no_fields,
                endpoint_header(),
            ),
            &columns,
        );
    }

    #[test]
    fn unknown_words_and_unusual_lengths_are_kept() {
        let exec = MacosProcessExec {
            action: "future\taction".to_string(),
            sha256: Some("not a hash".to_string()),
            parent_process_key: Some(vec![0xff; 40]),
            ..minimal_process_exec()
        };
        let event = MacosEvent {
            senta_kind: u16::MAX,
            event: String::new(),
            ..minimal_event()
        };
        let exec_bytes = bincode::serialize(&exec).unwrap();
        assert_eq!(
            bincode::deserialize::<MacosProcessExec>(&exec_bytes).unwrap(),
            exec
        );
        assert!(exec.to_string().starts_with("future action\t"));
        let event_bytes = bincode::serialize(&event).unwrap();
        assert_eq!(
            bincode::deserialize::<MacosEvent>(&event_bytes).unwrap(),
            event
        );
        assert!(event.to_string().starts_with("65535\t-\t"));
    }
}

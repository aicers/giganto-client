//! Stored endpoint rule verdicts and their evidence records.

use std::fmt::{Display, Formatter};

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::{
    bytes_to_hex_or_default, convert_time_format, endpoint::EndpointHeader, log,
    sanitize_csv_field, sysmon, to_string_or_empty, vec_to_string_or_default,
};
use crate::{RawEventKind, publish::range::ResponseRangeData};

/// An endpoint rule verdict or per-minute summary.
///
/// Giganto builds this from a record senta has already validated; this type
/// does not enforce field presence. Summaries omit verdict-only fields,
/// including the optional evidence identifiers and body. The process GUIDs,
/// image, target filename, SHA-256 and event record ID are absent in summaries
/// and are populated in verdicts only when available in the evidence.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct EndpointVerdict {
    /// The verdict identifier.
    pub verdict_id: Uuid,
    /// The verdict reason, or `Summary` for a per-minute summary.
    pub reason: EndpointVerdictReason,
    /// The rule pack SHA-256, as 64 lowercase hexadecimal characters.
    pub pack_sha256: String,
    /// The version of the signed document pointing at the pack.
    pub pack_version: u64,
    /// The Hog rule revision used to build the pack.
    pub hog_revision: u64,
    /// The matching rule; absent only in a summary.
    pub rule: Option<EndpointVerdictRule>,
    /// The evidence senta kind number; absent only in a summary.
    pub matched_kind: Option<u16>,
    /// The matching Giganto field names, without values; empty only in a summary.
    pub matched_fields: Vec<String>,
    /// Whether a matched value hit senta's length limit; absent only in a summary.
    pub value_truncated: Option<bool>,
    /// The senta repetition key; absent only in a summary.
    pub dedup_key: Option<Vec<u8>>,
    /// The process GUID in uppercase, braced Sysmon notation, when available.
    pub process_guid: Option<String>,
    /// The parent GUID in uppercase, braced Sysmon notation, when available.
    pub parent_process_guid: Option<String>,
    /// The evidence image, when available.
    pub image: Option<String>,
    /// The evidence target filename, when available.
    pub target_filename: Option<String>,
    /// The evidence Hashes SHA-256, as 64 lowercase hexadecimal characters, when available.
    pub sha256: Option<String>,
    /// The event log record ID, when available.
    pub event_record_id: Option<u64>,
    /// The evidence body; present only for `NotSent` when senta supplied it.
    pub record: Option<EndpointVerdictRecord>,
    /// Whether the evidence body was truncated; present exactly when `record` is.
    pub record_truncated: Option<bool>,
    /// The endpoint action; absent only in a summary.
    pub action: Option<EndpointVerdictAction>,
    /// The summarized minute start, in ns since the Unix epoch; present only in a summary.
    pub minute: Option<i64>,
    /// The per-rule drop counts; non-empty only in a summary.
    pub dropped: Vec<DroppedVerdicts>,
    /// The verdict record's endpoint header.
    pub endpoint: EndpointHeader,
}

/// A matching rule's metadata.
///
/// Known sources are `sigma_hq` and `sigma_hq_emerging`; known severities are
/// `informational`, `low`, `medium`, `high`, and `critical`. Other strings are
/// preserved as received.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct EndpointVerdictRule {
    /// The rule source, preserving values beyond the known Sigma sources.
    pub source: String,
    /// The rule identifier within its source.
    pub source_rule_id: String,
    /// The version of the source rule.
    pub source_version: String,
    /// The rule title.
    pub title: String,
    /// The severity, preserving values beyond the known severity levels.
    pub severity: String,
    /// The rule author, when supplied.
    pub author: Option<String>,
    /// The rule license, when supplied.
    pub license: Option<String>,
    /// The techniques associated with the rule.
    pub techniques: Vec<String>,
    /// The tactics associated with the rule.
    pub tactics: Vec<String>,
}

/// A per-rule count of dropped verdicts.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct DroppedVerdicts {
    /// The dropped rule's source.
    pub source: String,
    /// The dropped rule's identifier within its source.
    pub source_rule_id: String,
    /// The number of verdicts dropped for this rule in the summarized minute.
    pub count: u64,
}

/// An endpoint verdict reason, preserving unknown strings in `Other`.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum EndpointVerdictReason {
    /// The evidence record was not sent.
    NotSent,
    /// Matching fields were excluded from the sent record.
    FieldsExcluded,
    /// Matching fields changed in the sent record.
    FieldsChanged,
    /// A per-minute summary of dropped verdicts.
    Summary,
    /// An unrecognized wire value, preserved verbatim.
    Other(String),
}

impl Display for EndpointVerdictReason {
    fn fmt(&self, f: &mut Formatter) -> std::fmt::Result {
        match self {
            Self::NotSent => f.write_str("not_sent"),
            Self::FieldsExcluded => f.write_str("fields_excluded"),
            Self::FieldsChanged => f.write_str("fields_changed"),
            Self::Summary => f.write_str("summary"),
            Self::Other(value) => f.write_str(value),
        }
    }
}

impl From<&str> for EndpointVerdictReason {
    fn from(value: &str) -> Self {
        match value {
            "not_sent" => Self::NotSent,
            "fields_excluded" => Self::FieldsExcluded,
            "fields_changed" => Self::FieldsChanged,
            "summary" => Self::Summary,
            other => Self::Other(other.to_owned()),
        }
    }
}

/// An endpoint verdict action, preserving unknown strings in `Other`.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum EndpointVerdictAction {
    /// No action was taken.
    None,
    /// An unrecognized wire value, preserved verbatim.
    Other(String),
}

impl Display for EndpointVerdictAction {
    fn fmt(&self, f: &mut Formatter) -> std::fmt::Result {
        match self {
            Self::None => f.write_str("none"),
            Self::Other(value) => f.write_str(value),
        }
    }
}

impl From<&str> for EndpointVerdictAction {
    fn from(value: &str) -> Self {
        match value {
            "none" => Self::None,
            other => Self::Other(other.to_owned()),
        }
    }
}

/// An evidence record stored using its existing per-kind structure.
///
/// Giganto fills the inner struct exactly as it would have stored the evidence
/// had it been sent. Its endpoint header is the verdict's header with `schema`
/// replaced by the evidence record's schema version. Sysmon structs carry
/// `Some(endpoint)`.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum EndpointVerdictRecord {
    /// A `ProcessCreate` evidence record.
    ProcessCreate(Box<sysmon::ProcessCreate>),
    /// A `FileCreateTime` evidence record.
    FileCreateTime(Box<sysmon::FileCreationTimeChanged>),
    /// A `NetworkConnect` evidence record.
    NetworkConnect(Box<sysmon::NetworkConnection>),
    /// A `ProcessTerminate` evidence record.
    ProcessTerminate(Box<sysmon::ProcessTerminated>),
    /// A `DriverLoad` evidence record.
    DriverLoad(Box<sysmon::DriverLoad>),
    /// An `ImageLoad` evidence record.
    ImageLoad(Box<sysmon::ImageLoaded>),
    /// A `CreateRemoteThread` evidence record.
    CreateRemoteThread(Box<sysmon::CreateRemoteThread>),
    /// A `RawAccessRead` evidence record.
    RawAccessRead(Box<sysmon::RawAccessRead>),
    /// A `ProcessAccess` evidence record.
    ProcessAccess(Box<sysmon::ProcessAccess>),
    /// A `FileCreate` evidence record.
    FileCreate(Box<sysmon::FileCreate>),
    /// A `RegistryObjectAddDel` evidence record.
    RegistryObjectAddDel(Box<sysmon::RegistryObjectAddDel>),
    /// A `RegistryValueSet` evidence record.
    RegistryValueSet(Box<sysmon::RegistryValueSet>),
    /// A `RegistryKeyRename` evidence record.
    RegistryKeyRename(Box<sysmon::RegistryKeyValueRename>),
    /// A `FileCreateStreamHash` evidence record.
    FileCreateStreamHash(Box<sysmon::FileCreateStreamHash>),
    /// A `PipeEvent` evidence record.
    PipeEvent(Box<sysmon::PipeEvent>),
    /// A `DnsQuery` evidence record.
    DnsQuery(Box<sysmon::DnsEvent>),
    /// A `FileDelete` evidence record.
    FileDelete(Box<sysmon::FileDelete>),
    /// A `ProcessTamper` evidence record.
    ProcessTamper(Box<sysmon::ProcessTampering>),
    /// A `FileDeleteDetected` evidence record.
    FileDeleteDetected(Box<sysmon::FileDeleteDetected>),
    /// A `SysmonServiceStateChange` evidence record.
    SysmonServiceStateChange(Box<sysmon::SysmonServiceStateChange>),
    /// A `SysmonConfigChange` evidence record.
    SysmonConfigChange(Box<sysmon::SysmonConfigChange>),
    /// A `SysmonError` evidence record.
    SysmonError(Box<sysmon::SysmonError>),
    /// A `WindowsEventLog` evidence record.
    WindowsEventLog(Box<log::WindowsEventLog>),
    /// A `Journald` evidence record.
    Journald(Box<log::Journald>),
    /// An `Auditd` evidence record.
    Auditd(Box<log::Auditd>),
    /// An `Amsi` evidence record.
    Amsi(Box<log::Amsi>),
}

impl EndpointVerdictRecord {
    /// Returns the raw event kind of the evidence record.
    #[must_use]
    pub fn raw_event_kind(&self) -> RawEventKind {
        match self {
            Self::ProcessCreate(_) => RawEventKind::ProcessCreate,
            Self::FileCreateTime(_) => RawEventKind::FileCreateTime,
            Self::NetworkConnect(_) => RawEventKind::NetworkConnect,
            Self::ProcessTerminate(_) => RawEventKind::ProcessTerminate,
            Self::DriverLoad(_) => RawEventKind::DriverLoad,
            Self::ImageLoad(_) => RawEventKind::ImageLoad,
            Self::CreateRemoteThread(_) => RawEventKind::CreateRemoteThread,
            Self::RawAccessRead(_) => RawEventKind::RawAccessRead,
            Self::ProcessAccess(_) => RawEventKind::ProcessAccess,
            Self::FileCreate(_) => RawEventKind::FileCreate,
            Self::RegistryObjectAddDel(_) => RawEventKind::RegistryObjectAddDel,
            Self::RegistryValueSet(_) => RawEventKind::RegistryValueSet,
            Self::RegistryKeyRename(_) => RawEventKind::RegistryKeyRename,
            Self::FileCreateStreamHash(_) => RawEventKind::FileCreateStreamHash,
            Self::PipeEvent(_) => RawEventKind::PipeEvent,
            Self::DnsQuery(_) => RawEventKind::DnsQuery,
            Self::FileDelete(_) => RawEventKind::FileDelete,
            Self::ProcessTamper(_) => RawEventKind::ProcessTamper,
            Self::FileDeleteDetected(_) => RawEventKind::FileDeleteDetected,
            Self::SysmonServiceStateChange(_) => RawEventKind::SysmonServiceStateChange,
            Self::SysmonConfigChange(_) => RawEventKind::SysmonConfigChange,
            Self::SysmonError(_) => RawEventKind::SysmonError,
            Self::WindowsEventLog(_) => RawEventKind::WindowsEventLog,
            Self::Journald(_) => RawEventKind::Journald,
            Self::Auditd(_) => RawEventKind::Auditd,
            Self::Amsi(_) => RawEventKind::Amsi,
        }
    }
}

impl Display for EndpointVerdictRule {
    /// Writes comma-separated metadata in stored order, with lists joined by `|`.
    fn fmt(&self, f: &mut Formatter) -> std::fmt::Result {
        write!(
            f,
            "{},{},{},{},{},{},{},{},{}",
            sanitize_csv_field(&self.source),
            sanitize_csv_field(&self.source_rule_id),
            sanitize_csv_field(&self.source_version),
            sanitize_csv_field(&self.title),
            sanitize_csv_field(&self.severity),
            sanitize_csv_field(self.author.as_deref().unwrap_or_default()),
            sanitize_csv_field(self.license.as_deref().unwrap_or_default()),
            sanitize_csv_field(&self.techniques.join("|")),
            sanitize_csv_field(&self.tactics.join("|"))
        )
    }
}

impl Display for DroppedVerdicts {
    /// Writes `source,source_rule_id,count`.
    fn fmt(&self, f: &mut Formatter) -> std::fmt::Result {
        write!(
            f,
            "{},{},{}",
            sanitize_csv_field(&self.source),
            sanitize_csv_field(&self.source_rule_id),
            self.count
        )
    }
}

impl Display for EndpointVerdict {
    /// Writes tab-separated fields with header columns last and no evidence body.
    fn fmt(&self, f: &mut Formatter) -> std::fmt::Result {
        write!(
            f,
            "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
            self.verdict_id,
            sanitize_csv_field(&self.reason.to_string()),
            sanitize_csv_field(&self.pack_sha256),
            self.pack_version,
            self.hog_revision,
            sanitize_csv_field(&to_string_or_empty(self.rule.as_ref())),
            to_string_or_empty(self.matched_kind),
            vec_to_string_or_default(&self.matched_fields),
            to_string_or_empty(self.value_truncated),
            bytes_to_hex_or_default(self.dedup_key.as_deref().unwrap_or_default()),
            sanitize_csv_field(&to_string_or_empty(self.process_guid.as_ref())),
            sanitize_csv_field(&to_string_or_empty(self.parent_process_guid.as_ref())),
            sanitize_csv_field(&to_string_or_empty(self.image.as_ref())),
            sanitize_csv_field(&to_string_or_empty(self.target_filename.as_ref())),
            sanitize_csv_field(&to_string_or_empty(self.sha256.as_ref())),
            to_string_or_empty(self.event_record_id),
            to_string_or_empty(
                self.record
                    .as_ref()
                    .map(|record| match record.raw_event_kind() {
                        // IntoStaticStr selects the legacy alias when both names have equal length.
                        RawEventKind::DnsQuery => "dns_query",
                        kind => <&'static str>::from(kind),
                    })
            ),
            to_string_or_empty(self.record_truncated),
            sanitize_csv_field(&to_string_or_empty(self.action.as_ref())),
            to_string_or_empty(self.minute.map(convert_time_format)),
            if self.dropped.is_empty() {
                "-".to_owned()
            } else {
                self.dropped
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(";")
            },
            self.endpoint
        )
    }
}

impl ResponseRangeData for EndpointVerdict {
    fn response_data(&self, timestamp: i64, sensor: &str) -> Result<Vec<u8>, bincode::Error> {
        let csv = format!("{}\t{sensor}\t{self}", convert_time_format(timestamp));
        bincode::serialize(&Some((timestamp, sensor, csv.as_bytes())))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ingest::endpoint::{CollectionMode, NetStateSource, OsFamily};

    fn header() -> EndpointHeader {
        EndpointHeader {
            endpoint_id: Uuid::nil(),
            stream: Uuid::nil(),
            seq: 7,
            event_time: 0,
            collected_at: 1,
            clock_offset: None,
            hostname: "host".into(),
            ips: vec![],
            default_route_ip: None,
            net_state_source: NetStateSource::Observed,
            os_family: OsFamily::Windows,
            os_version: "11".into(),
            collection_mode: CollectionMode::Essential,
            process_key: None,
            schema: 2,
        }
    }

    fn rule() -> EndpointVerdictRule {
        EndpointVerdictRule {
            source: "sigma_hq".into(),
            source_rule_id: "rule-id".into(),
            source_version: "v1".into(),
            title: "title".into(),
            severity: "high".into(),
            author: Some("author".into()),
            license: Some("license".into()),
            techniques: vec!["T1".into(), "T2".into()],
            tactics: vec!["TA1".into()],
        }
    }

    fn verdict() -> EndpointVerdict {
        EndpointVerdict {
            verdict_id: Uuid::nil(),
            reason: EndpointVerdictReason::NotSent,
            pack_sha256: "a".repeat(64),
            pack_version: 3,
            hog_revision: 4,
            rule: Some(rule()),
            matched_kind: Some(1),
            matched_fields: vec!["command_line".into()],
            value_truncated: Some(true),
            dedup_key: Some(vec![0, 15, 255]),
            process_guid: Some("{AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE}".into()),
            parent_process_guid: Some("{11111111-2222-3333-4444-555555555555}".into()),
            image: Some("image".into()),
            target_filename: Some("target".into()),
            sha256: Some("b".repeat(64)),
            event_record_id: Some(9),
            record: Some(evidence().remove(0)),
            record_truncated: Some(false),
            action: Some(EndpointVerdictAction::None),
            minute: None,
            dropped: vec![],
            endpoint: header(),
        }
    }

    fn summary() -> EndpointVerdict {
        EndpointVerdict {
            verdict_id: Uuid::nil(),
            reason: EndpointVerdictReason::Summary,
            pack_sha256: "a".repeat(64),
            pack_version: 3,
            hog_revision: 4,
            rule: None,
            matched_kind: None,
            matched_fields: vec![],
            value_truncated: None,
            dedup_key: None,
            process_guid: None,
            parent_process_guid: None,
            image: None,
            target_filename: None,
            sha256: None,
            event_record_id: None,
            record: None,
            record_truncated: None,
            action: None,
            minute: Some(0),
            dropped: vec![
                DroppedVerdicts {
                    source: "sigma_hq".into(),
                    source_rule_id: "one".into(),
                    count: 5,
                },
                DroppedVerdicts {
                    source: "sigma_hq_emerging".into(),
                    source_rule_id: "two".into(),
                    count: 6,
                },
            ],
            endpoint: header(),
        }
    }

    fn round_trip<T>(value: &T)
    where
        T: Serialize + serde::de::DeserializeOwned + PartialEq + std::fmt::Debug,
    {
        assert_eq!(
            &bincode::deserialize::<T>(&bincode::serialize(value).unwrap()).unwrap(),
            value
        );
    }

    // Explicit per-kind fixtures keep the stored evidence types visible in the test.
    #[allow(clippy::too_many_lines)]
    fn evidence() -> Vec<EndpointVerdictRecord> {
        let mut endpoint = header();
        endpoint.schema = 1;
        vec![
            EndpointVerdictRecord::ProcessCreate(Box::new(sysmon::ProcessCreate {
                agent_name: "agent_name".into(),
                agent_id: "agent_id".into(),
                process_guid: "process_guid".into(),
                process_id: 42,
                image: "image".into(),
                file_version: "file_version".into(),
                description: "description".into(),
                product: "product".into(),
                company: "company".into(),
                original_file_name: "original_file_name".into(),
                command_line: "PRIVATE_COMMAND_LINE".into(),
                current_directory: "current_directory".into(),
                user: "user".into(),
                logon_guid: "logon_guid".into(),
                logon_id: 42,
                terminal_session_id: 42,
                integrity_level: "integrity_level".into(),
                hashes: vec![],
                parent_process_guid: "parent_process_guid".into(),
                parent_process_id: 42,
                parent_image: "parent_image".into(),
                parent_command_line: "parent_command_line".into(),
                parent_user: "parent_user".into(),
                endpoint: Some(endpoint.clone()),
                logon_id_full: None,
            })),
            EndpointVerdictRecord::FileCreateTime(Box::new(sysmon::FileCreationTimeChanged {
                agent_name: "agent_name".into(),
                agent_id: "agent_id".into(),
                process_guid: "process_guid".into(),
                process_id: 42,
                image: "image".into(),
                target_filename: "target_filename".into(),
                creation_utc_time: 42,
                previous_creation_utc_time: 42,
                user: "user".into(),
                endpoint: Some(endpoint.clone()),
            })),
            EndpointVerdictRecord::NetworkConnect(Box::new(sysmon::NetworkConnection {
                agent_name: "agent_name".into(),
                agent_id: "agent_id".into(),
                process_guid: "process_guid".into(),
                process_id: 42,
                image: "image".into(),
                user: "user".into(),
                protocol: "protocol".into(),
                initiated: true,
                source_is_ipv6: true,
                source_ip: "127.0.0.1".parse().unwrap(),
                source_hostname: "source_hostname".into(),
                source_port: 42,
                source_port_name: "source_port_name".into(),
                destination_is_ipv6: true,
                destination_ip: "127.0.0.1".parse().unwrap(),
                destination_hostname: "destination_hostname".into(),
                destination_port: 42,
                destination_port_name: "destination_port_name".into(),
                endpoint: Some(endpoint.clone()),
            })),
            EndpointVerdictRecord::ProcessTerminate(Box::new(sysmon::ProcessTerminated {
                agent_name: "agent_name".into(),
                agent_id: "agent_id".into(),
                process_guid: "process_guid".into(),
                process_id: 42,
                image: "image".into(),
                user: "user".into(),
                endpoint: Some(endpoint.clone()),
            })),
            EndpointVerdictRecord::DriverLoad(Box::new(sysmon::DriverLoad {
                agent_name: "agent_name".into(),
                agent_id: "agent_id".into(),
                image_loaded: "image_loaded".into(),
                hashes: vec![],
                signed: true,
                signature: "signature".into(),
                signature_status: "signature_status".into(),
                endpoint: Some(endpoint.clone()),
            })),
            EndpointVerdictRecord::ImageLoad(Box::new(sysmon::ImageLoaded {
                agent_name: "agent_name".into(),
                agent_id: "agent_id".into(),
                process_guid: "process_guid".into(),
                process_id: 42,
                image: "image".into(),
                image_loaded: "image_loaded".into(),
                file_version: "file_version".into(),
                description: "description".into(),
                product: "product".into(),
                company: "company".into(),
                original_file_name: "original_file_name".into(),
                hashes: vec![],
                signed: true,
                signature: "signature".into(),
                signature_status: "signature_status".into(),
                user: "user".into(),
                endpoint: Some(endpoint.clone()),
            })),
            EndpointVerdictRecord::CreateRemoteThread(Box::new(sysmon::CreateRemoteThread {
                agent_name: "agent_name".into(),
                agent_id: "agent_id".into(),
                source_process_guid: "source_process_guid".into(),
                source_process_id: 42,
                source_image: "source_image".into(),
                target_process_guid: "target_process_guid".into(),
                target_process_id: 42,
                target_image: "target_image".into(),
                new_thread_id: 42,
                start_address: "start_address".into(),
                start_module: "start_module".into(),
                start_function: "start_function".into(),
                source_user: "source_user".into(),
                target_user: "target_user".into(),
                endpoint: Some(endpoint.clone()),
            })),
            EndpointVerdictRecord::RawAccessRead(Box::new(sysmon::RawAccessRead {
                agent_name: "agent_name".into(),
                agent_id: "agent_id".into(),
                process_guid: "process_guid".into(),
                process_id: 42,
                image: "image".into(),
                device: "device".into(),
                user: "user".into(),
                endpoint: Some(endpoint.clone()),
            })),
            EndpointVerdictRecord::ProcessAccess(Box::new(sysmon::ProcessAccess {
                agent_name: "agent_name".into(),
                agent_id: "agent_id".into(),
                source_process_guid: "source_process_guid".into(),
                source_process_id: 42,
                source_thread_id: 42,
                source_image: "source_image".into(),
                target_process_guid: "target_process_guid".into(),
                target_process_id: 42,
                target_image: "target_image".into(),
                granted_access: 42,
                call_trace: "call_trace".into(),
                source_user: "source_user".into(),
                target_user: "target_user".into(),
                endpoint: Some(endpoint.clone()),
            })),
            EndpointVerdictRecord::FileCreate(Box::new(sysmon::FileCreate {
                agent_name: "agent_name".into(),
                agent_id: "agent_id".into(),
                process_guid: "process_guid".into(),
                process_id: 42,
                image: "image".into(),
                target_filename: "target_filename".into(),
                creation_utc_time: 42,
                user: "user".into(),
                endpoint: Some(endpoint.clone()),
            })),
            EndpointVerdictRecord::RegistryObjectAddDel(Box::new(sysmon::RegistryObjectAddDel {
                agent_name: "agent_name".into(),
                agent_id: "agent_id".into(),
                event_type: "event_type".into(),
                process_guid: "process_guid".into(),
                process_id: 42,
                image: "image".into(),
                target_object: "target_object".into(),
                user: "user".into(),
                endpoint: Some(endpoint.clone()),
            })),
            EndpointVerdictRecord::RegistryValueSet(Box::new(sysmon::RegistryValueSet {
                agent_name: "agent_name".into(),
                agent_id: "agent_id".into(),
                event_type: "event_type".into(),
                process_guid: "process_guid".into(),
                process_id: 42,
                image: "image".into(),
                target_object: "target_object".into(),
                details: "details".into(),
                user: "user".into(),
                endpoint: Some(endpoint.clone()),
            })),
            EndpointVerdictRecord::RegistryKeyRename(Box::new(sysmon::RegistryKeyValueRename {
                agent_name: "agent_name".into(),
                agent_id: "agent_id".into(),
                event_type: "event_type".into(),
                process_guid: "process_guid".into(),
                process_id: 42,
                image: "image".into(),
                target_object: "target_object".into(),
                new_name: "new_name".into(),
                user: "user".into(),
                endpoint: Some(endpoint.clone()),
            })),
            EndpointVerdictRecord::FileCreateStreamHash(Box::new(sysmon::FileCreateStreamHash {
                agent_name: "agent_name".into(),
                agent_id: "agent_id".into(),
                process_guid: "process_guid".into(),
                process_id: 42,
                image: "image".into(),
                target_filename: "target_filename".into(),
                creation_utc_time: 42,
                hash: vec![],
                contents: "contents".into(),
                user: "user".into(),
                endpoint: Some(endpoint.clone()),
            })),
            EndpointVerdictRecord::PipeEvent(Box::new(sysmon::PipeEvent {
                agent_name: "agent_name".into(),
                agent_id: "agent_id".into(),
                event_type: "event_type".into(),
                process_guid: "process_guid".into(),
                process_id: 42,
                pipe_name: "pipe_name".into(),
                image: "image".into(),
                user: "user".into(),
                endpoint: Some(endpoint.clone()),
            })),
            EndpointVerdictRecord::DnsQuery(Box::new(sysmon::DnsEvent {
                agent_name: "agent_name".into(),
                agent_id: "agent_id".into(),
                process_guid: "process_guid".into(),
                process_id: 42,
                query_name: "query_name".into(),
                query_status: 42,
                query_results: vec![],
                image: "image".into(),
                user: "user".into(),
                endpoint: Some(endpoint.clone()),
            })),
            EndpointVerdictRecord::FileDelete(Box::new(sysmon::FileDelete {
                agent_name: "agent_name".into(),
                agent_id: "agent_id".into(),
                process_guid: "process_guid".into(),
                process_id: 42,
                user: "user".into(),
                image: "image".into(),
                target_filename: "target_filename".into(),
                hashes: vec![],
                is_executable: true,
                archived: true,
                endpoint: Some(endpoint.clone()),
            })),
            EndpointVerdictRecord::ProcessTamper(Box::new(sysmon::ProcessTampering {
                agent_name: "agent_name".into(),
                agent_id: "agent_id".into(),
                process_guid: "process_guid".into(),
                process_id: 42,
                image: "image".into(),
                tamper_type: "tamper_type".into(),
                user: "user".into(),
                endpoint: Some(endpoint.clone()),
            })),
            EndpointVerdictRecord::FileDeleteDetected(Box::new(sysmon::FileDeleteDetected {
                agent_name: "agent_name".into(),
                agent_id: "agent_id".into(),
                process_guid: "process_guid".into(),
                process_id: 42,
                user: "user".into(),
                image: "image".into(),
                target_filename: "target_filename".into(),
                hashes: vec![],
                is_executable: true,
                endpoint: Some(endpoint.clone()),
            })),
            EndpointVerdictRecord::SysmonServiceStateChange(Box::new(
                sysmon::SysmonServiceStateChange {
                    agent_name: "agent_name".into(),
                    agent_id: "agent_id".into(),
                    state: "state".into(),
                    version: "version".into(),
                    schema_version: "schema_version".into(),
                    endpoint: Some(endpoint.clone()),
                },
            )),
            EndpointVerdictRecord::SysmonConfigChange(Box::new(sysmon::SysmonConfigChange {
                agent_name: "agent_name".into(),
                agent_id: "agent_id".into(),
                configuration: "configuration".into(),
                configuration_file_hash: "configuration_file_hash".into(),
                endpoint: Some(endpoint.clone()),
            })),
            EndpointVerdictRecord::SysmonError(Box::new(sysmon::SysmonError {
                agent_name: "agent_name".into(),
                agent_id: "agent_id".into(),
                id: "id".into(),
                description: "description".into(),
                endpoint: Some(endpoint.clone()),
            })),
            EndpointVerdictRecord::WindowsEventLog(Box::new(log::WindowsEventLog {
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
                endpoint: endpoint.clone(),
            })),
            EndpointVerdictRecord::Journald(Box::new(log::Journald {
                fields: None,
                endpoint: endpoint.clone(),
            })),
            EndpointVerdictRecord::Auditd(Box::new(log::Auditd {
                serial: None,
                records: None,
                endpoint: endpoint.clone(),
            })),
            EndpointVerdictRecord::Amsi(Box::new(log::Amsi {
                app_name: "app_name".into(),
                app_family: "app_family".into(),
                content_name: None,
                session: None,
                process_id: None,
                process_start_time: None,
                process_image: None,
                user_sid: None,
                content_state: "content_state".into(),
                content_text: None,
                content_bytes: None,
                original_size: 42,
                truncated: true,
                content_sha256: "content_sha256".into(),
                stored_sha256: None,
                suppressed_count: None,
                provider_dropped: 42,
                endpoint: endpoint.clone(),
            })),
        ]
    }

    #[test]
    fn endpoint_verdict_round_trips() {
        round_trip(&verdict());
        round_trip(&summary());
        let mut excluded = verdict();
        excluded.reason = EndpointVerdictReason::FieldsExcluded;
        excluded.record = None;
        excluded.record_truncated = None;
        round_trip(&excluded);
        let mut unknown = excluded;
        unknown.reason = EndpointVerdictReason::from("blocked_later");
        unknown.action = Some(EndpointVerdictAction::from("blocked"));
        unknown.rule.as_mut().unwrap().source = "future_source".into();
        unknown.rule.as_mut().unwrap().severity = "future_severity".into();
        round_trip(&unknown);
        assert_eq!(unknown.reason.to_string(), "blocked_later");
        assert_eq!(unknown.action.unwrap().to_string(), "blocked");
        for (wire, reason) in [
            ("not_sent", EndpointVerdictReason::NotSent),
            ("fields_excluded", EndpointVerdictReason::FieldsExcluded),
            ("fields_changed", EndpointVerdictReason::FieldsChanged),
            ("summary", EndpointVerdictReason::Summary),
        ] {
            assert_eq!(EndpointVerdictReason::from(wire), reason);
            assert_eq!(reason.to_string(), wire);
            round_trip(&reason);
        }
        assert_eq!(
            EndpointVerdictAction::from("none"),
            EndpointVerdictAction::None
        );
        assert_eq!(EndpointVerdictAction::None.to_string(), "none");
    }

    #[test]
    fn evidence_wire_contract() {
        let expected = [
            (RawEventKind::ProcessCreate, 0_u32, "process_create"),
            (RawEventKind::FileCreateTime, 1_u32, "file_create_time"),
            (RawEventKind::NetworkConnect, 2_u32, "network_connect"),
            (RawEventKind::ProcessTerminate, 3_u32, "process_terminate"),
            (RawEventKind::DriverLoad, 4_u32, "driver_load"),
            (RawEventKind::ImageLoad, 5_u32, "image_load"),
            (
                RawEventKind::CreateRemoteThread,
                6_u32,
                "create_remote_thread",
            ),
            (RawEventKind::RawAccessRead, 7_u32, "raw_access_read"),
            (RawEventKind::ProcessAccess, 8_u32, "process_access"),
            (RawEventKind::FileCreate, 9_u32, "file_create"),
            (
                RawEventKind::RegistryObjectAddDel,
                10_u32,
                "registry_object_add_del",
            ),
            (RawEventKind::RegistryValueSet, 11_u32, "registry_value_set"),
            (
                RawEventKind::RegistryKeyRename,
                12_u32,
                "registry_key_rename",
            ),
            (
                RawEventKind::FileCreateStreamHash,
                13_u32,
                "file_create_stream_hash",
            ),
            (RawEventKind::PipeEvent, 14_u32, "pipe_event"),
            (RawEventKind::DnsQuery, 15_u32, "dns_query"),
            (RawEventKind::FileDelete, 16_u32, "file_delete"),
            (RawEventKind::ProcessTamper, 17_u32, "process_tamper"),
            (
                RawEventKind::FileDeleteDetected,
                18_u32,
                "file_delete_detected",
            ),
            (
                RawEventKind::SysmonServiceStateChange,
                19_u32,
                "sysmon_service_state_change",
            ),
            (
                RawEventKind::SysmonConfigChange,
                20_u32,
                "sysmon_config_change",
            ),
            (RawEventKind::SysmonError, 21_u32, "sysmon_error"),
            (
                RawEventKind::WindowsEventLog,
                22_u32,
                "endpoint_windows_event_log",
            ),
            (RawEventKind::Journald, 23_u32, "endpoint_journald"),
            (RawEventKind::Auditd, 24_u32, "endpoint_auditd"),
            (RawEventKind::Amsi, 25_u32, "endpoint_amsi"),
        ];
        let records = evidence();
        assert_eq!(records.len(), expected.len());
        for (record, (kind, index, name)) in records.into_iter().zip(expected) {
            assert_eq!(record.raw_event_kind(), kind);
            let bytes = bincode::serialize(&record).unwrap();
            assert_eq!(bytes.get(..4).unwrap(), index.to_le_bytes());
            round_trip(&record);
            let mut full = verdict();
            full.record = Some(record);
            round_trip(&full);
            assert_eq!(full.to_string().split('\t').nth(16), Some(name));
        }
    }

    #[test]
    fn stored_field_order() {
        for value in [verdict(), summary()] {
            // Independently concatenate each field's encoding in the stored contract order.
            let expected = [
                bincode::serialize(&value.verdict_id).unwrap(),
                bincode::serialize(&value.reason).unwrap(),
                bincode::serialize(&value.pack_sha256).unwrap(),
                bincode::serialize(&value.pack_version).unwrap(),
                bincode::serialize(&value.hog_revision).unwrap(),
                bincode::serialize(&value.rule).unwrap(),
                bincode::serialize(&value.matched_kind).unwrap(),
                bincode::serialize(&value.matched_fields).unwrap(),
                bincode::serialize(&value.value_truncated).unwrap(),
                bincode::serialize(&value.dedup_key).unwrap(),
                bincode::serialize(&value.process_guid).unwrap(),
                bincode::serialize(&value.parent_process_guid).unwrap(),
                bincode::serialize(&value.image).unwrap(),
                bincode::serialize(&value.target_filename).unwrap(),
                bincode::serialize(&value.sha256).unwrap(),
                bincode::serialize(&value.event_record_id).unwrap(),
                bincode::serialize(&value.record).unwrap(),
                bincode::serialize(&value.record_truncated).unwrap(),
                bincode::serialize(&value.action).unwrap(),
                bincode::serialize(&value.minute).unwrap(),
                bincode::serialize(&value.dropped).unwrap(),
                bincode::serialize(&value.endpoint).unwrap(),
            ]
            .concat();
            assert_eq!(bincode::serialize(&value).unwrap(), expected);
        }
        let rule = rule();
        let expected = [
            bincode::serialize(&rule.source).unwrap(),
            bincode::serialize(&rule.source_rule_id).unwrap(),
            bincode::serialize(&rule.source_version).unwrap(),
            bincode::serialize(&rule.title).unwrap(),
            bincode::serialize(&rule.severity).unwrap(),
            bincode::serialize(&rule.author).unwrap(),
            bincode::serialize(&rule.license).unwrap(),
            bincode::serialize(&rule.techniques).unwrap(),
            bincode::serialize(&rule.tactics).unwrap(),
        ]
        .concat();
        assert_eq!(bincode::serialize(&rule).unwrap(), expected);
        let dropped = &summary().dropped.remove(0);
        let expected = [
            bincode::serialize(&dropped.source).unwrap(),
            bincode::serialize(&dropped.source_rule_id).unwrap(),
            bincode::serialize(&dropped.count).unwrap(),
        ]
        .concat();
        assert_eq!(bincode::serialize(dropped).unwrap(), expected);
    }

    #[test]
    fn display_sanitizes_text_and_preserves_unknown_values() {
        let mut value = verdict();
        let text = "future\tvalue\n\r";
        value.reason = EndpointVerdictReason::from(text);
        value.action = Some(EndpointVerdictAction::from(text));
        value.pack_sha256 = text.into();
        value.matched_fields = vec![text.into(), "second".into()];
        value.process_guid = Some(text.into());
        value.parent_process_guid = Some(text.into());
        value.image = Some(text.into());
        value.target_filename = Some(text.into());
        value.sha256 = Some(text.into());
        let rule = value.rule.as_mut().unwrap();
        rule.source = text.into();
        rule.source_rule_id = text.into();
        rule.source_version = text.into();
        rule.title = text.into();
        rule.severity = text.into();
        rule.author = Some(text.into());
        rule.license = Some(text.into());
        rule.techniques = vec![text.into()];
        rule.tactics = vec![text.into()];
        round_trip(&value);
        let row = value.to_string();
        let columns: Vec<_> = row.split('\t').collect();
        assert_eq!(
            columns.len(),
            21 + super::super::endpoint::ENDPOINT_HEADER_COLUMNS
        );
        assert!(!row.contains(['\n', '\r']));
        for index in [1, 2, 10, 11, 12, 13, 14, 18] {
            assert_eq!(columns.get(index), Some(&"future value  "));
        }
        assert_eq!(
            columns.get(5),
            Some(&["future value  "; 9].join(",").as_str())
        );
        assert_eq!(columns.get(7), Some(&"future value  ,second"));
        assert_eq!(columns.get(16), Some(&"process_create"));
        assert!(!row.contains("PRIVATE_COMMAND_LINE"));

        let mut value = summary();
        let dropped = value.dropped.first_mut().unwrap();
        dropped.source = text.into();
        dropped.source_rule_id = text.into();
        let row = value.to_string();
        assert_eq!(row.split('\t').count(), columns.len());
        assert!(!row.contains(['\n', '\r']));
        assert_eq!(
            row.split('\t').nth(20),
            Some("future value  ,future value  ,5;sigma_hq_emerging,two,6")
        );
        round_trip(&value);
    }

    #[test]
    fn display_keeps_zero_values_and_empty_optional_values() {
        let mut value = verdict();
        value.matched_kind = Some(0);
        value.value_truncated = Some(false);
        value.dedup_key = Some(vec![]);
        value.process_guid = Some(String::new());
        value.parent_process_guid = Some(String::new());
        value.image = Some(String::new());
        value.target_filename = Some(String::new());
        value.sha256 = Some(String::new());
        value.event_record_id = Some(0);
        value.rule.as_mut().unwrap().author = None;
        value.rule.as_mut().unwrap().license = Some(String::new());
        let row = value.to_string();
        let columns: Vec<_> = row.split('\t').collect();
        assert_eq!(
            columns.get(5),
            Some(&"sigma_hq,rule-id,v1,title,high,-,-,T1|T2,TA1")
        );
        assert_eq!(columns.get(6), Some(&"0"));
        assert_eq!(columns.get(8), Some(&"false"));
        assert_eq!(columns.get(9..15), Some(["-"; 6].as_slice()));
        assert_eq!(columns.get(15), Some(&"0"));
        round_trip(&value);
    }

    #[test]
    fn display_and_range_data() {
        let header = concat!(
            "00000000-0000-0000-0000-000000000000\t",
            "00000000-0000-0000-0000-000000000000\t7\t1970-01-01T00:00:00+00:00\t",
            "1970-01-01T00:00:00.000000001+00:00\t-\thost\t-\t-\tobserved\twindows\t11\tessential\t-\t2"
        );
        let full = format!(
            "00000000-0000-0000-0000-000000000000\tnot_sent\t{}\t3\t4\tsigma_hq,rule-id,v1,title,high,author,license,T1|T2,TA1\t1\tcommand_line\ttrue\t000fff\t{{AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE}}\t{{11111111-2222-3333-4444-555555555555}}\timage\ttarget\t{}\t9\tprocess_create\tfalse\tnone\t-\t-\t{header}",
            "a".repeat(64),
            "b".repeat(64)
        );
        let summary_row = format!(
            "00000000-0000-0000-0000-000000000000\tsummary\t{}\t3\t4\t-\t-\t-\t-\t-\t-\t-\t-\t-\t-\t-\t-\t-\t-\t1970-01-01T00:00:00+00:00\tsigma_hq,one,5;sigma_hq_emerging,two,6\t{header}",
            "a".repeat(64)
        );
        for (value, expected) in [(verdict(), full), (summary(), summary_row)] {
            assert_eq!(value.to_string(), expected);
            assert!(!value.to_string().contains("PRIVATE_COMMAND_LINE"));
            let bytes = value.response_data(1, "sensor").unwrap();
            let decoded: Option<(i64, String, Vec<u8>)> = bincode::deserialize(&bytes).unwrap();
            assert_eq!(
                decoded,
                Some((
                    1,
                    "sensor".into(),
                    format!("1970-01-01T00:00:00.000000001+00:00\tsensor\t{expected}").into_bytes()
                ))
            );
        }
    }
}

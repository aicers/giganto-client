//! Host state snapshots collected by an endpoint.

use std::fmt::{Display, Formatter};

use serde::{Deserialize, Serialize, Serializer, ser::SerializeMap};

use crate::{
    ingest::{
        convert_time_format, endpoint::EndpointHeader, sanitize_csv_field, to_string_or_empty,
    },
    publish::range::ResponseRangeData,
};

/// A host state snapshot envelope and its named rows.
///
/// Field order is part of the stored bincode format. The envelope, senta kind
/// number and nesting depth are carried without validation.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct HostState {
    pub kind: u16,
    pub snapshot: u64,
    pub state: HostStateKind,
    pub part: u16,
    pub parts: u16,
    pub content_hash: Option<String>,
    pub same_as: Option<u64>,
    pub partial: bool,
    pub error: Option<HostStateError>,
    pub rows: Vec<Vec<(String, HostStateValue)>>,
    pub endpoint: EndpointHeader,
}

/// A snapshot state, in stored bincode variant order.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum HostStateKind {
    Full,
    Unchanged,
    Failed,
}

/// A collection error reported by an endpoint.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct HostStateError {
    pub code: String,
    pub message: String,
}

/// A host state field value, in stored bincode variant order.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum HostStateValue {
    Text(String),
    Int(i64),
    Bool(bool),
    List(Vec<HostStateValue>),
    Fields(Vec<(String, HostStateValue)>),
}

impl Display for HostStateKind {
    fn fmt(&self, f: &mut Formatter) -> std::fmt::Result {
        f.write_str(match self {
            Self::Full => "full",
            Self::Unchanged => "unchanged",
            Self::Failed => "failed",
        })
    }
}

impl Display for HostState {
    /// Writes ten snapshot columns and fifteen endpoint columns, without rows.
    fn fmt(&self, f: &mut Formatter) -> std::fmt::Result {
        write!(
            f,
            "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
            self.kind,
            self.snapshot,
            self.state,
            self.part,
            self.parts,
            sanitize_csv_field(self.content_hash.as_deref().unwrap_or_default()),
            to_string_or_empty(self.same_as),
            self.partial,
            sanitize_csv_field(self.error.as_ref().map_or("", |error| error.code.as_str())),
            self.rows.len(),
            self.endpoint,
        )
    }
}

/// Renders a row as a JSON object, preserving field order and integer precision.
///
/// Text and field names are JSON-escaped, including tabs, carriage returns and
/// newlines. Nested fields use the same object representation recursively.
///
/// # Errors
///
/// Returns an error if JSON serialization fails.
pub fn row_to_json(row: &[(String, HostStateValue)]) -> Result<String, serde_json::Error> {
    serde_json::to_string(&JsonFields(row))
}

/// Renders rows as a JSON array of objects, preserving row and field order.
///
/// An empty row list renders as `[]`; values are mapped as in [`row_to_json`].
///
/// # Errors
///
/// Returns an error if JSON serialization fails.
pub fn rows_to_json(rows: &[Vec<(String, HostStateValue)>]) -> Result<String, serde_json::Error> {
    serde_json::to_string(&JsonRows(rows))
}

// These borrowed views keep the JSON value mapping separate from the tagged
// enum representation used by bincode. Serialize maps directly to preserve
// field order without collecting into a sorted JSON object.
struct JsonFields<'a>(&'a [(String, HostStateValue)]);
struct JsonRows<'a>(&'a [Vec<(String, HostStateValue)>]);
struct JsonValue<'a>(&'a HostStateValue);

impl Serialize for JsonFields<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(Some(self.0.len()))?;
        for (name, value) in self.0 {
            map.serialize_entry(name, &JsonValue(value))?;
        }
        map.end()
    }
}

impl Serialize for JsonRows<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_seq(self.0.iter().map(|row| JsonFields(row)))
    }
}

impl Serialize for JsonValue<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self.0 {
            HostStateValue::Text(text) => serializer.serialize_str(text),
            HostStateValue::Int(value) => serializer.serialize_i64(*value),
            HostStateValue::Bool(value) => serializer.serialize_bool(*value),
            HostStateValue::List(values) => serializer.collect_seq(values.iter().map(JsonValue)),
            HostStateValue::Fields(fields) => JsonFields(fields).serialize(serializer),
        }
    }
}

impl ResponseRangeData for HostState {
    fn response_data(&self, timestamp: i64, sensor: &str) -> Result<Vec<u8>, bincode::Error> {
        let rows = rows_to_json(&self.rows).map_err(|error| {
            bincode::ErrorKind::Custom(format!(
                "rendering host state snapshot {} rows as JSON: {error}",
                self.snapshot
            ))
        })?;
        let csv = format!(
            "{}\t{sensor}\t{self}\t{rows}",
            convert_time_format(timestamp)
        );
        bincode::serialize(&Some((timestamp, sensor, csv.as_bytes())))
    }
}

#[cfg(test)]
mod tests {
    use uuid::Uuid;

    use super::*;
    use crate::ingest::endpoint::{
        CollectionMode, ENDPOINT_HEADER_COLUMNS, NetStateSource, OsFamily,
        fixtures::{ENDPOINT_HEADER_CSV, endpoint_header},
    };

    const ROW_JSON: &str = r#"{"z\t\n\"":"a\tb\r\n\"\\\u0000\b\f 한","min":-9223372036854775808,"max":9223372036854775807,"bool":true,"list":["x",false,[7],{"nested":"value"}],"fields":{"z":42,"a":[],"empty":{}}}"#;

    fn row() -> Vec<(String, HostStateValue)> {
        vec![
            (
                "z\t\n\"".to_string(),
                HostStateValue::Text("a\tb\r\n\"\\\0\u{8}\u{c} 한".to_string()),
            ),
            ("min".to_string(), HostStateValue::Int(i64::MIN)),
            ("max".to_string(), HostStateValue::Int(i64::MAX)),
            ("bool".to_string(), HostStateValue::Bool(true)),
            (
                "list".to_string(),
                HostStateValue::List(vec![
                    HostStateValue::Text("x".to_string()),
                    HostStateValue::Bool(false),
                    HostStateValue::List(vec![HostStateValue::Int(7)]),
                    HostStateValue::Fields(vec![(
                        "nested".to_string(),
                        HostStateValue::Text("value".to_string()),
                    )]),
                ]),
            ),
            (
                "fields".to_string(),
                HostStateValue::Fields(vec![
                    ("z".to_string(), HostStateValue::Int(42)),
                    ("a".to_string(), HostStateValue::List(Vec::new())),
                    ("empty".to_string(), HostStateValue::Fields(Vec::new())),
                ]),
            ),
        ]
    }

    fn filled() -> HostState {
        HostState {
            kind: 1300,
            snapshot: 42,
            state: HostStateKind::Full,
            part: 1,
            parts: 2,
            content_hash: Some("sha\t256\r\nhash".to_string()),
            same_as: Some(41),
            partial: true,
            error: Some(HostStateError {
                code: "access\tdenied\r\n".to_string(),
                message: "not included in CSV".to_string(),
            }),
            rows: vec![row(), Vec::new()],
            endpoint: endpoint_header(),
        }
    }

    fn empty() -> HostState {
        HostState {
            kind: 1313,
            snapshot: 43,
            state: HostStateKind::Unchanged,
            part: 0,
            parts: 0,
            content_hash: None,
            same_as: None,
            partial: false,
            error: None,
            rows: Vec::new(),
            endpoint: endpoint_header(),
        }
    }

    #[test]
    fn bincode_round_trips_filled_and_empty_records() {
        // Even inconsistent envelopes are carried without enforcing state rules.
        for record in [filled(), empty()] {
            let bytes = bincode::serialize(&record).unwrap();
            assert_eq!(bincode::deserialize::<HostState>(&bytes).unwrap(), record);
        }
    }

    #[test]
    fn unknown_kinds_and_inconsistent_envelopes_are_carried_unchanged() {
        for kind in [0, u16::MAX] {
            let record = HostState {
                kind,
                state: HostStateKind::Failed,
                part: 7,
                parts: 0,
                ..filled()
            };
            let bytes = bincode::serialize(&record).unwrap();
            assert_eq!(bincode::deserialize::<HostState>(&bytes).unwrap(), record);
            assert_eq!(
                record.to_string(),
                format!(
                    "{kind}\t42\tfailed\t7\t0\tsha 256  hash\t41\ttrue\taccess denied  \t2\t{ENDPOINT_HEADER_CSV}"
                )
            );
            let response = record.response_data(0, "sensor").unwrap();
            let decoded: Option<(i64, String, Vec<u8>)> = bincode::deserialize(&response).unwrap();
            assert_eq!(
                decoded,
                Some((
                    0,
                    "sensor".to_string(),
                    format!("1970-01-01T00:00:00+00:00\tsensor\t{record}\t[{ROW_JSON},{{}}]")
                        .into_bytes(),
                ))
            );
        }
    }

    #[test]
    fn enum_bincode_variants_keep_their_indices() {
        for (value, bytes) in [
            (HostStateKind::Full, [0, 0, 0, 0]),
            (HostStateKind::Unchanged, [1, 0, 0, 0]),
            (HostStateKind::Failed, [2, 0, 0, 0]),
        ] {
            assert_eq!(bincode::serialize(&value).unwrap(), bytes);
            assert_eq!(
                bincode::deserialize::<HostStateKind>(&bytes).unwrap(),
                value
            );
        }
        for (value, bytes) in [
            (
                HostStateValue::Text("x".to_string()),
                vec![0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 120],
            ),
            (
                HostStateValue::Int(-2),
                vec![1, 0, 0, 0, 254, 255, 255, 255, 255, 255, 255, 255],
            ),
            (HostStateValue::Bool(true), vec![2, 0, 0, 0, 1]),
            (
                HostStateValue::List(Vec::new()),
                vec![3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            ),
            (
                HostStateValue::Fields(Vec::new()),
                vec![4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            ),
        ] {
            assert_eq!(bincode::serialize(&value).unwrap(), bytes);
            assert_eq!(
                bincode::deserialize::<HostStateValue>(&bytes).unwrap(),
                value
            );
        }
    }

    #[test]
    fn bincode_record_field_order_is_fixed() {
        let record = HostState {
            kind: 1300,
            snapshot: 1,
            state: HostStateKind::Failed,
            part: 2,
            parts: 3,
            content_hash: Some("h".to_string()),
            same_as: Some(4),
            partial: true,
            error: Some(HostStateError {
                code: "c".to_string(),
                message: "m".to_string(),
            }),
            rows: vec![vec![("x".to_string(), HostStateValue::Int(-2))]],
            endpoint: EndpointHeader {
                endpoint_id: Uuid::nil(),
                stream: Uuid::from_u128(1),
                seq: 9,
                event_time: 10,
                collected_at: 11,
                clock_offset: None,
                hostname: "h".to_string(),
                ips: Vec::new(),
                default_route_ip: None,
                net_state_source: NetStateSource::Unknown,
                os_family: OsFamily::Linux,
                os_version: "v".to_string(),
                collection_mode: CollectionMode::Essential,
                process_key: Some(vec![12]),
                schema: 13,
            },
        };
        let bytes = [
            &[20, 5][..],                                          // kind
            &[1, 0, 0, 0, 0, 0, 0, 0],                             // snapshot
            &[2, 0, 0, 0],                                         // Failed
            &[2, 0, 3, 0],                                         // part, parts
            &[1, 1, 0, 0, 0, 0, 0, 0, 0, 104],                     // Some("h")
            &[1, 4, 0, 0, 0, 0, 0, 0, 0],                          // Some(same_as)
            &[1, 1],                                               // partial, Some(error)
            &[1, 0, 0, 0, 0, 0, 0, 0, 99],                         // code
            &[1, 0, 0, 0, 0, 0, 0, 0, 109],                        // message
            &[1, 0, 0, 0, 0, 0, 0, 0],                             // one row
            &[1, 0, 0, 0, 0, 0, 0, 0],                             // one field
            &[1, 0, 0, 0, 0, 0, 0, 0, 120],                        // name "x"
            &[1, 0, 0, 0, 254, 255, 255, 255, 255, 255, 255, 255], // Int(-2)
            // EndpointHeader, including UUID byte lengths.
            &[16, 0, 0, 0, 0, 0, 0, 0],
            &[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            &[16, 0, 0, 0, 0, 0, 0, 0],
            &[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
            &[9, 0, 0, 0, 0, 0, 0, 0],        // seq
            &[10, 0, 0, 0, 0, 0, 0, 0],       // event_time
            &[11, 0, 0, 0, 0, 0, 0, 0],       // collected_at
            &[0],                             // clock_offset
            &[1, 0, 0, 0, 0, 0, 0, 0, 104],   // hostname
            &[0, 0, 0, 0, 0, 0, 0, 0],        // ips
            &[0],                             // default_route_ip
            &[2, 0, 0, 0],                    // Unknown
            &[1, 0, 0, 0],                    // Linux
            &[1, 0, 0, 0, 0, 0, 0, 0, 118],   // os_version
            &[1, 0, 0, 0],                    // Essential
            &[1, 1, 0, 0, 0, 0, 0, 0, 0, 12], // process_key
            &[13, 0],                         // schema
        ]
        .concat();
        assert_eq!(bincode::serialize(&record).unwrap(), bytes);
        assert_eq!(bincode::deserialize::<HostState>(&bytes).unwrap(), record);
    }

    #[test]
    fn display_has_exact_envelope_and_header_columns_for_all_states() {
        let failed = HostState {
            state: HostStateKind::Failed,
            error: Some(HostStateError {
                code: "failed\tcode\n".to_string(),
                message: "not in CSV".to_string(),
            }),
            ..empty()
        };
        for (record, expected) in [
            (
                filled(),
                "1300\t42\tfull\t1\t2\tsha 256  hash\t41\ttrue\taccess denied  \t2",
            ),
            (empty(), "1313\t43\tunchanged\t0\t0\t-\t-\tfalse\t-\t0"),
            (
                failed,
                "1313\t43\tfailed\t0\t0\t-\t-\tfalse\tfailed code \t0",
            ),
        ] {
            let csv = record.to_string();
            assert_eq!(csv, format!("{expected}\t{ENDPOINT_HEADER_CSV}"));
            assert_eq!(csv.split('\t').count(), 10 + ENDPOINT_HEADER_COLUMNS);
            assert!(!csv.contains(['\r', '\n']));
        }
    }

    #[test]
    fn display_sanitizes_present_empty_text_without_losing_zero_values() {
        let record = HostState {
            content_hash: Some(String::new()),
            same_as: Some(0),
            error: Some(HostStateError {
                code: String::new(),
                message: "not in CSV".to_string(),
            }),
            ..empty()
        };
        assert_eq!(
            record.to_string(),
            format!("1313\t43\tunchanged\t0\t0\t-\t0\tfalse\t-\t0\t{ENDPOINT_HEADER_CSV}")
        );
    }

    #[test]
    fn json_preserves_value_types_order_precision_and_escapes_text() {
        let json = row_to_json(&row()).unwrap();
        assert_eq!(json, ROW_JSON);
        assert!(!json.contains(['\t', '\r', '\n']));
        let decoded: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded.get("min").unwrap().as_i64(), Some(i64::MIN));
        assert_eq!(decoded.get("max").unwrap().as_i64(), Some(i64::MAX));
        assert_eq!(row_to_json(&[]).unwrap(), "{}");
        assert_eq!(rows_to_json(&[]).unwrap(), "[]");
        assert_eq!(
            rows_to_json(&[row(), Vec::new()]).unwrap(),
            format!("[{ROW_JSON},{{}}]")
        );
    }

    #[test]
    fn json_keeps_repeated_field_names_in_order() {
        let fields = vec![
            ("same".to_string(), HostStateValue::Int(1)),
            ("same".to_string(), HostStateValue::Int(2)),
        ];
        assert_eq!(row_to_json(&fields).unwrap(), r#"{"same":1,"same":2}"#);
        assert_eq!(
            row_to_json(&[("nested".to_string(), HostStateValue::Fields(fields))]).unwrap(),
            r#"{"nested":{"same":1,"same":2}}"#
        );
    }

    #[test]
    fn range_response_appends_json_rows_after_all_csv_columns() {
        let timestamp = 1_000_000_001;
        for (record, rows_json) in [
            (filled(), format!("[{ROW_JSON},{{}}]")),
            (empty(), "[]".into()),
        ] {
            let bytes = record.response_data(timestamp, "sensor").unwrap();
            let decoded: Option<(i64, String, Vec<u8>)> = bincode::deserialize(&bytes).unwrap();
            let (decoded_timestamp, sensor, csv_bytes) = decoded.unwrap();
            assert_eq!(decoded_timestamp, timestamp);
            assert_eq!(sensor, "sensor");
            let csv = String::from_utf8(csv_bytes).unwrap();
            assert_eq!(
                csv,
                format!("1970-01-01T00:00:01.000000001+00:00\tsensor\t{record}\t{rows_json}")
            );
            assert_eq!(
                csv.split('\t').count(),
                2 + 10 + ENDPOINT_HEADER_COLUMNS + 1
            );
            assert_eq!(csv.rsplit('\t').next().unwrap(), rows_json);
            assert!(!csv.contains(['\r', '\n']));
        }
    }
}

//! A protocol implementation for sending raw events to the Giganto server.

pub mod endpoint;
pub mod endpoint_verdict;
pub mod host_state;
pub mod log;
pub mod macos;
pub mod netflow;
pub mod network;
pub mod packet_source;
pub mod statistics;
pub mod sysmon;
pub mod timeseries;

use std::fmt::Display;

use quinn::{RecvStream, SendStream};
use serde::{Deserialize, Serialize};

use crate::RawEventKind;
use crate::frame::{self, RecvError, SendError};

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Packet {
    /// The time the packet was captured, in nanoseconds since the Unix epoch
    /// (UTC).
    pub packet_timestamp: i64,
    pub packet: Vec<u8>,
    /// The recording sensor of the request that this packet answers, copied
    /// from [`PcapFilter::sensor`](crate::publish::PcapFilter::sensor).
    ///
    /// The recording sensor is the one whose record describes the session. The
    /// sender of this record may be a different sensor. A sensor does not know
    /// its own name, so it cannot fill this field in any other way.
    pub requested_sensor: String,
}

/// Sends the record type. (`RawEventKind`)
///
/// # Errors
///
/// * `SendError::WriteError` if the record header could not be written
pub async fn send_record_header(
    send: &mut SendStream,
    record_type: RawEventKind,
) -> Result<(), SendError> {
    frame::send_bytes(send, &u32::from(record_type).to_le_bytes()).await?;
    Ok(())
}

/// Sends the record data. (timestamp / record structure)
///
/// # Errors
///
/// * `SendError::SerializationFailure`: if the event data could not be serialized
/// * `SendError::MessageTooLarge`: if the event data is too large
/// * `SendError::WriteError`: if the event data could not be written
pub async fn send_event<T>(
    send: &mut SendStream,
    timestamp: i64,
    record_data: T,
) -> Result<(), SendError>
where
    T: Serialize,
{
    let mut buf = Vec::new();
    frame::prepare_frame(&mut buf, record_data)?;
    frame::send_bytes(send, &timestamp.to_le_bytes()).await?;
    frame::send_bytes(send, &buf).await?;
    Ok(())
}

/// Receives the record type. (`RawEventKind`)
///
/// # Errors
///
/// * `RecvError::ReadError`: if the record header could not be read
pub async fn receive_record_header(recv: &mut RecvStream, buf: &mut [u8]) -> Result<(), RecvError> {
    frame::recv_bytes(recv, buf).await?;
    Ok(())
}

/// Receives the record data. (timestamp / record structure)
///
/// # Errors
///
/// * `RecvError::ReadError`: if the event data could not be read
pub async fn receive_event(recv: &mut RecvStream) -> Result<(Vec<u8>, i64), RecvError> {
    let mut ts_buf = [0; std::mem::size_of::<u64>()];
    frame::recv_bytes(recv, &mut ts_buf).await?;
    let timestamp = i64::from_le_bytes(ts_buf);

    let mut record_buf = Vec::new();
    frame::recv_raw(recv, &mut record_buf).await?;
    Ok((record_buf, timestamp))
}

/// Receives the ack timestamp. (big-endian)
///
/// # Errors
///
/// * `RecvError::ReadError`: if the ack timestamp data could not be read
pub async fn receive_ack_timestamp(recv: &mut RecvStream) -> Result<i64, RecvError> {
    let mut ts_buf = [0; std::mem::size_of::<u64>()];
    frame::recv_bytes(recv, &mut ts_buf).await?;
    let timestamp = i64::from_be_bytes(ts_buf);
    Ok(timestamp)
}

/// Canonical strftime format for range-data datetime fields.
///
/// Serialized values are RFC 3339 with a fixed `+00:00` UTC offset (not `Z`).
/// Sub-second digits use variable width (`%.f`): trailing zeros are trimmed and
/// the fractional part is omitted entirely when the sub-second value is zero.
pub const RFC3339_RANGE_DATA_FORMAT: &str = "%Y-%m-%dT%H:%M:%S%.f%:z";

/// Converts a nanosecond timestamp to the canonical range-data RFC 3339 string.
#[must_use]
pub(crate) fn convert_time_format(timestamp: i64) -> String {
    jiff::Timestamp::from_nanosecond(i128::from(timestamp)).map_or_else(
        |_| format!("INVALID_TIMESTAMP({timestamp})"),
        |ts| ts.strftime(RFC3339_RANGE_DATA_FORMAT).to_string(),
    )
}

pub(crate) fn sanitize_csv_field(s: &str) -> String {
    if s.is_empty() {
        "-".to_string()
    } else {
        s.replace(['\t', '\n', '\r'], " ")
    }
}

pub(crate) fn sanitize_csv_field_bytes(bytes: &[u8]) -> String {
    if bytes.is_empty() {
        "-".to_string()
    } else {
        std::str::from_utf8(bytes)
            .unwrap_or_default()
            .replace(['\t', '\n', '\r'], " ")
    }
}

fn vec_to_string_or_default<T>(vec: &[T]) -> String
where
    T: Display,
{
    if vec.is_empty() {
        "-".to_string()
    } else {
        vec.iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(",")
            .replace(['\t', '\n', '\r'], " ")
    }
}

/// Formats bytes as lowercase hexadecimal.
fn bytes_to_hex(bytes: &[u8]) -> String {
    use std::fmt::Write;

    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut out, b| {
            // Writing to a `String` never fails.
            let _ = write!(out, "{b:02x}");
            out
        })
}

/// Formats bytes as lowercase hexadecimal, or `-` when there are none.
fn bytes_to_hex_or_default(bytes: &[u8]) -> String {
    if bytes.is_empty() {
        "-".to_string()
    } else {
        bytes_to_hex(bytes)
    }
}

/// Formats values as a JSON array, or `-` when there are none.
fn display_json_list<T: Serialize>(values: &[T]) -> Result<String, std::fmt::Error> {
    if values.is_empty() {
        Ok("-".to_string())
    } else {
        serde_json::to_string(values).map_err(|_| std::fmt::Error)
    }
}

fn to_string_or_empty<T: Display>(option: Option<T>) -> String {
    match option {
        Some(val) => val.to_string(),
        None => "-".to_string(),
    }
}

#[cfg(test)]
mod tests {
    use crate::test::wait;

    #[test]
    fn packet_field_order() {
        let packet = super::Packet {
            packet_timestamp: 1234,
            packet: vec![1, 2, 3],
            requested_sensor: "sensor1".to_string(),
        };
        let encoded = bincode::serialize(&packet).unwrap();
        // A tuple independently pins the serialized field order.
        let fields = (1234_i64, vec![1_u8, 2, 3], "sensor1");
        assert_eq!(encoded, bincode::serialize(&fields).unwrap());
        assert_eq!(
            bincode::deserialize::<super::Packet>(&encoded).unwrap(),
            packet
        );
    }

    #[tokio::test]
    async fn send_event_serialization_failure_leaves_stream_unchanged() {
        struct BadSerialize;

        impl serde::Serialize for BadSerialize {
            fn serialize<S>(&self, _serializer: S) -> Result<S::Ok, S::Error>
            where
                S: serde::Serializer,
            {
                Err(serde::ser::Error::custom("forced serialization error"))
            }
        }

        let mut channel = crate::test::channel().await;
        // Serialize part of the body before failing.
        let result = wait(
            "send failing event",
            super::send_event(&mut channel.client.send, 1234, (42_u32, BadSerialize)),
        )
        .await;
        assert!(matches!(
            result,
            Err(super::SendError::SerializationFailure(_))
        ));

        wait(
            "send valid event after failure",
            super::send_event(&mut channel.client.send, -5678, "valid event"),
        )
        .await
        .unwrap();
        channel.client.send.finish().unwrap();

        let (body, timestamp) = wait(
            "receive valid event after failure",
            super::receive_event(&mut channel.server.recv),
        )
        .await
        .unwrap();
        assert_eq!(timestamp, -5678);
        assert_eq!(body, bincode::serialize("valid event").unwrap());
        let mut remaining = [0; 1];
        assert_eq!(
            wait(
                "end of event stream",
                channel.server.recv.read(&mut remaining)
            )
            .await
            .unwrap(),
            None
        );
    }

    #[tokio::test]
    async fn ingest_send_recv() {
        use std::{mem, net::IpAddr};

        use crate::test::channel;

        let mut channel = channel().await;

        // send/recv event type
        wait(
            "super::send_record_header",
            super::send_record_header(&mut channel.client.send, super::RawEventKind::Conn),
        )
        .await
        .unwrap();

        let mut buf = vec![0; mem::size_of::<u32>()];
        wait(
            "super::receive_record_header",
            super::receive_record_header(&mut channel.server.recv, &mut buf),
        )
        .await
        .unwrap();
        assert_eq!(buf, u32::from(super::RawEventKind::Conn).to_le_bytes());

        // send/recv event data
        let conn = super::network::Conn {
            orig_addr: "192.168.4.76".parse::<IpAddr>().unwrap(),
            orig_port: 46378,
            resp_addr: "192.168.4.76".parse::<IpAddr>().unwrap(),
            resp_port: 80,
            proto: 6,
            conn_state: String::new(),
            start_time: 500,
            duration: 500,
            service: "-".to_string(),
            orig_bytes: 77,
            resp_bytes: 295,
            orig_pkts: 397,
            resp_pkts: 511,
            orig_l2_bytes: 21515,
            resp_l2_bytes: 27889,
            continued: false,
            orig_missed_bytes: 0,
            resp_missed_bytes: 0,
            origin: super::network::CaptureOrigin::default(),
        };
        wait(
            "super::send_event",
            super::send_event(&mut channel.client.send, 9999, conn.clone()),
        )
        .await
        .unwrap();
        let (data, timestamp) = wait(
            "super::receive_event",
            super::receive_event(&mut channel.server.recv),
        )
        .await
        .unwrap();
        assert_eq!(timestamp, 9999);
        assert_eq!(data, bincode::serialize(&conn).unwrap());

        // recv ack timestamp
        wait(
            "crate::frame::send_bytes",
            crate::frame::send_bytes(&mut channel.client.send, &8888_i64.to_be_bytes()),
        )
        .await
        .unwrap();
        let timestamp = wait(
            "super::receive_ack_timestamp",
            super::receive_ack_timestamp(&mut channel.server.recv),
        )
        .await
        .unwrap();
        assert_eq!(timestamp, 8888);
    }

    #[tokio::test]
    async fn send_record_header_write_error_returns_error() {
        use crate::frame::SendError;
        use crate::test::channel;

        let mut channel = channel().await;

        // Finish the stream to force a write error.
        channel.client.send.finish().ok();

        let err = wait(
            "super::send_record_header",
            super::send_record_header(&mut channel.client.send, super::RawEventKind::Conn),
        )
        .await
        .expect_err("expected send_record_header to fail after finish");
        assert!(matches!(err, SendError::WriteError(_)));
    }

    #[tokio::test]
    async fn receive_record_header_short_read_returns_error() {
        use crate::frame::RecvError;
        use crate::test::channel;

        let mut channel = channel().await;

        wait(
            "channel.server.send.write_all",
            channel
                .server
                .send
                .write_all(&u32::from(super::RawEventKind::Conn).to_le_bytes()[..2]),
        )
        .await
        .unwrap();
        channel.server.send.finish().ok();

        let mut buf = [0; std::mem::size_of::<u32>()];
        let err = wait(
            "super::receive_record_header",
            super::receive_record_header(&mut channel.client.recv, &mut buf),
        )
        .await
        .expect_err("expected short read to fail");
        assert!(matches!(err, RecvError::ReadError(_)));
    }

    #[tokio::test]
    async fn receive_event_short_read_returns_error() {
        use crate::frame::RecvError;
        use crate::test::channel;

        let mut channel = channel().await;

        wait(
            "channel.server.send.write_all",
            channel.server.send.write_all(&1234_i64.to_le_bytes()[..4]),
        )
        .await
        .unwrap();
        channel.server.send.finish().ok();

        let err = wait(
            "super::receive_event",
            super::receive_event(&mut channel.client.recv),
        )
        .await
        .expect_err("expected short read to fail");
        assert!(matches!(err, RecvError::ReadError(_)));
    }

    #[tokio::test]
    async fn receive_ack_timestamp_short_read_returns_error() {
        use crate::frame::RecvError;
        use crate::test::channel;

        let mut channel = channel().await;

        wait(
            "channel.server.send.write_all",
            channel.server.send.write_all(&8888_i64.to_be_bytes()[..4]),
        )
        .await
        .unwrap();
        channel.server.send.finish().ok();

        let err = wait(
            "super::receive_ack_timestamp",
            super::receive_ack_timestamp(&mut channel.client.recv),
        )
        .await
        .expect_err("expected short read to fail");
        assert!(matches!(err, RecvError::ReadError(_)));
    }

    // ==================== Edge Case Tests ====================
    // `%.f` emits variable-width sub-seconds: trailing zeros are trimmed and the
    // fractional part is dropped entirely when the sub-second value is zero.
    const CONVERT_TIME_FORMAT_CASES: &[(i64, &str)] = &[
        (0, "1970-01-01T00:00:00+00:00"),
        (1, "1970-01-01T00:00:00.000000001+00:00"),
        (-1, "1969-12-31T23:59:59.999999999+00:00"),
        (999_999_999, "1970-01-01T00:00:00.999999999+00:00"),
        (1_000_000_000, "1970-01-01T00:00:01+00:00"),
        (1_000_000_001, "1970-01-01T00:00:01.000000001+00:00"),
        (-999_999_999, "1969-12-31T23:59:59.000000001+00:00"),
        (-1_000_000_000, "1969-12-31T23:59:59+00:00"),
        (-1_000_000_001, "1969-12-31T23:59:58.999999999+00:00"),
        (1_999_999_999, "1970-01-01T00:00:01.999999999+00:00"),
        (2_000_000_001, "1970-01-01T00:00:02.000000001+00:00"),
        (-1_999_999_999, "1969-12-31T23:59:58.000000001+00:00"),
        (-2_000_000_001, "1969-12-31T23:59:57.999999999+00:00"),
        (123_456_789_000_000_000, "1973-11-29T21:33:09+00:00"),
        (-123_456_789_000_000_000, "1966-02-02T02:26:51+00:00"),
        (
            1_773_586_804_043_577_000,
            "2026-03-15T15:00:04.043577+00:00",
        ),
    ];

    #[test]
    fn convert_time_format_edge_cases() {
        for (input, expected) in CONVERT_TIME_FORMAT_CASES {
            let result = super::convert_time_format(*input);
            assert_eq!(result, *expected);
            assert!(
                result.ends_with("+00:00"),
                "expected numeric UTC offset, got {result}"
            );
            assert!(!result.ends_with('Z'), "expected +00:00 offset, not Z");
        }
    }

    #[test]
    fn convert_time_format_extreme_values_do_not_panic() {
        for input in [i64::MAX, i64::MIN] {
            let result = super::convert_time_format(input);
            assert!(result.ends_with("+00:00") || result.starts_with("INVALID_TIMESTAMP"));
        }
    }

    #[test]
    fn convert_time_format_extreme_values_exact_output() {
        // Literals captured from the jiff 0.2 implementation; they must not
        // change when the jiff dependency is upgraded.
        assert_eq!(
            super::convert_time_format(i64::MIN),
            "1677-09-21T00:12:43.145224192+00:00"
        );
        assert_eq!(
            super::convert_time_format(i64::MAX),
            "2262-04-11T23:47:16.854775807+00:00"
        );
    }

    #[test]
    fn convert_time_format_round_trip_jiff() {
        let cases: &[i64] = &[
            0,
            1,
            -1,
            999_999_999,
            1_000_000_000,
            1_000_000_001,
            -999_999_999,
            -1_000_000_000,
            -1_000_000_001,
            1_773_586_804_043_577_000,
            i64::MAX,
            i64::MIN,
        ];

        for input in cases {
            let formatted = super::convert_time_format(*input);
            if formatted.starts_with("INVALID_TIMESTAMP") {
                continue;
            }

            let parsed: jiff::Timestamp = formatted
                .parse()
                .unwrap_or_else(|err| panic!("failed to parse {formatted} with jiff: {err}"));
            assert_eq!(
                i64::try_from(parsed.as_nanosecond()).unwrap(),
                *input,
                "jiff round-trip failed for {input}"
            );
        }
    }

    /// Table-driven tests for `sanitize_csv_field`
    #[test]
    fn sanitize_csv_field_edge_cases() {
        struct TestCase {
            name: &'static str,
            input: &'static str,
            expected: &'static str,
        }

        let test_cases = [
            TestCase {
                name: "empty string",
                input: "",
                expected: "-",
            },
            TestCase {
                name: "normal text",
                input: "normal text",
                expected: "normal text",
            },
            TestCase {
                name: "tab",
                input: "\t",
                expected: " ",
            },
            TestCase {
                name: "line feed",
                input: "\n",
                expected: " ",
            },
            TestCase {
                name: "carriage return",
                input: "\r",
                expected: " ",
            },
            TestCase {
                name: "mixed special characters",
                input: "text\t\n\rwith\tall\tspecial",
                expected: "text   with all special",
            },
            TestCase {
                name: "unicode with special chars",
                input: "日本語\t中文\n한국어",
                expected: "日本語 中文 한국어",
            },
            TestCase {
                name: "spaces preserved",
                input: "  multiple  spaces  ",
                expected: "  multiple  spaces  ",
            },
        ];

        for tc in test_cases {
            let result = super::sanitize_csv_field(tc.input);
            assert_eq!(result, tc.expected, "Test case '{}' failed", tc.name);
        }
    }

    /// Table-driven tests for `sanitize_csv_field_bytes`
    #[test]
    fn sanitize_csv_field_bytes_edge_cases() {
        struct TestCase {
            name: &'static str,
            input: &'static [u8],
            expected: &'static str,
        }

        let test_cases = [
            TestCase {
                name: "empty bytes",
                input: &[],
                expected: "-",
            },
            TestCase {
                name: "normal text",
                input: b"normal text",
                expected: "normal text",
            },
            TestCase {
                name: "binary data with valid UTF-8",
                input: b"hello\x00world",
                expected: "hello\0world",
            },
            TestCase {
                name: "valid 3-byte UTF-8 with special chars",
                input: "日\t本".as_bytes(),
                expected: "日 本",
            },
            TestCase {
                name: "invalid UTF-8 bytes",
                input: &[0xff, 0xfe, 0xfd],
                expected: "",
            },
        ];

        for tc in test_cases {
            let result = super::sanitize_csv_field_bytes(tc.input);
            assert_eq!(result, tc.expected, "Test case '{}' failed", tc.name);
        }
    }

    /// Table-driven tests for `vec_to_string_or_default` with various types and edge cases
    #[test]
    fn vec_to_string_or_default_edge_cases() {
        let cases_i32: &[(&str, &[i32], &str)] = &[
            ("empty -> dash", &[], "-"),
            ("single element", &[42], "42"),
            ("multiple preserves order", &[-1, 0, 1], "-1,0,1"),
        ];

        for (name, input, expected) in cases_i32 {
            let out = super::vec_to_string_or_default(input);
            assert_eq!(out, *expected, "i32 case '{name}' failed: input={input:?}");
        }

        let cases_str: &[(&str, &[&str], &str)] = &[
            ("empty list", &[], "-"),
            ("empty element", &[""], ""),
            ("empty elements", &["", ""], ","),
            (
                "tabs and newlines",
                &["first\tvalue", "second\nvalue\r\n"],
                "first value,second value  ",
            ),
            ("single element", &["single"], "single"),
            ("string elements join", &["hello", "world"], "hello,world"),
            (
                "comma inside element is not escaped",
                &["with,comma", "normal"],
                "with,comma,normal",
            ),
        ];

        for (name, input, expected) in cases_str {
            let out = super::vec_to_string_or_default(input);
            assert_eq!(out, *expected, "&str case '{name}' failed: input={input:?}");
        }
    }

    #[test]
    fn vec_to_string_or_default_preserves_ftp_command_format() {
        use super::network::FtpCommand;

        let command = FtpCommand {
            command: "RETR\tfile".to_string(),
            reply_code: "150".to_string(),
            reply_msg: "opening\r\ndata".to_string(),
            data_passive: true,
            data_orig_addr: "192.0.2.1".parse().unwrap(),
            data_resp_addr: "192.0.2.2".parse().unwrap(),
            data_resp_port: 20,
            file: "file\nname".to_string(),
            file_size: 42,
            file_id: String::new(),
            time: 1,
            file_sha256: String::new(),
            user: "user\tname".to_string(),
        };
        let second_command = FtpCommand {
            command: "STOR".to_string(),
            ..command.clone()
        };

        assert_eq!(
            super::vec_to_string_or_default(&[command, second_command]),
            "(RETR file,150,opening  data,true,192.0.2.1,192.0.2.2,20,file name,42,-,\
             1970-01-01T00:00:00.000000001+00:00,-,user name),\
             (STOR,150,opening  data,true,192.0.2.1,192.0.2.2,20,file name,42,-,\
             1970-01-01T00:00:00.000000001+00:00,-,user name)"
        );
    }

    #[test]
    fn bytes_to_hex_formats_lowercase() {
        assert_eq!(super::bytes_to_hex(&[]), "");
        assert_eq!(super::bytes_to_hex(&[0x00, 0x0f, 0xab, 0xff]), "000fabff");
        assert_eq!(super::bytes_to_hex_or_default(&[]), "-");
        assert_eq!(super::bytes_to_hex_or_default(&[0xde, 0xad]), "dead");
    }

    /// Table-driven tests for `to_string_or_empty` with various types and edge cases
    #[test]
    fn to_string_or_empty_edge_cases() {
        use std::net::IpAddr;

        // 1) None path
        assert_eq!(super::to_string_or_empty::<i64>(None), "-");

        // 2) Some path (numeric)
        assert_eq!(super::to_string_or_empty(Some(0_i64)), "0");

        // 3) Some path (String)
        assert_eq!(super::to_string_or_empty(Some("test".to_string())), "test");

        // 4) Some path (non-numeric Display type)
        assert_eq!(
            super::to_string_or_empty(Some("127.0.0.1".parse::<IpAddr>().unwrap())),
            "127.0.0.1"
        );
    }
}

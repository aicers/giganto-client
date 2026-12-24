use anyhow::Result;
use num_enum::{IntoPrimitive, TryFromPrimitive};
use serde::{Deserialize, Serialize};

use super::SensorPcapRequest;

pub trait ResponseRangeData {
    /// # Errors
    ///
    /// Will return `Err` if response data's serialize faild.
    fn response_data(&self, timestamp: i64, sensor: &str) -> Result<Vec<u8>, bincode::Error>;

    /// # Errors
    ///
    /// Will return `Err` if serialize faild.
    fn response_done() -> Result<Vec<u8>, bincode::Error> {
        bincode::serialize::<Option<(i64, String, Vec<u8>)>>(&None)
    }
}

#[derive(
    Clone, Copy, Debug, Deserialize, Eq, IntoPrimitive, PartialEq, Serialize, TryFromPrimitive,
)]
#[repr(u32)]
pub enum MessageCode {
    ReqRange = 1,
    Pcap = 2,
    RawData = 3,
    /// Multi-source range read; the body is a [`RequestMultiSourceRange`].
    ///
    /// The response is zero or more event frames, the terminator frame and
    /// exactly one [`RangeStatus`] frame, as described on
    /// [`RequestMultiSourceRange`].
    MultiSourceRange = 4,
    /// Re-read of given events with per-source status; the body is a
    /// [`RequestRawData`].
    ///
    /// The response is framed as for [`MessageCode::MultiSourceRange`]: zero
    /// or more event frames, the terminator frame and exactly one
    /// [`RangeStatus`] frame.
    RawDataWithStatus = 5,
    /// A PCAP request from one Giganto node to the node of the recording
    /// sensor; the body is one [`PcapFilter`](super::PcapFilter).
    ///
    /// The recording sensor is the one whose record describes the session, that
    /// is [`PcapFilter::sensor`](super::PcapFilter::sensor). The receiving node
    /// handles the request if that sensor is connected to it or it has stored
    /// that sensor's
    /// [announcement](crate::ingest::packet_source::PacketSourceAnnouncement).
    /// Otherwise it drops the request.
    ///
    /// A node never sends this message in reply to one of the same code. While
    /// it handles one, it may send [`MessageCode::PcapToStoringNode`] messages
    /// to the nodes of the storing sensors. A node may send this message to
    /// several nodes, because a sensor that has moved can be listed on more
    /// than one.
    ///
    /// The receiver answers as for [`MessageCode::Pcap`]: `Ok` when it takes
    /// the request, before the packets are delivered, and an error with its
    /// text when it does not. A node that drops the request answers with an
    /// error.
    PcapToRecordingNode = 6,
    /// A PCAP request from one Giganto node to the node of a storing sensor;
    /// the body is one [`StoringNodePcapRequest`].
    ///
    /// A storing sensor is one that stores packets. The receiving node passes
    /// [`StoringNodePcapRequest::request`] on unchanged if
    /// [`StoringNodePcapRequest::storing_sensor`] is connected to it. Otherwise
    /// it drops the request.
    ///
    /// A node never relays this message to another node. A node may send it to
    /// several nodes, because a sensor that has moved can be listed on more
    /// than one.
    ///
    /// The receiver answers as for [`MessageCode::Pcap`]: `Ok` when it takes
    /// the request, before the packets are delivered, and an error with its
    /// text when it does not. A node that drops the request answers with an
    /// error.
    PcapToStoringNode = 7,
}

/// A range read over one source of one event kind, sent with
/// [`MessageCode::ReqRange`].
///
/// For a time-series kind, the source carried in each returned frame is a
/// series id: `<policy id>` for a time-series-generation policy that does not
/// group, or `<policy id>/<IP>` for one that groups by IP. One policy can
/// produce several series.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[allow(clippy::module_name_repetitions)]
pub struct RequestRange {
    /// Source to read: a sensor (certification) name for a network event
    /// kind, or a time-series-generation-policy ID for a time-series kind.
    pub sensor: String,
    pub kind: String,
    pub start: i64,
    pub end: i64,
    pub count: usize,
}

/// A re-read of given events, sent with [`MessageCode::RawData`] or
/// [`MessageCode::RawDataWithStatus`].
///
/// `input` holds `(source, timestamps)` pairs. For a time-series kind, each
/// source names an exact series id — `<policy id>` or `<policy id>/<IP>` —
/// rather than a time-series-generation-policy ID, and the [`RangeStatus`] of
/// a [`MessageCode::RawDataWithStatus`] response lists those requested series
/// ids.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct RequestRawData {
    pub kind: String,
    pub input: Vec<(String, Vec<i64>)>,
}

/// A range read over several sources of one event kind, sent with
/// [`MessageCode::MultiSourceRange`].
///
/// Each source is read from its own `start` up to the shared `end`, and
/// `count` bounds the number of events across all sources.
///
/// # Response framing
///
/// The server answers on the request's bidirectional stream with:
///
/// 1. zero or more event frames in time order, each written by
///    `send_range_data(send, Some((value, timestamp, source)))`, that is
///    `Option<(i64, String, Vec<u8>)>`, or `Option<(i64, String, Vec<f64>)>`
///    for time series;
/// 2. one terminator frame, written by `send_range_data::<T>(send, None)`;
/// 3. exactly one [`RangeStatus`] frame, written by
///    [`send_range_status`](crate::publish::send_range_status);
///
/// and then finishes the stream. A response that ends before its
/// [`RangeStatus`] frame is incomplete, and the client treats it as a failure
/// of the whole request.
///
/// # Time-series sources
///
/// For a time-series kind, each requested source is a
/// time-series-generation-policy ID, and one policy can produce several
/// series. The source carried in each event frame is the series id:
/// `<policy id>` for a policy that does not group, or `<policy id>/<IP>` for a
/// policy that groups by IP. The [`RangeStatus`] frame lists the requested
/// policy IDs, not the series ids.
///
/// A re-read of a time-series kind ([`RequestRawData`], also with
/// [`MessageCode::RawDataWithStatus`]) names exact series ids instead, and its
/// [`RangeStatus`] lists those requested series ids.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct RequestMultiSourceRange {
    /// Event kind, spelled as in `RequestRange::kind`.
    pub kind: String,
    /// `(source, start)` pairs, non-empty, each source at most once. A
    /// source is a sensor name, or a time-series-generation-policy ID when
    /// `kind` is a time-series kind. `start` is inclusive, in nanoseconds.
    pub sources: Vec<(String, i64)>,
    /// Shared exclusive end, in nanoseconds.
    pub end: i64,
    /// Total number of events across all sources, before the boundary rule.
    pub count: usize,
}

/// A PCAP request for a storing sensor that is connected to another Giganto
/// node, sent with [`MessageCode::PcapToStoringNode`].
///
/// It carries exactly one request. The receiving node passes it on if the
/// storing sensor is connected to it, and otherwise drops it and answers with an
/// error. It never relays the message to another node.
#[derive(Clone, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
pub struct StoringNodePcapRequest {
    /// The name of the sensor that stores the packets and is to receive
    /// `request`. It is the name under which Giganto knows the sensor, as in
    /// [`PcapFilter::sensor`](super::PcapFilter::sensor), and may differ from
    /// the sensor named in the filter of `request`.
    pub storing_sensor: String,
    /// The request to pass on to the storing sensor, unchanged.
    pub request: SensorPcapRequest,
}

/// The status of one source in a [`RangeStatus`].
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum SourceStatus {
    /// A node in charge of the source (or, for time series, the local store) answered.
    Served,
    /// No node is in charge of the source.
    NoNode,
    /// The source could not be served; the reason is human-readable.
    Failed(String),
}

/// Outcome of a multi-source range read or a re-read with status:
/// `Ok` lists one `(source, status)` per distinct requested source, in
/// request order; `Err` is a failure of the whole request, with its reason.
///
/// For a time-series kind, the sources listed are those requested: the
/// time-series-generation-policy IDs of a multi-source range read, or the
/// series ids of a re-read.
///
/// It is the last frame of a response to [`MessageCode::MultiSourceRange`] or
/// [`MessageCode::RawDataWithStatus`], sent after the terminator frame.
pub type RangeStatus = Result<Vec<(String, SourceStatus)>, String>;

#[cfg(test)]
mod tests {
    use super::*;

    struct MockResponseRangeData;

    impl ResponseRangeData for MockResponseRangeData {
        fn response_data(&self, _timestamp: i64, _sensor: &str) -> Result<Vec<u8>, bincode::Error> {
            Ok(vec![])
        }
    }

    #[test]
    fn test_message_code_conversion() {
        assert_eq!(u32::from(MessageCode::ReqRange), 1);
        assert_eq!(u32::from(MessageCode::Pcap), 2);
        assert_eq!(u32::from(MessageCode::RawData), 3);

        assert_eq!(MessageCode::try_from(1).unwrap(), MessageCode::ReqRange);
        assert_eq!(MessageCode::try_from(2).unwrap(), MessageCode::Pcap);
        assert_eq!(MessageCode::try_from(3).unwrap(), MessageCode::RawData);

        assert_eq!(u32::from(MessageCode::MultiSourceRange), 4);
        assert_eq!(u32::from(MessageCode::RawDataWithStatus), 5);
        assert_eq!(
            MessageCode::try_from(4).unwrap(),
            MessageCode::MultiSourceRange
        );
        assert_eq!(
            MessageCode::try_from(5).unwrap(),
            MessageCode::RawDataWithStatus
        );

        assert_eq!(u32::from(MessageCode::PcapToRecordingNode), 6);
        assert_eq!(u32::from(MessageCode::PcapToStoringNode), 7);
        assert_eq!(
            MessageCode::try_from(6).unwrap(),
            MessageCode::PcapToRecordingNode
        );
        assert_eq!(
            MessageCode::try_from(7).unwrap(),
            MessageCode::PcapToStoringNode
        );

        assert!(MessageCode::try_from(0).is_err());
        assert!(MessageCode::try_from(8).is_err());
    }

    #[test]
    fn test_request_multi_source_range_bincode_roundtrip() {
        let request = RequestMultiSourceRange {
            kind: "conn".to_string(),
            sources: vec![("sensor1".to_string(), 100), ("sensor2".to_string(), 250)],
            end: 1_000,
            count: 30,
        };
        let encoded = bincode::serialize(&request).unwrap();
        let decoded: RequestMultiSourceRange = bincode::deserialize(&encoded).unwrap();
        assert_eq!(decoded, request);
    }

    #[test]
    fn test_source_status_bincode_roundtrip() {
        for status in [
            SourceStatus::Served,
            SourceStatus::NoNode,
            SourceStatus::Failed("peer unreachable".to_string()),
        ] {
            let encoded = bincode::serialize(&status).unwrap();
            let decoded: SourceStatus = bincode::deserialize(&encoded).unwrap();
            assert_eq!(decoded, status);
        }
    }

    #[test]
    fn test_mock_response_data() {
        let mock = MockResponseRangeData;
        let res = mock.response_data(100, "sensor").unwrap();
        assert_eq!(res, Vec::<u8>::new());
    }

    #[test]
    fn test_response_done() {
        let done = MockResponseRangeData::response_done().unwrap();
        let decoded: Option<(i64, String, Vec<u8>)> = bincode::deserialize(&done).unwrap();
        assert!(decoded.is_none());
    }
}

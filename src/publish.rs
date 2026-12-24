//! A protocol implementation for fetching raw events from the Giganto server.

pub mod range;
pub mod stream;

use std::{mem, net::IpAddr};

use quinn::{Connection, ConnectionError, RecvStream, SendStream};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use thiserror::Error;

use self::{
    range::{MessageCode, RangeStatus, ResponseRangeData},
    stream::{RequestStreamRecord, StreamRequestPayload},
};
use crate::{
    frame::{self, RecvError, SendError, recv_bytes, recv_raw, send_bytes, send_raw},
    ingest::network::CaptureOrigin,
};

/// The error type for a publish failure.
#[allow(clippy::module_name_repetitions)]
#[derive(Debug, Error)]
pub enum PublishError {
    #[error("Connection closed by peer")]
    ConnectionClosed,
    #[error("Connection lost")]
    ConnectionLost(#[from] ConnectionError),
    #[error("Cannot receive a publish message")]
    ReadError(#[from] quinn::ReadError),
    #[error("Cannot send a publish message")]
    WriteError(#[from] quinn::WriteError),
    #[error("Cannot call close request redundantly")]
    CloseStreamError(#[from] quinn::ClosedStream),
    #[error("Cannot serialize/deserialize a publish message")]
    SerialDeserialFailure(#[from] bincode::Error),
    #[error("Message is too large, so type casting failed")]
    MessageTooLarge,
    #[error("Invalid message type")]
    InvalidMessageType,
    #[error("Invalid message data")]
    InvalidMessageData,
    #[error("Pcap request failed, because {0}")]
    PcapRequestFail(String),
}

impl From<frame::RecvError> for PublishError {
    fn from(e: frame::RecvError) -> Self {
        match e {
            RecvError::DeserializationFailure(e) => PublishError::SerialDeserialFailure(e),
            RecvError::ReadError(e) => match e {
                quinn::ReadExactError::FinishedEarly(_) => PublishError::ConnectionClosed,
                quinn::ReadExactError::ReadError(e) => PublishError::ReadError(e),
            },
            RecvError::MessageTooLarge => PublishError::MessageTooLarge,
        }
    }
}

impl From<frame::SendError> for PublishError {
    fn from(e: frame::SendError) -> Self {
        match e {
            SendError::SerializationFailure(e) => PublishError::SerialDeserialFailure(e),
            SendError::MessageTooLarge(_) => PublishError::MessageTooLarge,
            SendError::WriteError(e) => PublishError::WriteError(e),
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
pub struct PcapFilter {
    /// The start of the requested time range, in nanoseconds since the Unix
    /// epoch (UTC). A packet captured at exactly this time is included.
    pub start_time: i64,
    pub sensor: String,
    pub src_addr: IpAddr,
    pub src_port: u16,
    pub dst_addr: IpAddr,
    pub dst_port: u16,
    pub proto: u8,
    /// The end of the requested time range, in nanoseconds since the Unix epoch
    /// (UTC). A packet captured at exactly this time is included.
    pub end_time: i64,
    /// The capture point of the requested traffic. `None` leaves it
    /// unspecified, so packets from several channels may be mixed. A receiver
    /// may ignore this field, except where the flags of a
    /// [`SensorPcapRequest`] say how to use it.
    pub origin: Option<CaptureOrigin>,
}

/// A PCAP request as Giganto sends it to a sensor, with
/// [`pcap_extract_request`].
///
/// The recording sensor is the one whose record describes the session, that is
/// [`PcapFilter::sensor`]. A storing sensor is one that stores packets. The
/// receiver of this request is a storing sensor, which may be the recording
/// sensor itself. It copies [`PcapFilter::sensor`] to
/// [`Packet::requested_sensor`](crate::ingest::Packet::requested_sensor) in the
/// records it returns.
///
/// This crate carries the flags and does not enforce what they ask.
#[derive(Clone, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
pub struct SensorPcapRequest {
    /// The requested session, unchanged from the original request.
    pub filter: PcapFilter,
    /// Whether the request is on behalf of another sensor, that is, the
    /// receiver is not the recording sensor.
    ///
    /// When `true`:
    ///
    /// * The input port in [`PcapFilter::origin`] belongs to the recording
    ///   sensor, so the receiver does not narrow the search by it.
    /// * The receiver widens the time range by 2 seconds on each side, because
    ///   the clocks of two sensors can differ, and also returns the matching
    ///   packets in the widened part.
    /// * The records the receiver returns keep [`PcapFilter::start_time`] as
    ///   received as their timestamp, not the widened start.
    pub on_behalf: bool,
    /// Whether packets are compared with the VLANs in [`PcapFilter::origin`].
    ///
    /// When `true`:
    ///
    /// * With `channel_vlan`, a packet matches when its outermost VLAN is that
    ///   one.
    /// * With neither `channel_vlan` nor `vlan`, a packet matches when it is
    ///   untagged.
    /// * With only `vlan`, a packet matches when it is untagged or its
    ///   outermost VLAN is that one.
    ///
    /// When `false`, or when the filter has no `origin`, VLANs are not
    /// compared.
    pub compare_vlans: bool,
}

/// The parts of a time series generator stream start message, as returned by
/// [`receive_time_series_generator_stream_start_message`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TimeSeriesGeneratorStreamStart {
    /// The id of the policy the stream was requested for.
    pub policy_id: u32,
    /// The number the requester chose to tell apart the requests of one
    /// policy.
    pub order: u32,
}

/// One data frame of a time series generator stream, as returned by
/// [`receive_time_series_generator_data`].
///
/// A generator stream carries, in order: the stream start message, the raw
/// events replayed from storage, exactly one replay-end frame, and then the
/// realtime raw events.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum TimeSeriesGeneratorData {
    /// A raw event, replayed or realtime.
    Event {
        /// The bincode-serialized raw event; never empty.
        record: Vec<u8>,
        /// The event's timestamp, in nanoseconds.
        timestamp: i64,
    },
    /// The end of the replayed events; realtime events follow.
    ReplayEnd {
        /// The `start` of the stream request, in nanoseconds.
        timestamp: i64,
    },
}

/// Sends the stream request to giganto's publish module.
///
/// # Errors
///
/// * `PublishError::SerialDeserialFailure`: if the stream-request data could not be serialized
/// * `PublishError::MessageTooLarge`: if the stream-request data is too large
/// * `PublishError::WriteError`: if the stream-request data could not be written
pub async fn send_stream_request(
    send: &mut SendStream,
    payload: StreamRequestPayload,
) -> Result<(), PublishError> {
    // send payload
    let mut buf = Vec::new();
    frame::send(send, &mut buf, payload).await?;
    Ok(())
}

/// Sends the semi-supervised stream start message from giganto's publish module.
///
/// # Errors
///
/// * `PublishError::WriteError`: if the semi-supervised's stream start message could not be written
pub async fn send_semi_supervised_stream_start_message(
    send: &mut SendStream,
    start_msg: RequestStreamRecord,
) -> Result<(), PublishError> {
    let record: u32 = start_msg.into();
    send_bytes(send, &record.to_le_bytes()).await?;
    Ok(())
}

/// Sends the replay-end frame of a time series generator stream from
/// giganto's publish module.
///
/// A generator stream carries, in order: the stream start message, the raw
/// events replayed from storage, exactly one replay-end frame, and then the
/// realtime raw events. This frame is sent once per stream, after the
/// replayed events and before the first realtime event, also when nothing was
/// replayed.
///
/// The frame is the 8-byte little-endian `start` followed by a zero 4-byte
/// little-endian length and no record bytes. `start` is the `start` of the
/// stream request.
///
/// # Errors
///
/// * `PublishError::WriteError`: if the frame could not be written
pub async fn send_time_series_generator_replay_end(
    send: &mut SendStream,
    start: i64,
) -> Result<(), PublishError> {
    let mut buf = [0; mem::size_of::<i64>() + mem::size_of::<u32>()];
    let (ts, len) = buf.split_at_mut(mem::size_of::<i64>());
    ts.copy_from_slice(&start.to_le_bytes());
    len.copy_from_slice(&0_u32.to_le_bytes());
    send_bytes(send, &buf).await?;
    Ok(())
}

/// Sends the range data request to giganto's publish module.
///
/// # Errors
///
/// * `PublishError::SerialDeserialFailure`: if the range-request data could not be serialized
/// * `PublishError::MessageTooLarge`: if the range-request data is too large
/// * `PublishError::WriteError`: if the range-request data could not be written
pub async fn send_range_data_request<T>(
    send: &mut SendStream,
    msg: MessageCode,
    request: T,
) -> Result<(), PublishError>
where
    T: Serialize,
{
    let mut buf = Vec::new();
    frame::prepare_frame(&mut buf, request)?;

    let msg_code: u32 = msg.into();
    send_bytes(send, &msg_code.to_le_bytes()).await?;
    send_bytes(send, &buf).await?;
    Ok(())
}

/// Sends the range data from giganto's publish module.
///
/// # Errors
///
/// * `PublishError::SerialDeserialFailure`: if the range data could not be serialized
/// * `PublishError::MessageTooLarge`: if the range data is too large
/// * `PublishError::WriteError`: if the range data could not be written
pub async fn send_range_data<T>(
    send: &mut SendStream,
    data: Option<(T, i64, &str)>,
) -> Result<(), PublishError>
where
    T: ResponseRangeData,
{
    let send_buf = if let Some((val, timestamp, sensor)) = data {
        val.response_data(timestamp, sensor)
            .map_err(PublishError::SerialDeserialFailure)?
    } else {
        T::response_done().map_err(PublishError::SerialDeserialFailure)?
    };
    send_raw(send, &send_buf).await?;
    Ok(())
}

/// Sends the per-source status that ends a response to
/// `MessageCode::MultiSourceRange` or `MessageCode::RawDataWithStatus` from
/// giganto's publish module.
///
/// It is sent once, after the terminator frame written by
/// `send_range_data::<T>(send, None)`, and before the stream is finished.
///
/// # Errors
///
/// * `PublishError::SerialDeserialFailure`: if the status could not be serialized
/// * `PublishError::MessageTooLarge`: if the status is too large
/// * `PublishError::WriteError`: if the status could not be written
pub async fn send_range_status(
    send: &mut SendStream,
    status: &RangeStatus,
) -> Result<(), PublishError> {
    let mut buf = Vec::new();
    frame::send(send, &mut buf, status).await?;
    Ok(())
}

/// Sends the data `Vec<(timestamp, sensor, raw_events)>` from giganto's publish module.
///
/// # Errors
///
/// * `PublishError::SerialDeserialFailure`: if the data could not be serialized
/// * `PublishError::MessageTooLarge`: if the data is too large
/// * `PublishError::WriteError`: if the data could not be written
pub async fn send_raw_events(
    send: &mut SendStream,
    raw_events: Vec<(i64, String, Vec<u8>)>,
) -> Result<(), PublishError> {
    let mut buf = Vec::new();
    frame::send(send, &mut buf, &raw_events).await?;
    Ok(())
}

/// Receives the stream request sent to giganto's publish module.
///
/// # Errors
///
/// * `PublishError::ReadError`: if the stream-request data could not be read
/// * `PublishError::SerialDeserialFailure`: if the stream-request data could not be deserialized
pub async fn receive_stream_request(
    recv: &mut RecvStream,
) -> Result<StreamRequestPayload, PublishError> {
    let mut buf = Vec::new();
    Ok(frame::recv::<StreamRequestPayload>(recv, &mut buf).await?)
}

/// Receives the semi-supervised stream start message sent from giganto's publish module.
///
/// # Errors
///
/// * `PublishError::ReadError`: if the semi-supervised's stream start data could not be read
/// * `PublishError::InvalidMessageType`: if the semi-supervised's stream start data could not be
///   converted to valid type
pub async fn receive_semi_supervised_stream_start_message(
    recv: &mut RecvStream,
) -> Result<RequestStreamRecord, PublishError> {
    let mut record_buf = [0; mem::size_of::<u32>()];
    recv_bytes(recv, &mut record_buf).await?;
    let start_msg = RequestStreamRecord::try_from(u32::from_le_bytes(record_buf))
        .map_err(|_| PublishError::InvalidMessageType)?;
    Ok(start_msg)
}

/// Receives the time series generator stream start message sent from giganto's publish module.
///
/// The message is the text of the request's
/// [`id`](stream::RequestTimeSeriesGeneratorStream::id), which giganto returns
/// verbatim. It has the form `<policy id>/<order>`, for example `7/0`: two
/// `u32` numbers, each written in decimal digits only, separated by one `/`. A
/// requester must send an `id` of this form to be able to read the start
/// message; any other text, including a policy id alone, is refused.
///
/// The streams of one policy may start in any order. The returned
/// [`order`](TimeSeriesGeneratorStreamStart::order) tells which of the
/// policy's requests this stream answers.
///
/// # Errors
///
/// * `PublishError::ConnectionClosed`: if the stream ended before the whole
///   message was read
/// * `PublishError::ReadError`: if the time-series-generator's stream start data could not be read
/// * `PublishError::MessageTooLarge`: if the message length does not fit in
///   memory
/// * `PublishError::InvalidMessageData`: if the time-series-generator's stream start data is not
///   valid UTF-8 or not of the form `<policy id>/<order>`
pub async fn receive_time_series_generator_stream_start_message(
    recv: &mut RecvStream,
) -> Result<TimeSeriesGeneratorStreamStart, PublishError> {
    let mut buf = Vec::new();
    recv_raw(recv, &mut buf).await?;
    let text = str::from_utf8(&buf).map_err(|_| PublishError::InvalidMessageData)?;
    let (policy_id, order) = text
        .split_once('/')
        .ok_or(PublishError::InvalidMessageData)?;
    Ok(TimeSeriesGeneratorStreamStart {
        policy_id: parse_decimal_u32(policy_id)?,
        order: parse_decimal_u32(order)?,
    })
}

/// Parses a `u32` written in decimal digits only.
fn parse_decimal_u32(text: &str) -> Result<u32, PublishError> {
    // `u32::from_str` also accepts a leading `+`.
    if !text.bytes().all(|b| b.is_ascii_digit()) {
        return Err(PublishError::InvalidMessageData);
    }
    text.parse().map_err(|_| PublishError::InvalidMessageData)
}

/// Receives one data frame of a time series generator stream.
///
/// A generator stream carries, in order: the stream start message (read by
/// [`receive_time_series_generator_stream_start_message`]), the raw events
/// replayed from storage, exactly one replay-end frame, and then the realtime
/// raw events. The replay-end frame is sent also when nothing was replayed.
///
/// Every data frame is an 8-byte little-endian `i64` timestamp followed by a
/// 4-byte little-endian `u32` length and that many bytes of the
/// bincode-serialized raw event. A raw event record is never empty, so a frame
/// whose length is zero is the replay-end frame, and its timestamp is the
/// `start` of the stream request.
///
/// This function keeps no state: it returns
/// [`TimeSeriesGeneratorData::ReplayEnd`] for every zero-length frame, and
/// what a second one means is for the caller to decide.
///
/// # Errors
///
/// * `PublishError::ConnectionClosed`: if the stream ended before a whole
///   frame was read
/// * `PublishError::ReadError`: if the stream data could not be read
/// * `PublishError::MessageTooLarge`: if the record length does not fit in
///   memory
pub async fn receive_time_series_generator_data(
    recv: &mut RecvStream,
) -> Result<TimeSeriesGeneratorData, PublishError> {
    let mut ts_buf = [0; mem::size_of::<i64>()];
    frame::recv_bytes(recv, &mut ts_buf).await?;
    let timestamp = i64::from_le_bytes(ts_buf);

    let mut record = Vec::new();
    frame::recv_raw(recv, &mut record).await?;
    if record.is_empty() {
        Ok(TimeSeriesGeneratorData::ReplayEnd { timestamp })
    } else {
        Ok(TimeSeriesGeneratorData::Event { record, timestamp })
    }
}

/// Receives the timestamp/sensor/record data from giganto's publish module.
/// If you want to receive record data, sensor and timestamp separately,
/// use `publish::receive_time_series_generator_data`
///
/// # Errors
///
/// * `PublishError::ReadError`: if the stream record data could not be read
pub async fn receive_semi_supervised_data(recv: &mut RecvStream) -> Result<Vec<u8>, PublishError> {
    let mut ts_buf = [0; std::mem::size_of::<u64>()];
    frame::recv_bytes(recv, &mut ts_buf).await?;

    let mut sensor_buf = Vec::new();
    frame::recv_raw(recv, &mut sensor_buf).await?;

    let mut record_buf = Vec::new();
    frame::recv_raw(recv, &mut record_buf).await?;

    let mut result_buf: Vec<u8> = Vec::new();
    result_buf.extend_from_slice(&ts_buf);
    result_buf.extend_from_slice(&sensor_buf);
    result_buf.extend_from_slice(&record_buf);

    Ok(result_buf)
}

/// Receives the range data request sent to giganto's publish module.
///
/// # Errors
///
/// * `PublishError::ReadError`: if the range data could not be read
/// * `PublishError::InvalidMessageType`: if the range data could not be converted to valid type
pub async fn receive_range_data_request(
    recv: &mut RecvStream,
) -> Result<(MessageCode, Vec<u8>), PublishError> {
    // receive message code
    let mut buf = [0; mem::size_of::<u32>()];
    recv_bytes(recv, &mut buf).await?;
    let msg_type = MessageCode::try_from(u32::from_le_bytes(buf))
        .map_err(|_| PublishError::InvalidMessageType)?;

    // receive request info
    let mut buf = Vec::new();
    recv_raw(recv, &mut buf).await?;
    Ok((msg_type, buf))
}

/// Receives the range data sent from giganto's publish module.
///
/// # Errors
///
/// * `PublishError::SerialDeserialFailure`: if the range data could not be
///   deserialized
/// * `PublishError::ReadError`: if the range data could not be read
pub async fn receive_range_data<T>(recv: &mut RecvStream) -> Result<T, PublishError>
where
    T: DeserializeOwned,
{
    let mut buf = Vec::new();
    Ok(frame::recv::<T>(recv, &mut buf).await?)
}

/// Receives the per-source status that ends a response to
/// `MessageCode::MultiSourceRange` or `MessageCode::RawDataWithStatus` from
/// giganto's publish module.
///
/// Call it after `receive_range_data` has returned the `None` terminator. A
/// response that ends before its status frame is incomplete and must be
/// treated as a failure of the whole request.
///
/// # Errors
///
/// * `PublishError::ConnectionClosed`: if the stream was finished before the
///   status frame
/// * `PublishError::SerialDeserialFailure`: if the status could not be
///   deserialized
/// * `PublishError::ReadError`: if the status could not be read
/// * `PublishError::MessageTooLarge`: if the status exceeds the maximum size
pub async fn receive_range_status(recv: &mut RecvStream) -> Result<RangeStatus, PublishError> {
    let mut buf = Vec::new();
    Ok(frame::recv::<RangeStatus>(recv, &mut buf).await?)
}

/// Receives the data `Vec<(timestamp, sensor, raw_events)>` sent from giganto's publish module.
///
/// # Errors
///
/// * `PublishError::SerialDeserialFailure`: if the data could not be
///   deserialized
/// * `PublishError::ReadError`: if the data could not be read
pub async fn receive_raw_events(
    recv: &mut RecvStream,
) -> Result<Vec<(i64, String, Vec<u8>)>, PublishError> {
    let mut buf = Vec::new();
    Ok(frame::recv::<Vec<(i64, String, Vec<u8>)>>(recv, &mut buf).await?)
}

/// Sends pcap extract request to sensor and receives request acknowledge from sensor
///
/// The filter and both flags of `request` reach the sensor unchanged. See
/// [`SensorPcapRequest`] for what the flags ask of it.
///
/// # Errors
///
/// * `PublishError::ConnectionLost`: if quinn connection is lost
/// * `PublishError::MessageTooLarge`: if the extract request data is too large
/// * `PublishError::WriteError`: if the extract request data could not be written
/// * `PublishError::ReadError`: if the extract request ack data could not be read
/// * `PublishError::SerialDeserialFailure`: if the extract request ack data could not be deserialized
/// * `PublishError::PcapRequestFail`: if the extract request ack data is Err
/// * `PublishError::CloseStreamError`: if duplicate stream close calls are requested.
pub async fn pcap_extract_request(
    conn: &Connection,
    request: &SensorPcapRequest,
) -> Result<(), PublishError> {
    //open target sensor's channel
    let (mut send, mut recv) = conn.open_bi().await?;

    // serialize request data
    let request = bincode::serialize(request)?;

    // send pacp extract request to sensor
    send_raw(&mut send, &request).await?;
    send.finish()?;

    // receive pcap extract acknowledge from sensor
    recv_ack_response(&mut recv).await?;
    Ok(())
}

/// Receives pcap extract request from giganto and sends request acknowledge to giganto
///
/// The filter and both flags are returned as giganto sent them. See
/// [`SensorPcapRequest`] for what the flags ask of the sensor.
///
/// # Errors
///
/// * `PublishError::ConnectionLost`: if quinn connection is lost
/// * `PublishError::SerialDeserialFailure`: if the extract request data could not be deserialized
/// * `PublishError::MessageTooLarge`: if the extract request data is too large
/// * `PublishError::ReadError`: if the extract request data could not be read
/// * `PublishError::WriteError`: if the extract ack data could not be written
pub async fn pcap_extract_response(
    mut send: SendStream,
    mut recv: RecvStream,
) -> Result<SensorPcapRequest, PublishError> {
    // Receive pcap extract request
    let mut buf = Vec::new();
    match frame::recv::<SensorPcapRequest>(&mut recv, &mut buf).await {
        Ok(request) => {
            // Send ack response (Ok())
            send_ok(&mut send, &mut buf, ()).await?;
            Ok(request)
        }
        Err(err) => {
            // Send ack response (Err())
            let err_msg = format!("{err:#}");
            send_err(&mut send, &mut buf, err).await?;
            Err(PublishError::PcapRequestFail(err_msg))
        }
    }
}

/// Sends an `Ok` response.
///
/// `buf` will be cleared after the response is sent.
///
/// # Errors
///
/// * `PublishError::SerialDeserialFailure`: if the response data could not be serialized
/// * `PublishError::WriteError`: if the response data could not be written
pub async fn send_ok<T: Serialize>(
    send: &mut SendStream,
    buf: &mut Vec<u8>,
    body: T,
) -> Result<(), PublishError> {
    frame::send(send, buf, Ok(body) as Result<T, &str>).await?;
    Ok(())
}

/// Sends an `Err` response.
///
/// `buf` will be cleared after the response is sent.
///
/// # Errors
///
/// * `PublishError::SerialDeserialFailure`: if the response data could not be serialized
/// * `PublishError::WriteError`: if the response data could not be written
pub async fn send_err<E: std::fmt::Display>(
    send: &mut SendStream,
    buf: &mut Vec<u8>,
    e: E,
) -> Result<(), PublishError> {
    frame::send(send, buf, Err(format!("{e:#}")) as Result<(), String>).await?;
    Ok(())
}

/// Receive an `Ok`/`Err` response.
///
/// # Errors
///
/// * `PublishError::ReadError`: if the response data could not be read
/// * `PublishError::MessageTooLarge`: if the response data is too large
/// * `PublishError::SerialDeserialFailure`: if the response data could not be deserialized
/// * `PublishError::PcapRequestFail`: if the response data could not be read
pub async fn recv_ack_response(recv: &mut RecvStream) -> Result<(), PublishError> {
    let mut ack_buf = Vec::new();
    recv_raw(recv, &mut ack_buf).await?;
    bincode::deserialize::<Result<(), &str>>(&ack_buf)?
        .map_err(|e| PublishError::PcapRequestFail(e.to_string()))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::net::IpAddr;
    use std::str::FromStr;

    use crate::frame;
    use crate::ingest::network::{CaptureOrigin, Conn};
    use crate::publish::{PublishError, recv_ack_response};
    use crate::test::{channel, wait};

    // =========================================================================
    // Test Helpers / Builders
    // =========================================================================

    /// Helper to create a sample `PcapFilter` for testing.
    fn sample_pcap_filter() -> super::PcapFilter {
        super::PcapFilter {
            start_time: 12345,
            sensor: "test-sensor".to_string(),
            src_addr: "192.168.1.1".parse::<IpAddr>().unwrap(),
            src_port: 46378,
            dst_addr: "192.168.1.2".parse::<IpAddr>().unwrap(),
            dst_port: 80,
            proto: 6,
            end_time: 67890,
            origin: None,
        }
    }

    /// Helper to create a sample `SensorPcapRequest` for testing.
    fn sample_sensor_pcap_request() -> super::SensorPcapRequest {
        super::SensorPcapRequest {
            filter: sample_pcap_filter(),
            on_behalf: true,
            compare_vlans: false,
        }
    }

    /// Requests with each combination of the flags, with and without `origin`.
    fn all_sensor_pcap_requests() -> Vec<super::SensorPcapRequest> {
        let origin = CaptureOrigin {
            input_port: "0000:3b:00.0".to_string(),
            channel_vlan: Some(100),
            vlan: Some(20),
        };
        let mut requests = Vec::new();
        for origin in [None, Some(origin)] {
            for (on_behalf, compare_vlans) in
                [(false, false), (false, true), (true, false), (true, true)]
            {
                requests.push(super::SensorPcapRequest {
                    filter: super::PcapFilter {
                        origin: origin.clone(),
                        ..sample_pcap_filter()
                    },
                    on_behalf,
                    compare_vlans,
                });
            }
        }
        requests
    }

    /// Builder for `RequestSemiSupervisedStream` payloads.
    struct SemiSupervisedStreamBuilder {
        start: i64,
        sensor: Option<Vec<String>>,
    }

    impl SemiSupervisedStreamBuilder {
        fn new() -> Self {
            Self {
                start: 0,
                sensor: None,
            }
        }

        fn build(self) -> super::stream::RequestSemiSupervisedStream {
            super::stream::RequestSemiSupervisedStream {
                start: self.start,
                sensor: self.sensor,
            }
        }
    }

    /// Builder for `RequestRange` payloads.
    struct RequestRangeBuilder {
        sensor: String,
        kind: String,
        start: i64,
        end: i64,
        count: usize,
    }

    impl RequestRangeBuilder {
        fn new() -> Self {
            Self {
                sensor: "test-sensor".to_string(),
                kind: "conn".to_string(),
                start: 0,
                end: 100,
                count: 10,
            }
        }

        fn start(mut self, start: i64) -> Self {
            self.start = start;
            self
        }

        fn end(mut self, end: i64) -> Self {
            self.end = end;
            self
        }

        fn count(mut self, count: usize) -> Self {
            self.count = count;
            self
        }

        fn build(self) -> super::range::RequestRange {
            super::range::RequestRange {
                sensor: self.sensor,
                kind: self.kind,
                start: self.start,
                end: self.end,
                count: self.count,
            }
        }
    }

    fn sample_conn() -> Conn {
        Conn {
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
            origin: CaptureOrigin::default(),
        }
    }

    struct BadSerialize;

    impl serde::Serialize for BadSerialize {
        fn serialize<S>(&self, _serializer: S) -> Result<S::Ok, S::Error>
        where
            S: serde::Serializer,
        {
            Err(serde::ser::Error::custom("forced serialization error"))
        }
    }

    struct BadResponseData;

    impl super::range::ResponseRangeData for BadResponseData {
        fn response_data(&self, _timestamp: i64, _sensor: &str) -> Result<Vec<u8>, bincode::Error> {
            bincode::deserialize::<u64>(&[0xFF]).map(|_| Vec::new())
        }
    }

    struct BadResponseDone;

    impl super::range::ResponseRangeData for BadResponseDone {
        fn response_data(&self, _timestamp: i64, _sensor: &str) -> Result<Vec<u8>, bincode::Error> {
            Ok(Vec::new())
        }

        fn response_done() -> Result<Vec<u8>, bincode::Error> {
            bincode::deserialize::<u64>(&[0xFF]).map(|_| Vec::new())
        }
    }

    #[tokio::test]
    async fn test_stream_request_semi_supervised_roundtrip() {
        use crate::publish::stream::{RequestSemiSupervisedStream, StreamRequestPayload};

        let mut channel = channel().await;

        // send/recv semi-supervised stream request
        let semi_supervised_req = RequestSemiSupervisedStream {
            start: 0,
            sensor: Some(vec!["hello".to_string(), "world".to_string()]),
        };
        let payload = StreamRequestPayload::new_semi_supervised(
            super::stream::RequestStreamRecord::Conn,
            semi_supervised_req.clone(),
        );
        wait(
            "super::send_stream_request",
            super::send_stream_request(&mut channel.client.send, payload.clone()),
        )
        .await
        .unwrap();

        let received_payload = wait(
            "super::receive_stream_request",
            super::receive_stream_request(&mut channel.server.recv),
        )
        .await
        .unwrap();
        assert_eq!(received_payload, payload);
    }

    #[tokio::test]
    async fn test_stream_request_time_series_roundtrip() {
        use crate::publish::stream::{RequestTimeSeriesGeneratorStream, StreamRequestPayload};

        let mut channel = channel().await;

        // send/recv time series generator stream request
        let time_series_generator_req = RequestTimeSeriesGeneratorStream {
            start: 0,
            id: "7/0".to_string(),
            src_ip: Some("192.168.4.76".parse::<IpAddr>().unwrap()),
            dst_ip: Some("31.3.245.133".parse::<IpAddr>().unwrap()),
            sensor: Some("world".to_string()),
        };
        let payload = StreamRequestPayload::new_time_series_generator(
            super::stream::RequestStreamRecord::Conn,
            time_series_generator_req.clone(),
        );
        wait(
            "super::send_stream_request",
            super::send_stream_request(&mut channel.client.send, payload.clone()),
        )
        .await
        .unwrap();

        let received_payload = wait(
            "super::receive_stream_request",
            super::receive_stream_request(&mut channel.server.recv),
        )
        .await
        .unwrap();
        assert_eq!(received_payload, payload);
    }

    #[tokio::test]
    async fn test_stream_start_messages_roundtrip() {
        let mut channel = channel().await;

        // send/recv semi_supervised stream start message
        wait(
            "super::send_semi_supervised_stream_start_message",
            super::send_semi_supervised_stream_start_message(
                &mut channel.server.send,
                super::stream::RequestStreamRecord::Conn,
            ),
        )
        .await
        .unwrap();
        let req_record = wait(
            "super::receive_semi_supervised_stream_start_message",
            super::receive_semi_supervised_stream_start_message(&mut channel.client.recv),
        )
        .await
        .unwrap();
        assert_eq!(req_record, super::stream::RequestStreamRecord::Conn);

        // recv time series generator stream start messages
        for (text, policy_id, order) in [
            ("7/0", 7, 0),
            ("7/2", 7, 2),
            ("4294967295/4294967295", u32::MAX, u32::MAX),
        ] {
            wait(
                "frame::send_raw",
                frame::send_raw(&mut channel.server.send, text.as_bytes()),
            )
            .await
            .unwrap();

            let start = wait(
                "super::receive_time_series_generator_stream_start_message",
                super::receive_time_series_generator_stream_start_message(&mut channel.client.recv),
            )
            .await
            .unwrap();
            assert_eq!(
                start,
                super::TimeSeriesGeneratorStreamStart { policy_id, order },
                "{text}"
            );
        }
    }

    #[tokio::test]
    async fn test_receive_semi_supervised_data_roundtrip() {
        use crate::frame::send_bytes;

        // send/recv stream data with semi-supervised (semi-supervised's stream data use send_bytes
        // function)
        let mut channel = channel().await;

        let conn = sample_conn();
        let raw_event = bincode::serialize(&conn).unwrap();
        let sensor = bincode::serialize(&"hello").unwrap();
        let raw_len = u32::try_from(raw_event.len()).unwrap().to_le_bytes();
        let sensor_len = u32::try_from(sensor.len()).unwrap().to_le_bytes();
        let mut send_buf: Vec<u8> = Vec::new();
        send_buf.extend_from_slice(&6666_i64.to_le_bytes());
        send_buf.extend_from_slice(&sensor_len);
        send_buf.extend_from_slice(&sensor);
        send_buf.extend_from_slice(&raw_len);
        send_buf.extend_from_slice(&raw_event);
        wait(
            "send_bytes",
            send_bytes(&mut channel.server.send, &send_buf),
        )
        .await
        .unwrap();

        let data = wait(
            "super::receive_semi_supervised_data",
            super::receive_semi_supervised_data(&mut channel.client.recv),
        )
        .await
        .unwrap();
        let mut result_buf: Vec<u8> = Vec::new();
        result_buf.extend_from_slice(&6666_i64.to_le_bytes());
        result_buf.extend_from_slice(&sensor);
        result_buf.extend_from_slice(&raw_event);
        assert_eq!(data, result_buf);
    }

    async fn send_generator_event(send: &mut quinn::SendStream, timestamp: i64, conn: &Conn) {
        wait(
            "frame::send_bytes",
            frame::send_bytes(send, &timestamp.to_le_bytes()),
        )
        .await
        .unwrap();
        let mut data_buf = Vec::new();
        wait("frame::send", frame::send(send, &mut data_buf, conn))
            .await
            .unwrap();
    }

    async fn recv_generator_data(recv: &mut quinn::RecvStream) -> super::TimeSeriesGeneratorData {
        wait(
            "super::receive_time_series_generator_data",
            super::receive_time_series_generator_data(recv),
        )
        .await
        .unwrap()
    }

    async fn send_generator_replay_end(send: &mut quinn::SendStream, start: i64) {
        wait(
            "super::send_time_series_generator_replay_end",
            super::send_time_series_generator_replay_end(send, start),
        )
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn test_receive_time_series_generator_data_roundtrip() {
        let mut channel = channel().await;

        // recv time series generator stream data
        let conn = sample_conn();
        send_generator_event(&mut channel.server.send, 7777, &conn).await;
        let data = recv_generator_data(&mut channel.client.recv).await;
        assert_eq!(
            data,
            super::TimeSeriesGeneratorData::Event {
                record: bincode::serialize(&conn).unwrap(),
                timestamp: 7777,
            }
        );
    }

    #[tokio::test]
    async fn test_time_series_generator_event_replay_end_event_roundtrip() {
        let mut channel = channel().await;

        let replayed = sample_conn();
        let mut realtime = sample_conn();
        realtime.orig_port = 50000;
        send_generator_event(&mut channel.server.send, 1000, &replayed).await;
        send_generator_replay_end(&mut channel.server.send, 500).await;
        send_generator_event(&mut channel.server.send, 2000, &realtime).await;

        assert_eq!(
            recv_generator_data(&mut channel.client.recv).await,
            super::TimeSeriesGeneratorData::Event {
                record: bincode::serialize(&replayed).unwrap(),
                timestamp: 1000,
            }
        );
        assert_eq!(
            recv_generator_data(&mut channel.client.recv).await,
            super::TimeSeriesGeneratorData::ReplayEnd { timestamp: 500 }
        );
        assert_eq!(
            recv_generator_data(&mut channel.client.recv).await,
            super::TimeSeriesGeneratorData::Event {
                record: bincode::serialize(&realtime).unwrap(),
                timestamp: 2000,
            }
        );
    }

    #[tokio::test]
    async fn test_time_series_generator_replay_end_with_nothing_replayed() {
        let mut channel = channel().await;

        wait(
            "frame::send_raw",
            frame::send_raw(&mut channel.server.send, b"7/2"),
        )
        .await
        .unwrap();
        send_generator_replay_end(&mut channel.server.send, 3333).await;

        let start = wait(
            "super::receive_time_series_generator_stream_start_message",
            super::receive_time_series_generator_stream_start_message(&mut channel.client.recv),
        )
        .await
        .unwrap();
        assert_eq!(
            start,
            super::TimeSeriesGeneratorStreamStart {
                policy_id: 7,
                order: 2,
            }
        );
        assert_eq!(
            recv_generator_data(&mut channel.client.recv).await,
            super::TimeSeriesGeneratorData::ReplayEnd { timestamp: 3333 }
        );
    }

    #[tokio::test]
    async fn test_send_time_series_generator_replay_end_wire_form() {
        const START: i64 = -0x0102_0304_0506_0708;

        let mut channel = channel().await;

        send_generator_replay_end(&mut channel.server.send, START).await;
        channel.server.send.finish().unwrap();

        let bytes = wait(
            "channel.client.recv.read_to_end",
            channel.client.recv.read_to_end(64),
        )
        .await
        .unwrap();
        let mut expected = START.to_le_bytes().to_vec();
        expected.extend_from_slice(&[0, 0, 0, 0]);
        assert_eq!(expected.len(), 12);
        assert_eq!(bytes, expected);
    }

    #[tokio::test]
    async fn test_receive_time_series_generator_data_second_replay_end() {
        let mut channel = channel().await;

        send_generator_replay_end(&mut channel.server.send, 100).await;
        send_generator_replay_end(&mut channel.server.send, 200).await;

        assert_eq!(
            recv_generator_data(&mut channel.client.recv).await,
            super::TimeSeriesGeneratorData::ReplayEnd { timestamp: 100 }
        );
        assert_eq!(
            recv_generator_data(&mut channel.client.recv).await,
            super::TimeSeriesGeneratorData::ReplayEnd { timestamp: 200 }
        );
    }

    #[tokio::test]
    async fn test_range_data_request_roundtrip() {
        let mut channel = channel().await;

        // send/recv range data request
        let req_range = super::range::RequestRange {
            sensor: String::from("world"),
            kind: String::from("conn"),
            start: 11111,
            end: 22222,
            count: 5,
        };
        wait(
            "super::send_range_data_request",
            super::send_range_data_request(
                &mut channel.client.send,
                super::range::MessageCode::ReqRange,
                req_range.clone(),
            ),
        )
        .await
        .unwrap();
        let (msg_code, data) = wait(
            "super::receive_range_data_request",
            super::receive_range_data_request(&mut channel.server.recv),
        )
        .await
        .unwrap();
        assert_eq!(msg_code, super::range::MessageCode::ReqRange);
        assert_eq!(data, bincode::serialize(&req_range).unwrap());
    }

    #[tokio::test]
    async fn test_multi_source_range_request_roundtrip() {
        use super::range::{MessageCode, RequestMultiSourceRange};

        let mut channel = channel().await;

        let request = RequestMultiSourceRange {
            kind: String::from("conn"),
            sources: vec![
                (String::from("src 1"), 11111),
                (String::from("src 2"), 15555),
            ],
            end: 22222,
            count: 5,
        };
        wait(
            "super::send_range_data_request",
            super::send_range_data_request(
                &mut channel.client.send,
                MessageCode::MultiSourceRange,
                request.clone(),
            ),
        )
        .await
        .unwrap();
        let (msg_code, data) = wait(
            "super::receive_range_data_request",
            super::receive_range_data_request(&mut channel.server.recv),
        )
        .await
        .unwrap();
        assert_eq!(msg_code, MessageCode::MultiSourceRange);
        assert_eq!(data, bincode::serialize(&request).unwrap());
        let received: RequestMultiSourceRange = bincode::deserialize(&data).unwrap();
        assert_eq!(received, request);
    }

    #[tokio::test]
    async fn test_raw_data_with_status_request_roundtrip() {
        use super::range::{MessageCode, RequestRawData};

        let mut channel = channel().await;

        let request = RequestRawData {
            kind: String::from("conn"),
            input: vec![
                (String::from("src 1"), vec![1, 2]),
                (String::from("src 2"), vec![3]),
            ],
        };
        wait(
            "super::send_range_data_request",
            super::send_range_data_request(
                &mut channel.client.send,
                MessageCode::RawDataWithStatus,
                request.clone(),
            ),
        )
        .await
        .unwrap();
        let (msg_code, data) = wait(
            "super::receive_range_data_request",
            super::receive_range_data_request(&mut channel.server.recv),
        )
        .await
        .unwrap();
        assert_eq!(msg_code, MessageCode::RawDataWithStatus);
        assert_eq!(data, bincode::serialize(&request).unwrap());
    }

    /// Mixed per-source statuses used by the full-response tests.
    fn sample_source_statuses() -> Vec<(String, super::range::SourceStatus)> {
        use super::range::SourceStatus;

        vec![
            (String::from("src 1"), SourceStatus::Served),
            (String::from("src 2"), SourceStatus::NoNode),
            (
                String::from("src 3"),
                SourceStatus::Failed(String::from("peer unreachable")),
            ),
        ]
    }

    #[tokio::test]
    async fn test_range_status_full_response_byte_payload() {
        use super::range::ResponseRangeData;

        let mut channel = channel().await;

        let conn = sample_conn();
        let events = [(1i64, "src 1"), (2, "src 2"), (3, "src 1")];
        for (timestamp, source) in events {
            wait(
                "super::send_range_data",
                super::send_range_data(
                    &mut channel.server.send,
                    Some((conn.clone(), timestamp, source)),
                ),
            )
            .await
            .unwrap();
        }
        wait(
            "super::send_range_data",
            super::send_range_data::<Conn>(&mut channel.server.send, None),
        )
        .await
        .unwrap();
        let status: super::range::RangeStatus = Ok(sample_source_statuses());
        wait(
            "super::send_range_status",
            super::send_range_status(&mut channel.server.send, &status),
        )
        .await
        .unwrap();
        channel.server.send.finish().unwrap();

        for (timestamp, source) in events {
            let received = wait(
                "super::receive_range_data",
                super::receive_range_data::<Option<(i64, String, Vec<u8>)>>(
                    &mut channel.client.recv,
                ),
            )
            .await
            .unwrap();
            let expected: Option<(i64, String, Vec<u8>)> =
                bincode::deserialize(&conn.response_data(timestamp, source).unwrap()).unwrap();
            assert!(expected.is_some());
            assert_eq!(received, expected);
        }
        let done = wait(
            "super::receive_range_data",
            super::receive_range_data::<Option<(i64, String, Vec<u8>)>>(&mut channel.client.recv),
        )
        .await
        .unwrap();
        assert!(done.is_none());
        let received_status = wait(
            "super::receive_range_status",
            super::receive_range_status(&mut channel.client.recv),
        )
        .await
        .unwrap();
        assert_eq!(received_status, status);
    }

    #[tokio::test]
    async fn test_range_status_full_response_time_series_payload() {
        use crate::ingest::timeseries::PeriodicTimeSeries;

        let mut channel = channel().await;

        let series = [
            (1i64, "policy 1", vec![1.0, 2.5]),
            (2, "policy 2", vec![-3.25]),
        ];
        for (timestamp, source, data) in &series {
            let value = PeriodicTimeSeries {
                id: (*source).to_string(),
                data: data.clone(),
            };
            wait(
                "super::send_range_data",
                super::send_range_data(&mut channel.server.send, Some((value, *timestamp, source))),
            )
            .await
            .unwrap();
        }
        wait(
            "super::send_range_data",
            super::send_range_data::<PeriodicTimeSeries>(&mut channel.server.send, None),
        )
        .await
        .unwrap();
        let status: super::range::RangeStatus = Ok(sample_source_statuses());
        wait(
            "super::send_range_status",
            super::send_range_status(&mut channel.server.send, &status),
        )
        .await
        .unwrap();
        channel.server.send.finish().unwrap();

        for (timestamp, source, data) in series {
            let received = wait(
                "super::receive_range_data",
                super::receive_range_data::<Option<(i64, String, Vec<f64>)>>(
                    &mut channel.client.recv,
                ),
            )
            .await
            .unwrap();
            assert_eq!(received, Some((timestamp, source.to_string(), data)));
        }
        let done = wait(
            "super::receive_range_data",
            super::receive_range_data::<Option<(i64, String, Vec<f64>)>>(&mut channel.client.recv),
        )
        .await
        .unwrap();
        assert!(done.is_none());
        let received_status = wait(
            "super::receive_range_status",
            super::receive_range_status(&mut channel.client.recv),
        )
        .await
        .unwrap();
        assert_eq!(received_status, status);
    }

    #[tokio::test]
    async fn test_range_status_err_roundtrip() {
        let mut channel = channel().await;

        let status: super::range::RangeStatus = Err(String::from("store unavailable"));
        wait(
            "super::send_range_status",
            super::send_range_status(&mut channel.server.send, &status),
        )
        .await
        .unwrap();
        let received = wait(
            "super::receive_range_status",
            super::receive_range_status(&mut channel.client.recv),
        )
        .await
        .unwrap();
        assert_eq!(received, status);
    }

    #[tokio::test]
    async fn test_receive_range_status_missing_frame_returns_connection_closed() {
        let mut channel = channel().await;

        wait(
            "super::send_range_data",
            super::send_range_data::<Conn>(&mut channel.server.send, None),
        )
        .await
        .unwrap();
        channel.server.send.finish().unwrap();

        let done = wait(
            "super::receive_range_data",
            super::receive_range_data::<Option<(i64, String, Vec<u8>)>>(&mut channel.client.recv),
        )
        .await
        .unwrap();
        assert!(done.is_none());
        let res = wait(
            "super::receive_range_status",
            super::receive_range_status(&mut channel.client.recv),
        )
        .await;
        assert!(
            matches!(res, Err(PublishError::ConnectionClosed)),
            "Expected ConnectionClosed for a missing status frame, got {res:?}"
        );
    }

    #[tokio::test]
    async fn test_pcap_extract_roundtrip() {
        let channel = channel().await;

        for request in all_sensor_pcap_requests() {
            let responding = async {
                let (send, recv) = wait(
                    "channel.client.conn.accept_bi",
                    channel.client.conn.accept_bi(),
                )
                .await
                .unwrap();
                wait(
                    "super::pcap_extract_response",
                    super::pcap_extract_response(send, recv),
                )
                .await
            };
            let (sent, received) = tokio::join!(
                wait(
                    "super::pcap_extract_request",
                    super::pcap_extract_request(&channel.server.conn, &request),
                ),
                responding,
            );
            sent.unwrap();
            assert_eq!(received.unwrap(), request);
        }
    }

    /// Sends `body` under `code` over a new stream, answers it with `answer`,
    /// and returns the received body and the outcome the requester sees.
    async fn exchange_node_request<T: serde::Serialize>(
        channel: &crate::test::Channel,
        code: super::range::MessageCode,
        body: &T,
        answer: Result<(), &str>,
    ) -> (Vec<u8>, Result<(), PublishError>) {
        let requesting = async {
            let (mut send, mut recv) = wait("opening a stream", channel.client.conn.open_bi())
                .await
                .unwrap();
            wait(
                "super::send_range_data_request",
                super::send_range_data_request(&mut send, code, body),
            )
            .await
            .unwrap();
            wait("recv_ack_response", recv_ack_response(&mut recv)).await
        };
        let answering = async {
            let (mut send, mut recv) = wait("accepting a stream", channel.server.conn.accept_bi())
                .await
                .unwrap();
            let (received_code, received) = wait(
                "super::receive_range_data_request",
                super::receive_range_data_request(&mut recv),
            )
            .await
            .unwrap();
            assert_eq!(received_code, code);
            let mut buf = Vec::new();
            match answer {
                Ok(()) => wait("super::send_ok", super::send_ok(&mut send, &mut buf, ())).await,
                Err(e) => wait("super::send_err", super::send_err(&mut send, &mut buf, e)).await,
            }
            .unwrap();
            received
        };
        let (outcome, received) = tokio::join!(requesting, answering);
        (received, outcome)
    }

    #[tokio::test]
    async fn test_pcap_to_recording_node_roundtrip() {
        use super::range::MessageCode;

        let channel = channel().await;
        let filter = super::PcapFilter {
            origin: Some(CaptureOrigin::default()),
            ..sample_pcap_filter()
        };
        for answer in [Ok(()), Err("the sensor is unknown")] {
            let (body, outcome) =
                exchange_node_request(&channel, MessageCode::PcapToRecordingNode, &filter, answer)
                    .await;
            let received: super::PcapFilter = bincode::deserialize(&body).unwrap();
            assert_eq!(received, filter);
            match answer {
                Ok(()) => outcome.unwrap(),
                Err(text) => assert!(matches!(
                    outcome,
                    Err(PublishError::PcapRequestFail(msg)) if msg == text
                )),
            }
        }
    }

    #[tokio::test]
    async fn test_pcap_to_storing_node_roundtrip() {
        use super::range::{MessageCode, StoringNodePcapRequest};

        let channel = channel().await;
        for request in all_sensor_pcap_requests() {
            let request = StoringNodePcapRequest {
                storing_sensor: "storing-sensor".to_string(),
                request,
            };
            for answer in [Ok(()), Err("the sensor is not connected")] {
                let (body, outcome) = exchange_node_request(
                    &channel,
                    MessageCode::PcapToStoringNode,
                    &request,
                    answer,
                )
                .await;
                let received: StoringNodePcapRequest = bincode::deserialize(&body).unwrap();
                assert_eq!(received, request);
                match answer {
                    Ok(()) => outcome.unwrap(),
                    Err(text) => assert!(matches!(
                        outcome,
                        Err(PublishError::PcapRequestFail(msg)) if msg == text
                    )),
                }
            }
        }
    }

    #[tokio::test]
    async fn test_send_ok_ack_response() {
        let mut channel = channel().await;

        let mut buf = Vec::new();
        wait(
            "super::send_ok",
            super::send_ok(&mut channel.server.send, &mut buf, "hello"),
        )
        .await
        .unwrap();
        assert_eq!(buf, [] as [u8; 0]);
        let resp_result = wait(
            "recv_ack_response",
            recv_ack_response(&mut channel.client.recv),
        )
        .await
        .is_ok();
        assert!(resp_result);
    }

    #[tokio::test]
    async fn test_send_err_ack_response() {
        let mut channel = channel().await;

        let mut buf = Vec::new();
        wait(
            "super::send_err",
            super::send_err(&mut channel.server.send, &mut buf, "hello"),
        )
        .await
        .unwrap();
        assert_eq!(buf, [] as [u8; 0]);
        let resp = wait(
            "recv_ack_response",
            recv_ack_response(&mut channel.client.recv),
        )
        .await
        .unwrap_err();
        assert_eq!(
            resp.to_string(),
            PublishError::PcapRequestFail("hello".to_string()).to_string()
        );
    }

    #[tokio::test]
    async fn test_send_recv_raw_events() {
        use crate::RawEventKind;
        use crate::publish::range::{MessageCode, RequestRawData};
        use crate::publish::{receive_raw_events, send_raw_events};
        let mut channel = channel().await;

        let msg_code = MessageCode::RawData;

        let conn = sample_conn();
        let raw_event = bincode::serialize(&conn).unwrap();

        let sensor1 = "src 1";
        let sensor2 = "src 2";

        let ts1 = 1i64;
        let ts2 = 2i64;
        let ts3 = 3i64;

        let req_msg = vec![
            (sensor1.to_string(), vec![ts1, ts2]),
            (sensor2.to_string(), vec![ts1, ts3]),
        ];
        let req_raw = RequestRawData {
            kind: "conn".to_string(),
            input: req_msg,
        };

        wait(
            "super::send_range_data_request",
            super::send_range_data_request(&mut channel.client.send, msg_code, req_raw.clone()),
        )
        .await
        .unwrap();

        let (msg_code, data) = wait(
            "super::receive_range_data_request",
            super::receive_range_data_request(&mut channel.server.recv),
        )
        .await
        .unwrap();

        let recv_request = bincode::deserialize::<RequestRawData>(&data).unwrap();
        assert_eq!(msg_code, MessageCode::RawData);
        assert_eq!(
            RawEventKind::from_str(recv_request.kind.as_str()).unwrap(),
            RawEventKind::Conn
        );

        // example data from giganto
        let value_with_sensors = vec![
            (ts1, sensor1.to_string(), raw_event.clone()),
            (ts1, sensor1.to_string(), raw_event.clone()),
            (ts1, sensor2.to_string(), raw_event.clone()),
            (ts1, sensor2.to_string(), raw_event),
        ];

        wait(
            "send_raw_events",
            send_raw_events(&mut channel.server.send, value_with_sensors.clone()),
        )
        .await
        .unwrap();

        let recv_data = wait(
            "receive_raw_events",
            receive_raw_events(&mut channel.client.recv),
        )
        .await
        .unwrap();

        assert_eq!(recv_data.len(), 4);
        assert_eq!(recv_data, value_with_sensors);
    }

    #[tokio::test]
    async fn test_send_stream_request_closed_stream_returns_error() {
        let mut channel = channel().await;

        channel.client.send.finish().ok();

        let payload = super::stream::StreamRequestPayload::new_semi_supervised(
            super::stream::RequestStreamRecord::Conn,
            SemiSupervisedStreamBuilder::new().build(),
        );

        let res = wait(
            "super::send_stream_request",
            super::send_stream_request(&mut channel.client.send, payload),
        )
        .await;
        assert!(matches!(res, Err(PublishError::WriteError(_))));
    }

    #[tokio::test]
    async fn test_send_semi_supervised_stream_start_message_closed_stream_returns_error() {
        let mut channel = channel().await;

        channel.server.send.finish().ok();

        let res = wait(
            "super::send_semi_supervised_stream_start_message",
            super::send_semi_supervised_stream_start_message(
                &mut channel.server.send,
                super::stream::RequestStreamRecord::Conn,
            ),
        )
        .await;
        assert!(matches!(res, Err(PublishError::WriteError(_))));
    }

    #[tokio::test]
    async fn test_send_range_data_request_serialization_error() {
        let mut channel = channel().await;

        let res = wait(
            "super::send_range_data_request",
            super::send_range_data_request(
                &mut channel.client.send,
                super::range::MessageCode::ReqRange,
                (42_u32, BadSerialize),
            ),
        )
        .await;

        assert!(matches!(res, Err(PublishError::SerialDeserialFailure(_))));

        wait(
            "send valid request after failure",
            super::send_range_data_request(
                &mut channel.client.send,
                super::range::MessageCode::RawData,
                "valid request",
            ),
        )
        .await
        .unwrap();
        channel.client.send.finish().unwrap();

        let (code, body) = wait(
            "receive valid request after failure",
            super::receive_range_data_request(&mut channel.server.recv),
        )
        .await
        .unwrap();
        assert_eq!(code, super::range::MessageCode::RawData);
        assert_eq!(body, bincode::serialize("valid request").unwrap());
        let mut remaining = [0; 1];
        assert_eq!(
            wait(
                "end of request stream",
                channel.server.recv.read(&mut remaining)
            )
            .await
            .unwrap(),
            None
        );
    }

    #[tokio::test]
    async fn test_send_range_data_request_closed_stream_returns_error() {
        let mut channel = channel().await;

        channel.client.send.finish().ok();

        let request = RequestRangeBuilder::new().build();
        let res = wait(
            "super::send_range_data_request",
            super::send_range_data_request(
                &mut channel.client.send,
                super::range::MessageCode::ReqRange,
                request,
            ),
        )
        .await;

        assert!(matches!(res, Err(PublishError::WriteError(_))));
    }

    #[tokio::test]
    async fn test_send_range_data_response_data_error() {
        let mut channel = channel().await;

        let res = wait(
            "super::send_range_data",
            super::send_range_data(&mut channel.server.send, Some((BadResponseData, 1, "s1"))),
        )
        .await;

        assert!(matches!(res, Err(PublishError::SerialDeserialFailure(_))));
    }

    #[tokio::test]
    async fn test_send_range_data_response_done_error() {
        let mut channel = channel().await;

        let res = wait(
            "super::send_range_data",
            super::send_range_data::<BadResponseDone>(&mut channel.server.send, None),
        )
        .await;

        assert!(matches!(res, Err(PublishError::SerialDeserialFailure(_))));
    }

    #[tokio::test]
    async fn test_send_range_data_closed_stream_returns_error() {
        let mut channel = channel().await;

        channel.server.send.finish().ok();

        let res = wait(
            "super::send_range_data",
            super::send_range_data(&mut channel.server.send, Some((sample_conn(), 1, "s1"))),
        )
        .await;

        assert!(matches!(res, Err(PublishError::WriteError(_))));
    }

    #[tokio::test]
    async fn test_send_raw_events_closed_stream_returns_error() {
        let mut channel = channel().await;

        channel.server.send.finish().ok();

        let res = wait(
            "super::send_raw_events",
            super::send_raw_events(&mut channel.server.send, vec![]),
        )
        .await;
        assert!(matches!(res, Err(PublishError::WriteError(_))));
    }

    #[tokio::test]
    async fn test_pcap_extract_response_err() {
        let mut channel = channel().await;

        // Send invalid data that will fail deserialization to SensorPcapRequest
        wait(
            "frame::send_raw",
            frame::send_raw(&mut channel.server.send, b"invalid data"),
        )
        .await
        .unwrap();

        let res = wait(
            "super::pcap_extract_response",
            super::pcap_extract_response(channel.client.send, channel.client.recv),
        )
        .await;
        assert!(matches!(
            res,
            Err(PublishError::PcapRequestFail(msg)) if msg.contains("Failed deserializing message")
        ));

        // Verify server received the error response (via recv_ack_response)
        let mut ack_buf = Vec::new();
        wait(
            "frame::recv_raw",
            frame::recv_raw(&mut channel.server.recv, &mut ack_buf),
        )
        .await
        .unwrap();
        let resp = bincode::deserialize::<Result<(), String>>(&ack_buf).unwrap();
        assert!(matches!(
            resp,
            Err(msg) if msg.contains("Failed deserializing message")
        ));
    }

    #[tokio::test]
    async fn test_receive_time_series_generator_stream_start_message_invalid_data() {
        let mut channel = channel().await;

        let refused: [&[u8]; 16] = [
            b"",
            b"7",
            b"/",
            b"7/",
            b"/2",
            b"7/x",
            b"x/2",
            b"7/2/1",
            b"7/2/",
            b"7//2",
            b"4294967296/2",
            b"7/4294967296",
            b"+7/2",
            b"7/+2",
            b"7/ 2",
            &[b'7', b'/', 0xFF],
        ];
        for message in refused {
            wait(
                "frame::send_raw",
                frame::send_raw(&mut channel.server.send, message),
            )
            .await
            .unwrap();

            let res = wait(
                "super::receive_time_series_generator_stream_start_message",
                super::receive_time_series_generator_stream_start_message(&mut channel.client.recv),
            )
            .await;
            assert!(
                matches!(res, Err(PublishError::InvalidMessageData)),
                "{:?}: {res:?}",
                String::from_utf8_lossy(message)
            );
        }
    }

    #[tokio::test]
    async fn test_receive_semi_supervised_stream_start_message_invalid_type() {
        let mut channel = channel().await;

        // Send invalid enum variant (e.g. u32::MAX)
        wait(
            "frame::send_bytes",
            frame::send_bytes(&mut channel.server.send, &u32::MAX.to_le_bytes()),
        )
        .await
        .unwrap();

        let res = wait(
            "super::receive_semi_supervised_stream_start_message",
            super::receive_semi_supervised_stream_start_message(&mut channel.client.recv),
        )
        .await;
        assert!(matches!(res, Err(PublishError::InvalidMessageType)));
    }

    #[tokio::test]
    async fn test_receive_range_data_request_invalid_type() {
        let mut channel = channel().await;

        // Send invalid enum variant
        wait(
            "frame::send_bytes",
            frame::send_bytes(&mut channel.server.send, &u32::MAX.to_le_bytes()),
        )
        .await
        .unwrap();

        let res = wait(
            "super::receive_range_data_request",
            super::receive_range_data_request(&mut channel.client.recv),
        )
        .await;
        assert!(matches!(res, Err(PublishError::InvalidMessageType)));
    }

    #[tokio::test]
    async fn test_receive_range_data_request_short_read_returns_error() {
        let mut channel = channel().await;

        wait(
            "channel.server.send.write_all",
            channel.server.send.write_all(&u32::to_le_bytes(123)[..2]),
        )
        .await
        .unwrap();
        channel.server.send.finish().ok();

        let res = wait(
            "super::receive_range_data_request",
            super::receive_range_data_request(&mut channel.client.recv),
        )
        .await;
        assert!(matches!(res, Err(PublishError::ConnectionClosed)));
    }

    #[tokio::test]
    async fn test_receive_range_data_request_body_short_read_returns_error() {
        let mut channel = channel().await;

        let msg_code: u32 = super::range::MessageCode::ReqRange.into();
        wait(
            "channel.server.send.write_all",
            channel.server.send.write_all(&msg_code.to_le_bytes()),
        )
        .await
        .unwrap();
        wait(
            "channel.server.send.write_all",
            channel.server.send.write_all(&10u32.to_le_bytes()),
        )
        .await
        .unwrap();
        channel.server.send.finish().ok();

        let res = wait(
            "super::receive_range_data_request",
            super::receive_range_data_request(&mut channel.client.recv),
        )
        .await;
        assert!(matches!(res, Err(PublishError::ConnectionClosed)));
    }

    #[tokio::test]
    async fn test_truncated_bincode_payload() {
        let mut channel = channel().await;

        // Create a valid payload, serialize it, then truncate
        let payload = super::stream::StreamRequestPayload::new_semi_supervised(
            super::stream::RequestStreamRecord::Conn,
            SemiSupervisedStreamBuilder::new().build(),
        );
        let serialized = bincode::serialize(&payload).unwrap();

        // Truncate to half the size
        let truncated = &serialized[..serialized.len() / 2];
        wait(
            "frame::send_raw",
            frame::send_raw(&mut channel.server.send, truncated),
        )
        .await
        .unwrap();

        let res = wait(
            "super::receive_stream_request",
            super::receive_stream_request(&mut channel.client.recv),
        )
        .await;
        assert!(
            matches!(res, Err(PublishError::SerialDeserialFailure(_))),
            "Expected SerialDeserialFailure for truncated payload, got {res:?}"
        );
    }

    #[tokio::test]
    async fn test_receive_stream_request_malformed_payload() {
        let mut channel = channel().await;

        wait(
            "frame::send_raw",
            frame::send_raw(&mut channel.server.send, b"not valid bincode"),
        )
        .await
        .unwrap();

        let res = wait(
            "super::receive_stream_request",
            super::receive_stream_request(&mut channel.client.recv),
        )
        .await;
        assert!(
            matches!(res, Err(PublishError::SerialDeserialFailure(_))),
            "Expected SerialDeserialFailure for malformed payload, got {res:?}"
        );
    }

    #[tokio::test]
    async fn test_receive_range_data_deserialization_error() {
        let mut channel = channel().await;

        wait(
            "frame::send_raw",
            frame::send_raw(&mut channel.server.send, b"not valid bincode"),
        )
        .await
        .unwrap();

        let res = wait(
            "super::receive_range_data",
            super::receive_range_data::<Option<(i64, String, Vec<u8>)>>(&mut channel.client.recv),
        )
        .await;
        assert!(matches!(res, Err(PublishError::SerialDeserialFailure(_))));
    }

    #[tokio::test]
    async fn test_receive_raw_events_deserialization_error() {
        let mut channel = channel().await;

        wait(
            "frame::send_raw",
            frame::send_raw(&mut channel.server.send, b"not valid bincode"),
        )
        .await
        .unwrap();

        let res = wait(
            "super::receive_raw_events",
            super::receive_raw_events(&mut channel.client.recv),
        )
        .await;
        assert!(matches!(res, Err(PublishError::SerialDeserialFailure(_))));
    }

    #[tokio::test]
    async fn test_receive_range_data_short_read_returns_error() {
        let mut channel = channel().await;

        wait(
            "channel.server.send.write_all",
            channel.server.send.write_all(&10u32.to_le_bytes()),
        )
        .await
        .unwrap();
        channel.server.send.finish().ok();

        let res = wait(
            "super::receive_range_data",
            super::receive_range_data::<Option<(i64, String, Vec<u8>)>>(&mut channel.client.recv),
        )
        .await;
        assert!(matches!(res, Err(PublishError::ConnectionClosed)));
    }

    #[tokio::test]
    async fn test_receive_raw_events_short_read_returns_error() {
        let mut channel = channel().await;

        wait(
            "channel.server.send.write_all",
            channel.server.send.write_all(&10u32.to_le_bytes()),
        )
        .await
        .unwrap();
        channel.server.send.finish().ok();

        let res = wait(
            "super::receive_raw_events",
            super::receive_raw_events(&mut channel.client.recv),
        )
        .await;
        assert!(matches!(res, Err(PublishError::ConnectionClosed)));
    }
    #[tokio::test]
    async fn test_receive_time_series_generator_data_short_read_returns_error() {
        let mut channel = channel().await;

        wait(
            "channel.server.send.write_all",
            channel.server.send.write_all(&1234_i64.to_le_bytes()[..4]),
        )
        .await
        .unwrap();
        channel.server.send.finish().ok();

        let res = wait(
            "super::receive_time_series_generator_data",
            super::receive_time_series_generator_data(&mut channel.client.recv),
        )
        .await;
        assert!(matches!(res, Err(PublishError::ConnectionClosed)));
    }

    #[tokio::test]
    async fn test_receive_time_series_generator_data_truncated_after_timestamp_returns_error() {
        // The stream ends right after the timestamp, inside the length, and
        // inside the record bytes; none of these is a replay-end frame.
        let mut length_short = 1234_i64.to_le_bytes().to_vec();
        length_short.extend_from_slice(&[0, 0]);
        let mut record_short = 1234_i64.to_le_bytes().to_vec();
        record_short.extend_from_slice(&10_u32.to_le_bytes());
        record_short.extend_from_slice(&[1, 2, 3]);

        for bytes in [1234_i64.to_le_bytes().to_vec(), length_short, record_short] {
            let mut channel = channel().await;
            wait(
                "channel.server.send.write_all",
                channel.server.send.write_all(&bytes),
            )
            .await
            .unwrap();
            channel.server.send.finish().ok();

            let res = wait(
                "super::receive_time_series_generator_data",
                super::receive_time_series_generator_data(&mut channel.client.recv),
            )
            .await;
            assert!(matches!(res, Err(PublishError::ConnectionClosed)));
        }
    }

    #[tokio::test]
    async fn test_receive_stream_request_short_read_returns_error() {
        let mut channel = channel().await;

        wait(
            "channel.server.send.write_all",
            channel.server.send.write_all(&10u32.to_le_bytes()),
        )
        .await
        .unwrap();
        wait(
            "channel.server.send.write_all",
            channel.server.send.write_all(&[1, 2, 3, 4, 5]),
        )
        .await
        .unwrap();
        channel.server.send.finish().ok();

        let res = wait(
            "super::receive_stream_request",
            super::receive_stream_request(&mut channel.client.recv),
        )
        .await;
        assert!(matches!(res, Err(PublishError::ConnectionClosed)));
    }

    #[tokio::test]
    async fn test_receive_time_series_generator_stream_start_message_short_read_returns_error() {
        let mut channel = channel().await;

        wait(
            "channel.server.send.write_all",
            channel.server.send.write_all(&4u32.to_le_bytes()),
        )
        .await
        .unwrap();
        wait(
            "channel.server.send.write_all",
            channel.server.send.write_all(b"7/"),
        )
        .await
        .unwrap();
        channel.server.send.finish().ok();

        let res = wait(
            "super::receive_time_series_generator_stream_start_message",
            super::receive_time_series_generator_stream_start_message(&mut channel.client.recv),
        )
        .await;
        assert!(matches!(res, Err(PublishError::ConnectionClosed)));
    }

    #[tokio::test]
    async fn test_receive_semi_supervised_data_short_read_returns_error() {
        let mut channel = channel().await;

        wait(
            "channel.server.send.write_all",
            channel.server.send.write_all(&1234_i64.to_le_bytes()),
        )
        .await
        .unwrap();
        wait(
            "channel.server.send.write_all",
            channel.server.send.write_all(&u32::to_le_bytes(10)[..2]),
        )
        .await
        .unwrap();
        channel.server.send.finish().ok();

        let res = wait(
            "super::receive_semi_supervised_data",
            super::receive_semi_supervised_data(&mut channel.client.recv),
        )
        .await;
        assert!(matches!(res, Err(PublishError::ConnectionClosed)));
    }

    #[tokio::test]
    async fn test_pcap_extract_request_ack_err() {
        let channel = channel().await;
        let server_conn = channel.server.conn.clone();

        let handle = tokio::spawn(async move {
            let (mut send, mut recv) = wait("server_conn.accept_bi", server_conn.accept_bi())
                .await
                .unwrap();
            let mut buf = Vec::new();
            wait(
                "frame::recv",
                frame::recv::<super::SensorPcapRequest>(&mut recv, &mut buf),
            )
            .await
            .unwrap();
            wait(
                "super::send_err",
                super::send_err(&mut send, &mut buf, "boom"),
            )
            .await
            .unwrap();
        });

        let res = wait(
            "super::pcap_extract_request",
            super::pcap_extract_request(&channel.client.conn, &sample_sensor_pcap_request()),
        )
        .await;
        assert!(matches!(
            res,
            Err(PublishError::PcapRequestFail(msg)) if msg.contains("boom")
        ));

        wait("joining task handle", handle).await.unwrap();
    }

    #[tokio::test]
    async fn test_pcap_extract_request_connection_closed_returns_error() {
        let channel = channel().await;

        channel.client.conn.close(0u32.into(), b"closed");

        let res = wait(
            "super::pcap_extract_request",
            super::pcap_extract_request(&channel.client.conn, &sample_sensor_pcap_request()),
        )
        .await;
        assert!(matches!(res, Err(PublishError::ConnectionLost(_))));
    }

    #[tokio::test]
    async fn test_pcap_extract_request_ack_read_error_returns_error() {
        let channel = channel().await;
        let server_conn = channel.server.conn.clone();

        let handle = tokio::spawn(async move {
            let (_send, mut recv) = wait("server_conn.accept_bi", server_conn.accept_bi())
                .await
                .unwrap();
            let mut buf = Vec::new();
            wait(
                "frame::recv",
                frame::recv::<super::SensorPcapRequest>(&mut recv, &mut buf),
            )
            .await
            .unwrap();
            server_conn.close(0u32.into(), b"no-ack");
        });

        let res = wait(
            "super::pcap_extract_request",
            super::pcap_extract_request(&channel.client.conn, &sample_sensor_pcap_request()),
        )
        .await;
        assert!(matches!(res, Err(PublishError::ReadError(_))));

        wait("joining task handle", handle).await.unwrap();
    }

    #[tokio::test]
    async fn test_pcap_extract_request_close_stream_returns_error() {
        let channel = channel().await;
        let server_conn = channel.server.conn.clone();

        let handle = tokio::spawn(async move {
            let (_send, mut recv) = wait("server_conn.accept_bi", server_conn.accept_bi())
                .await
                .unwrap();
            let _ = recv.stop(0u32.into());
        });

        let res = wait(
            "super::pcap_extract_request",
            super::pcap_extract_request(&channel.client.conn, &sample_sensor_pcap_request()),
        )
        .await;
        assert!(matches!(res, Err(PublishError::ConnectionClosed)));

        wait("joining task handle", handle).await.unwrap();
    }

    /// Tests that corrupted bincode for range data returns appropriate error.
    #[tokio::test]
    async fn test_malformed_range_data_payload_deserialize_fails() {
        let mut channel = channel().await;

        // Send valid message code, followed by garbage payload
        let msg_code: u32 = super::range::MessageCode::ReqRange.into();
        wait(
            "frame::send_bytes",
            frame::send_bytes(&mut channel.server.send, &msg_code.to_le_bytes()),
        )
        .await
        .unwrap();
        wait(
            "frame::send_raw",
            frame::send_raw(&mut channel.server.send, b"garbage data not valid bincode"),
        )
        .await
        .unwrap();

        let (code, data) = wait(
            "super::receive_range_data_request",
            super::receive_range_data_request(&mut channel.client.recv),
        )
        .await
        .unwrap();
        assert_eq!(code, super::range::MessageCode::ReqRange);

        // Attempting to deserialize should fail
        let deser_result = bincode::deserialize::<super::range::RequestRange>(&data);
        assert!(deser_result.is_err(), "Expected deserialization to fail");
    }

    /// Tests range requests with boundary values (zero, negative, max values).
    #[tokio::test]
    async fn test_range_boundary_values() {
        let mut channel = channel().await;

        // Test with zero values
        let zero_range = RequestRangeBuilder::new().start(0).end(0).count(0).build();
        wait(
            "super::send_range_data_request",
            super::send_range_data_request(
                &mut channel.client.send,
                super::range::MessageCode::ReqRange,
                zero_range.clone(),
            ),
        )
        .await
        .unwrap();
        let (_, data) = wait(
            "super::receive_range_data_request",
            super::receive_range_data_request(&mut channel.server.recv),
        )
        .await
        .unwrap();
        let received: super::range::RequestRange = bincode::deserialize(&data).unwrap();
        assert_eq!(received.start, 0);
        assert_eq!(received.end, 0);
        assert_eq!(received.count, 0);

        // Test with negative timestamps
        let negative_range = RequestRangeBuilder::new()
            .start(-1000)
            .end(-1)
            .count(10)
            .build();
        wait(
            "super::send_range_data_request",
            super::send_range_data_request(
                &mut channel.client.send,
                super::range::MessageCode::ReqRange,
                negative_range.clone(),
            ),
        )
        .await
        .unwrap();
        let (_, data) = wait(
            "super::receive_range_data_request",
            super::receive_range_data_request(&mut channel.server.recv),
        )
        .await
        .unwrap();
        let received: super::range::RequestRange = bincode::deserialize(&data).unwrap();
        assert_eq!(received.start, -1000);
        assert_eq!(received.end, -1);

        // Test with large values
        let max_range = RequestRangeBuilder::new()
            .start(i64::MIN)
            .end(i64::MAX)
            .count(usize::MAX)
            .build();
        wait(
            "super::send_range_data_request",
            super::send_range_data_request(
                &mut channel.client.send,
                super::range::MessageCode::ReqRange,
                max_range.clone(),
            ),
        )
        .await
        .unwrap();
        let (_, data) = wait(
            "super::receive_range_data_request",
            super::receive_range_data_request(&mut channel.server.recv),
        )
        .await
        .unwrap();
        let received: super::range::RequestRange = bincode::deserialize(&data).unwrap();
        assert_eq!(received.start, i64::MIN);
        assert_eq!(received.end, i64::MAX);
        assert_eq!(received.count, usize::MAX);
    }

    /// Tests range requests where start > end (inverted range).
    #[tokio::test]
    async fn test_inverted_range() {
        let mut channel = channel().await;

        // Inverted range (start > end) - the protocol should still
        // transmit this; validation is application-level
        let inverted_range = RequestRangeBuilder::new()
            .start(1000)
            .end(100)
            .count(50)
            .build();
        wait(
            "super::send_range_data_request",
            super::send_range_data_request(
                &mut channel.client.send,
                super::range::MessageCode::ReqRange,
                inverted_range.clone(),
            ),
        )
        .await
        .unwrap();
        let (_, data) = wait(
            "super::receive_range_data_request",
            super::receive_range_data_request(&mut channel.server.recv),
        )
        .await
        .unwrap();
        let received: super::range::RequestRange = bincode::deserialize(&data).unwrap();
        assert_eq!(received.start, 1000);
        assert_eq!(received.end, 100);
        assert!(
            received.start > received.end,
            "Inverted range should preserve start > end"
        );
    }

    /// Tests empty sensor list in raw data requests.
    #[tokio::test]
    async fn test_empty_raw_data_input() {
        use super::range::{MessageCode, RequestRawData};

        let mut channel = channel().await;

        // Empty input list
        let empty_request = RequestRawData {
            kind: "conn".to_string(),
            input: vec![],
        };
        wait(
            "super::send_range_data_request",
            super::send_range_data_request(
                &mut channel.client.send,
                MessageCode::RawData,
                empty_request.clone(),
            ),
        )
        .await
        .unwrap();
        let (code, data) = wait(
            "super::receive_range_data_request",
            super::receive_range_data_request(&mut channel.server.recv),
        )
        .await
        .unwrap();
        assert_eq!(code, MessageCode::RawData);
        let received: RequestRawData = bincode::deserialize(&data).unwrap();
        assert_eq!(
            received.input,
            [] as [(std::string::String, std::vec::Vec<i64>); 0]
        );
    }

    /// Tests raw data request with empty timestamp vectors.
    #[tokio::test]
    async fn test_raw_data_empty_timestamps() {
        use super::range::{MessageCode, RequestRawData};

        let mut channel = channel().await;

        // Sensor with empty timestamp list
        let request = RequestRawData {
            kind: "dns".to_string(),
            input: vec![
                ("sensor1".to_string(), vec![]),
                ("sensor2".to_string(), vec![1, 2, 3]),
            ],
        };
        wait(
            "super::send_range_data_request",
            super::send_range_data_request(&mut channel.client.send, MessageCode::RawData, request),
        )
        .await
        .unwrap();
        let (code, data) = wait(
            "super::receive_range_data_request",
            super::receive_range_data_request(&mut channel.server.recv),
        )
        .await
        .unwrap();
        assert_eq!(code, MessageCode::RawData);
        let received: RequestRawData = bincode::deserialize(&data).unwrap();
        assert_eq!(received.input.len(), 2);
        assert_eq!(received.input[0].1, [] as [i64; 0]);
        assert_eq!(received.input[1].1.len(), 3);
    }

    /// Tests `send_range_data` with `None` data, which should send a
    /// `response_done()` signal.
    #[tokio::test]
    async fn test_send_range_data_none_response_done() {
        use super::range::ResponseRangeData;

        let mut channel = channel().await;

        // Send None, which triggers the response_done() path
        wait(
            "super::send_range_data",
            super::send_range_data::<Conn>(&mut channel.server.send, None),
        )
        .await
        .unwrap();

        // Receive and verify it matches the response_done() format
        let received = wait(
            "super::receive_range_data",
            super::receive_range_data::<Option<(i64, String, Vec<u8>)>>(&mut channel.client.recv),
        )
        .await
        .unwrap();

        // response_done() serializes None, so received should be None
        assert!(
            received.is_none(),
            "Expected None for response_done signal, got {received:?}"
        );

        // Also verify that the raw bytes match the response_done() output
        wait(
            "super::send_range_data",
            super::send_range_data::<Conn>(&mut channel.server.send, None),
        )
        .await
        .unwrap();

        let mut raw_buf = Vec::new();
        wait(
            "frame::recv_raw",
            frame::recv_raw(&mut channel.client.recv, &mut raw_buf),
        )
        .await
        .unwrap();

        let expected_done = Conn::response_done().unwrap();
        assert_eq!(
            raw_buf, expected_done,
            "Raw bytes should match response_done() output"
        );
    }

    /// Tests `send_range_data` with `Some` data and validates raw bytes.
    #[tokio::test]
    async fn test_send_range_data_some_raw_bytes() {
        use super::range::ResponseRangeData;

        let mut channel = channel().await;

        let conn = sample_conn();
        wait(
            "super::send_range_data",
            super::send_range_data(
                &mut channel.server.send,
                Some((conn.clone(), 33333, "world")),
            ),
        )
        .await
        .unwrap();

        let mut raw_buf = Vec::new();
        wait(
            "frame::recv_raw",
            frame::recv_raw(&mut channel.client.recv, &mut raw_buf),
        )
        .await
        .unwrap();

        let expected = conn.response_data(33333, "world").unwrap();
        assert_eq!(
            raw_buf, expected,
            "Raw bytes should match response_data() output"
        );
    }

    /// Tests sending and receiving empty raw events list.
    #[tokio::test]
    async fn test_send_recv_empty_raw_events() {
        let mut channel = channel().await;

        let empty_events: Vec<(i64, String, Vec<u8>)> = vec![];
        wait(
            "super::send_raw_events",
            super::send_raw_events(&mut channel.server.send, empty_events),
        )
        .await
        .unwrap();

        let received = wait(
            "super::receive_raw_events",
            super::receive_raw_events(&mut channel.client.recv),
        )
        .await
        .unwrap();
        assert_eq!(
            received,
            [] as [(i64, std::string::String, std::vec::Vec<u8>); 0]
        );
    }

    /// Tests `recv_ack_response` with malformed response.
    #[tokio::test]
    async fn test_recv_ack_response_malformed() {
        let mut channel = channel().await;

        // Send malformed data that cannot be deserialized as Result<(), &str>
        wait(
            "frame::send_raw",
            frame::send_raw(&mut channel.server.send, b"not valid bincode"),
        )
        .await
        .unwrap();

        let res = wait(
            "recv_ack_response",
            recv_ack_response(&mut channel.client.recv),
        )
        .await;
        assert!(
            matches!(res, Err(PublishError::SerialDeserialFailure(_))),
            "Expected SerialDeserialFailure for malformed ack, got {res:?}"
        );
    }

    /// Tests all `PublishError` variants display correctly.
    #[test]
    fn test_all_publish_error_display() {
        assert_eq!(
            PublishError::ConnectionClosed.to_string(),
            "Connection closed by peer"
        );
        assert_eq!(
            PublishError::MessageTooLarge.to_string(),
            "Message is too large, so type casting failed"
        );
        assert_eq!(
            PublishError::InvalidMessageType.to_string(),
            "Invalid message type"
        );
        assert_eq!(
            PublishError::InvalidMessageData.to_string(),
            "Invalid message data"
        );
        assert_eq!(
            PublishError::PcapRequestFail("test error".to_string()).to_string(),
            "Pcap request failed, because test error"
        );
    }

    /// Tests `RecvError::DeserializationFailure` conversion for `PublishError`.
    #[test]
    fn test_publish_error_from_recv_error_deserialization_failure() {
        let bincode_err = bincode::deserialize::<String>(&[0xFF, 0xFF]).unwrap_err();
        let recv_err = frame::RecvError::DeserializationFailure(bincode_err);
        let publish_err: PublishError = recv_err.into();
        assert!(
            matches!(publish_err, PublishError::SerialDeserialFailure(_)),
            "Expected SerialDeserialFailure, got {publish_err:?}"
        );
    }

    /// Tests `RecvError::MessageTooLarge` conversion for `PublishError`.
    #[test]
    fn test_publish_error_from_recv_error_message_too_large() {
        let too_large_err = frame::RecvError::MessageTooLarge;
        let publish_err: PublishError = too_large_err.into();
        assert!(
            matches!(publish_err, PublishError::MessageTooLarge),
            "Expected MessageTooLarge, got {publish_err:?}"
        );
    }

    /// Tests `RecvError::ReadError(FinishedEarly)` conversion for `PublishError`.
    #[test]
    fn test_publish_error_from_recv_error_finished_early() {
        let finished_early_err = quinn::ReadExactError::FinishedEarly(0);
        let recv_err = frame::RecvError::ReadError(finished_early_err);
        let publish_err: PublishError = recv_err.into();
        assert!(
            matches!(publish_err, PublishError::ConnectionClosed),
            "Expected ConnectionClosed for FinishedEarly, got {publish_err:?}"
        );
    }

    /// Tests `RecvError::ReadError(ReadError)` conversion for `PublishError`.
    #[test]
    fn test_publish_error_from_recv_error_read_error() {
        let read_err = quinn::ReadError::ClosedStream;
        let read_exact_err = quinn::ReadExactError::ReadError(read_err);
        let recv_err = frame::RecvError::ReadError(read_exact_err);
        let publish_err: PublishError = recv_err.into();
        assert!(
            matches!(publish_err, PublishError::ReadError(_)),
            "Expected ReadError, got {publish_err:?}"
        );
    }

    /// Tests `SendError::SerializationFailure` conversion for `PublishError`.
    #[test]
    fn test_publish_error_from_send_error_serialization_failure() {
        let ser_err = bincode::serialize(&BadSerialize).unwrap_err();
        let send_err = frame::SendError::SerializationFailure(ser_err);
        let publish_err: PublishError = send_err.into();
        assert!(
            matches!(publish_err, PublishError::SerialDeserialFailure(_)),
            "Expected SerialDeserialFailure, got {publish_err:?}"
        );
    }

    /// Tests `SendError::MessageTooLarge` conversion for `PublishError`.
    #[test]
    fn test_publish_error_from_send_error_message_too_large() {
        use std::num::TryFromIntError;

        // Use i8::try_from to reliably produce TryFromIntError.
        let try_from_err: TryFromIntError = i8::try_from(1000_i32).unwrap_err();
        let too_large_err = frame::SendError::MessageTooLarge(try_from_err);
        let publish_err: PublishError = too_large_err.into();
        assert!(
            matches!(publish_err, PublishError::MessageTooLarge),
            "Expected MessageTooLarge, got {publish_err:?}"
        );
    }

    /// Tests `SendError::WriteError` conversion for `PublishError`.
    #[test]
    fn test_publish_error_from_send_error_write_error() {
        let write_err = quinn::WriteError::ClosedStream;
        let send_err = frame::SendError::WriteError(write_err);
        let publish_err: PublishError = send_err.into();
        assert!(
            matches!(publish_err, PublishError::WriteError(_)),
            "Expected WriteError, got {publish_err:?}"
        );
    }

    /// Tests `PcapFilter` serialization and deserialization.
    #[test]
    fn test_pcap_filter_serde() {
        let filter = sample_pcap_filter();

        let serialized = bincode::serialize(&filter).unwrap();
        let deserialized: super::PcapFilter = bincode::deserialize(&serialized).unwrap();

        assert_eq!(deserialized.start_time, filter.start_time);
        assert_eq!(deserialized.end_time, filter.end_time);
        assert_eq!(deserialized.sensor, filter.sensor);
        assert_eq!(deserialized.src_addr, filter.src_addr);
        assert_eq!(deserialized.src_port, filter.src_port);
        assert_eq!(deserialized.dst_addr, filter.dst_addr);
        assert_eq!(deserialized.dst_port, filter.dst_port);
        assert_eq!(deserialized.proto, filter.proto);
    }

    /// Tests `PcapFilter` with IPv6 addresses.
    #[test]
    fn test_pcap_filter_ipv6() {
        let filter = super::PcapFilter {
            start_time: 1000,
            sensor: "ipv6-sensor".to_string(),
            src_addr: "2001:db8::1".parse().unwrap(),
            src_port: 443,
            dst_addr: "2001:db8::2".parse().unwrap(),
            dst_port: 8443,
            proto: 6,
            end_time: 2000,
            origin: Some(CaptureOrigin::default()),
        };

        let serialized = bincode::serialize(&filter).unwrap();
        let deserialized: super::PcapFilter = bincode::deserialize(&serialized).unwrap();

        assert_eq!(deserialized.src_addr, filter.src_addr);
        assert_eq!(deserialized.dst_addr, filter.dst_addr);
    }

    /// Tests that `origin` is the last field of `PcapFilter` and survives a
    /// round trip whether it is absent, empty or filled.
    #[test]
    fn test_pcap_filter_origin() {
        let filled = CaptureOrigin {
            input_port: "0000:3b:00.0".to_string(),
            channel_vlan: Some(100),
            vlan: Some(20),
        };
        for origin in [None, Some(CaptureOrigin::default()), Some(filled)] {
            let filter = super::PcapFilter {
                origin,
                ..sample_pcap_filter()
            };

            let serialized = bincode::serialize(&filter).unwrap();
            let deserialized: super::PcapFilter = bincode::deserialize(&serialized).unwrap();
            assert_eq!(deserialized, filter);
            // A tuple independently pins the serialized field order.
            let fields = (
                filter.start_time,
                &filter.sensor,
                filter.src_addr,
                filter.src_port,
                filter.dst_addr,
                filter.dst_port,
                filter.proto,
                filter.end_time,
                &filter.origin,
            );
            assert_eq!(serialized, bincode::serialize(&fields).unwrap());
        }
    }

    /// Tests that `SensorPcapRequest` survives a round trip for every flag
    /// value, and that a bare `PcapFilter` is not taken for one.
    #[test]
    fn test_sensor_pcap_request_serde() {
        for request in all_sensor_pcap_requests() {
            let serialized = bincode::serialize(&request).unwrap();
            let deserialized: super::SensorPcapRequest = bincode::deserialize(&serialized).unwrap();
            assert_eq!(deserialized, request);
            // A tuple independently pins the serialized field order.
            let fields = (&request.filter, request.on_behalf, request.compare_vlans);
            assert_eq!(serialized, bincode::serialize(&fields).unwrap());

            let bare = bincode::serialize(&request.filter).unwrap();
            assert!(bincode::deserialize::<super::SensorPcapRequest>(&bare).is_err());
        }
    }

    /// Tests `PcapFilter` equality and hashing.
    #[test]
    fn test_pcap_filter_eq_hash() {
        use std::collections::HashSet;

        let filter1 = sample_pcap_filter();
        let filter2 = sample_pcap_filter();
        let filter3 = super::PcapFilter {
            start_time: 99999,
            ..sample_pcap_filter()
        };

        assert_eq!(filter1, filter2);
        assert_ne!(filter1, filter3);

        let mut set = HashSet::new();
        set.insert(filter1);
        assert!(set.contains(&filter2));
        assert!(!set.contains(&filter3));
    }
}

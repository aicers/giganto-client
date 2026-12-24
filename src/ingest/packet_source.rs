//! The announcement by which a sensor tells Giganto which sensors store its
//! packets.
//!
//! A sensor sends it on its ingest connection, after the handshake, with
//! [`send_packet_source_announcement`]. It travels on a bidirectional stream
//! of its own:
//!
//! 1. the sensor writes [`PACKET_SOURCE_ANNOUNCEMENT_CODE`] as 4 little-endian
//!    bytes, where every other stream of the connection carries its record type
//!    ([`RawEventKind`](crate::RawEventKind));
//! 2. the sensor writes one frame with a [`PacketSourceAnnouncement`];
//! 3. Giganto answers on the same stream with `Ok`, or with an error and its
//!    text.
//!
//! Giganto reads the first 4 bytes with
//! [`receive_record_header`](super::receive_record_header), as for every other
//! stream, and calls [`receive_packet_source_announcement`] when they are the
//! code. It answers with [`send_ok`](crate::publish::send_ok) and
//! [`send_err`](crate::publish::send_err).
//!
//! This crate carries the announcement and does not enforce its rules. It does
//! not check the sensor names or limit how long a caller waits.

use quinn::{Connection, RecvStream};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::frame::{self, RecvError, SendError};

/// The code that opens the stream of a [`PacketSourceAnnouncement`], written as
/// 4 little-endian bytes.
///
/// It takes the place of the record type that opens every other stream of an
/// ingest connection. It is not a [`RawEventKind`](crate::RawEventKind) and
/// must never become one, so that Giganto can tell the two apart from the first
/// 4 bytes.
pub const PACKET_SOURCE_ANNOUNCEMENT_CODE: u32 = u32::MAX;

/// The sensors that store the packets of the announcing sensor.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum PacketSources {
    /// The announcing sensor itself stores its packets.
    ///
    /// This is a separate value because a sensor does not know its own name.
    Itself,
    /// The groups of sensors that store the packets. Each group is a list of
    /// sensor names, which are the names under which Giganto knows the sensors,
    /// as in [`PcapFilter::sensor`](crate::publish::PcapFilter::sensor).
    ///
    /// The sensors of one group share the traffic among them, so all of them
    /// are needed. Different groups store the same traffic, so one group is
    /// enough.
    ///
    /// An empty list of groups means that no sensor stores the packets. It does
    /// not mean [`PacketSources::Itself`].
    Groups(Vec<Vec<String>>),
}

/// What a sensor announces to Giganto about the storage of its packets.
///
/// An announcement replaces the previous one of that sensor as a whole.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct PacketSourceAnnouncement {
    /// The sensors that store the packets of the announcing sensor.
    pub sources: PacketSources,
    /// The input ports on which the announcing sensor makes a separate session
    /// per VLAN, named as in
    /// [`CaptureOrigin::input_port`](super::network::CaptureOrigin::input_port).
    /// Empty when there is no such port.
    pub vlan_split_ports: Vec<String>,
}

/// The error type for a failure to announce packet sources.
#[derive(Debug, Error)]
pub enum AnnouncementError {
    /// The connection was lost before the stream was opened.
    #[error("Connection lost")]
    ConnectionLost(#[from] quinn::ConnectionError),
    /// The announcement could not be serialized or written.
    #[error("Cannot send the packet source announcement")]
    Send(#[from] SendError),
    /// The sending side of the stream was already closed.
    #[error("Cannot finish the packet source announcement")]
    CloseStream(#[from] quinn::ClosedStream),
    /// The answer could not be read or deserialized, so it is unknown whether
    /// Giganto accepted the announcement.
    #[error("Cannot receive the answer to the packet source announcement")]
    ReceiveAnswer(#[from] RecvError),
    /// Giganto answered with an error, whose text this holds.
    #[error("Packet source announcement refused, because {0}")]
    Refused(String),
}

/// Sends a packet source announcement to Giganto and waits for the answer.
///
/// The sensor calls it on its ingest connection, after the handshake. The
/// function opens a bidirectional stream, writes
/// [`PACKET_SOURCE_ANNOUNCEMENT_CODE`] and one frame with the announcement, and
/// returns `Ok` only after Giganto has answered `Ok`, which it does once it has
/// stored the content. The announcement then replaces the previous one of this
/// sensor as a whole.
///
/// The wait for the answer has no time limit; the caller sets one if it needs
/// it.
///
/// # Errors
///
/// * `AnnouncementError::ConnectionLost`: if the stream could not be opened
/// * `AnnouncementError::Send`: if the announcement could not be serialized, is
///   too large or could not be written
/// * `AnnouncementError::CloseStream`: if the sending side of the stream was
///   already closed
/// * `AnnouncementError::ReceiveAnswer`: if the stream or the connection ended
///   before the answer, or the answer could not be read or deserialized
/// * `AnnouncementError::Refused`: if Giganto answered with an error
pub async fn send_packet_source_announcement(
    conn: &Connection,
    announcement: &PacketSourceAnnouncement,
) -> Result<(), AnnouncementError> {
    let mut buf = Vec::new();
    frame::prepare_frame(&mut buf, announcement)?;

    let (mut send, mut recv) = conn.open_bi().await?;
    frame::send_bytes(&mut send, &PACKET_SOURCE_ANNOUNCEMENT_CODE.to_le_bytes()).await?;
    frame::send_bytes(&mut send, &buf).await?;
    send.finish()?;

    frame::recv::<Result<(), String>>(&mut recv, &mut buf)
        .await?
        .map_err(AnnouncementError::Refused)
}

/// Receives the content of a packet source announcement.
///
/// Giganto calls it after it has read the first 4 bytes of the stream with
/// [`receive_record_header`](super::receive_record_header) and found
/// [`PACKET_SOURCE_ANNOUNCEMENT_CODE`] in them. This function reads only the
/// frame that follows.
///
/// It does not answer the sensor. The caller answers on the same stream, with
/// [`send_ok`](crate::publish::send_ok) and the body `()` after it has stored
/// the content, or with [`send_err`](crate::publish::send_err) when it refuses
/// the announcement or this function fails. The content replaces the previous
/// announcement of that sensor as a whole.
///
/// # Errors
///
/// * `RecvError::DeserializationFailure`: if the announcement could not be
///   deserialized
/// * `RecvError::ReadError`: if the announcement could not be read
/// * `RecvError::MessageTooLarge`: if the announcement exceeds the maximum size
pub async fn receive_packet_source_announcement(
    recv: &mut RecvStream,
) -> Result<PacketSourceAnnouncement, RecvError> {
    let mut buf = Vec::new();
    frame::recv(recv, &mut buf).await
}

#[cfg(test)]
mod tests {
    use std::pin::pin;

    use quinn::{ReadError, ReadExactError, SendStream};

    use super::*;
    use crate::{
        RawEventKind,
        ingest::{receive_event, receive_record_header, send_event, send_record_header},
        publish::{send_err, send_ok},
        test::{channel, wait},
    };

    fn sample_announcement() -> PacketSourceAnnouncement {
        PacketSourceAnnouncement {
            sources: PacketSources::Groups(vec![
                vec!["sensor1".to_string(), "sensor2".to_string()],
                vec!["sensor3".to_string()],
            ]),
            vlan_split_ports: vec!["0000:3b:00.0".to_string(), "0000:3b:00.1".to_string()],
        }
    }

    /// Accepts the next stream and reads its first 4 bytes.
    async fn accept_stream(conn: &Connection) -> (u32, SendStream, RecvStream) {
        let (send, mut recv) = wait("accepting a stream", conn.accept_bi()).await.unwrap();
        let mut code = [0; 4];
        wait(
            "receiving the first 4 bytes",
            receive_record_header(&mut recv, &mut code),
        )
        .await
        .unwrap();
        (u32::from_le_bytes(code), send, recv)
    }

    #[test]
    fn announcement_code_is_not_a_record_kind() {
        assert_eq!(PACKET_SOURCE_ANNOUNCEMENT_CODE, 0xffff_ffff);
        assert!(RawEventKind::try_from(PACKET_SOURCE_ANNOUNCEMENT_CODE).is_err());
    }

    #[test]
    fn announcement_bincode_roundtrip() {
        let group = |names: &[&str]| names.iter().map(ToString::to_string).collect::<Vec<_>>();
        let all_sources = [
            PacketSources::Itself,
            PacketSources::Groups(vec![]),
            PacketSources::Groups(vec![group(&["sensor1", "sensor2"])]),
            PacketSources::Groups(vec![group(&["sensor1", "sensor2"]), group(&["sensor3"])]),
        ];
        for sources in all_sources {
            for ports in [group(&[]), group(&["0000:3b:00.0", "0000:3b:00.1"])] {
                let announcement = PacketSourceAnnouncement {
                    sources: sources.clone(),
                    vlan_split_ports: ports,
                };
                let encoded = bincode::serialize(&announcement).unwrap();
                let decoded: PacketSourceAnnouncement = bincode::deserialize(&encoded).unwrap();
                assert_eq!(decoded, announcement);
            }
        }
    }

    #[test]
    fn itself_and_no_group_are_distinct() {
        let itself = bincode::serialize(&PacketSources::Itself).unwrap();
        let no_group = bincode::serialize(&PacketSources::Groups(vec![])).unwrap();
        assert_ne!(itself, no_group);
        assert_eq!(
            bincode::deserialize::<PacketSources>(&itself).unwrap(),
            PacketSources::Itself
        );
        assert_eq!(
            bincode::deserialize::<PacketSources>(&no_group).unwrap(),
            PacketSources::Groups(vec![])
        );
    }

    #[tokio::test]
    async fn accepted_only_after_the_answer() {
        let channel = channel().await;
        let announcement = sample_announcement();
        let mut sending = pin!(send_packet_source_announcement(
            &channel.client.conn,
            &announcement
        ));

        let receiving = async {
            let (code, send, mut recv) = accept_stream(&channel.server.conn).await;
            assert_eq!(code, PACKET_SOURCE_ANNOUNCEMENT_CODE);
            let received = wait(
                "receiving the announcement",
                receive_packet_source_announcement(&mut recv),
            )
            .await
            .unwrap();
            // The stream holds nothing after the frame.
            let rest = wait("end of the announcement", recv.read_to_end(1))
                .await
                .unwrap();
            assert_eq!(rest, [] as [u8; 0]);
            (received, send)
        };
        let (received, mut send) = tokio::select! {
            res = &mut sending => panic!("the sender returned before the answer: {res:?}"),
            received = receiving => received,
        };
        assert_eq!(received, announcement);
        assert!(futures::poll!(&mut sending).is_pending());

        wait("answering", send_ok(&mut send, &mut Vec::new(), ()))
            .await
            .unwrap();
        wait("receiving the answer", sending).await.unwrap();
    }

    #[tokio::test]
    async fn refusal_reaches_the_sender_with_its_text() {
        let channel = channel().await;
        let announcement = sample_announcement();
        let answering = async {
            let (_, mut send, mut recv) = accept_stream(&channel.server.conn).await;
            wait(
                "receiving the announcement",
                receive_packet_source_announcement(&mut recv),
            )
            .await
            .unwrap();
            wait(
                "answering",
                send_err(&mut send, &mut Vec::new(), "the disk is full"),
            )
            .await
            .unwrap();
        };
        let (res, ()) = tokio::join!(
            wait(
                "announcing",
                send_packet_source_announcement(&channel.client.conn, &announcement),
            ),
            answering,
        );

        let err = res.unwrap_err();
        assert!(matches!(&err, AnnouncementError::Refused(text) if text == "the disk is full"));
        assert_eq!(
            err.to_string(),
            "Packet source announcement refused, because the disk is full"
        );
    }

    #[tokio::test]
    async fn undecodable_body_is_an_error_the_caller_can_answer() {
        let channel = channel().await;
        let (mut client_send, mut client_recv) =
            wait("opening a stream", channel.client.conn.open_bi())
                .await
                .unwrap();
        wait(
            "sending the code",
            frame::send_bytes(
                &mut client_send,
                &PACKET_SOURCE_ANNOUNCEMENT_CODE.to_le_bytes(),
            ),
        )
        .await
        .unwrap();
        // No variant of `PacketSources` has this index.
        wait(
            "sending an undecodable body",
            frame::send_raw(&mut client_send, &[0xff; 4]),
        )
        .await
        .unwrap();

        let (code, mut send, mut recv) = accept_stream(&channel.server.conn).await;
        assert_eq!(code, PACKET_SOURCE_ANNOUNCEMENT_CODE);
        let err = wait(
            "receiving the announcement",
            receive_packet_source_announcement(&mut recv),
        )
        .await
        .unwrap_err();
        assert!(matches!(err, RecvError::DeserializationFailure(_)));

        // The stream is still usable for the answer, and nothing precedes it.
        let mut buf = Vec::new();
        wait("answering", send_err(&mut send, &mut buf, &err))
            .await
            .unwrap();
        let answer = wait(
            "receiving the answer",
            frame::recv::<Result<(), String>>(&mut client_recv, &mut buf),
        )
        .await
        .unwrap();
        assert_eq!(answer, Err(err.to_string()));
    }

    #[tokio::test]
    async fn undecodable_answer_is_not_a_refusal() {
        let channel = channel().await;
        let announcement = sample_announcement();
        let answering = async {
            let (_, mut send, recv) = accept_stream(&channel.server.conn).await;
            wait("answering", frame::send_raw(&mut send, &[0xff; 4]))
                .await
                .unwrap();
            (send, recv)
        };
        let (res, _streams) = tokio::join!(
            wait(
                "announcing",
                send_packet_source_announcement(&channel.client.conn, &announcement),
            ),
            answering,
        );
        assert!(matches!(
            res,
            Err(AnnouncementError::ReceiveAnswer(
                RecvError::DeserializationFailure(_)
            ))
        ));
    }

    #[tokio::test]
    async fn connection_closed_before_the_answer() {
        let channel = channel().await;
        let announcement = sample_announcement();
        let closing = async {
            let (_, _send, mut recv) = accept_stream(&channel.server.conn).await;
            wait(
                "receiving the announcement",
                receive_packet_source_announcement(&mut recv),
            )
            .await
            .unwrap();
            channel.server.conn.close(0_u32.into(), b"no answer");
        };
        let (res, ()) = tokio::join!(
            wait(
                "announcing",
                send_packet_source_announcement(&channel.client.conn, &announcement),
            ),
            closing,
        );
        assert!(
            matches!(
                res,
                Err(AnnouncementError::ReceiveAnswer(RecvError::ReadError(
                    ReadExactError::ReadError(ReadError::ConnectionLost(_))
                )))
            ),
            "{res:?}"
        );

        // The connection is gone, so another announcement cannot even start.
        let res = wait(
            "announcing on a closed connection",
            send_packet_source_announcement(&channel.client.conn, &announcement),
        )
        .await;
        assert!(matches!(res, Err(AnnouncementError::ConnectionLost(_))));
    }

    #[tokio::test]
    async fn stream_finished_before_the_answer() {
        let channel = channel().await;
        let announcement = sample_announcement();
        let finishing = async {
            let (_, mut send, mut recv) = accept_stream(&channel.server.conn).await;
            wait(
                "receiving the announcement",
                receive_packet_source_announcement(&mut recv),
            )
            .await
            .unwrap();
            send.finish().unwrap();
        };
        let (res, ()) = tokio::join!(
            wait(
                "announcing",
                send_packet_source_announcement(&channel.client.conn, &announcement),
            ),
            finishing,
        );
        assert!(
            matches!(
                res,
                Err(AnnouncementError::ReceiveAnswer(RecvError::ReadError(
                    ReadExactError::FinishedEarly(0)
                )))
            ),
            "{res:?}"
        );
    }

    #[tokio::test]
    async fn announcement_and_records_share_a_connection() {
        let channel = channel().await;
        let announcement = sample_announcement();

        let sensor = async {
            let (mut send, _recv) = wait("opening a stream", channel.client.conn.open_bi())
                .await
                .unwrap();
            wait(
                "sending the record type",
                send_record_header(&mut send, RawEventKind::Log),
            )
            .await
            .unwrap();
            wait("sending a record", send_event(&mut send, 7, "record"))
                .await
                .unwrap();
            wait(
                "announcing",
                send_packet_source_announcement(&channel.client.conn, &announcement),
            )
            .await
            .unwrap();
        };
        let giganto = async {
            let mut record = None;
            let mut announced = None;
            for _ in 0..2 {
                let (code, mut send, mut recv) = accept_stream(&channel.server.conn).await;
                if code == PACKET_SOURCE_ANNOUNCEMENT_CODE {
                    announced = Some(
                        wait(
                            "receiving the announcement",
                            receive_packet_source_announcement(&mut recv),
                        )
                        .await
                        .unwrap(),
                    );
                    wait("answering", send_ok(&mut send, &mut Vec::new(), ()))
                        .await
                        .unwrap();
                } else {
                    assert_eq!(RawEventKind::try_from(code).unwrap(), RawEventKind::Log);
                    record = Some(
                        wait("receiving a record", receive_event(&mut recv))
                            .await
                            .unwrap(),
                    );
                }
            }
            (record.unwrap(), announced.unwrap())
        };
        let ((), ((body, timestamp), announced)) = tokio::join!(sensor, giganto);
        assert_eq!(timestamp, 7);
        assert_eq!(body, bincode::serialize("record").unwrap());
        assert_eq!(announced, announcement);
    }
}

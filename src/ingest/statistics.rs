use std::fmt::{Display, Formatter};

use serde::{Deserialize, Serialize};

use super::{RawEventKind, display_json_list};

/// The traffic one core processed during a collection period.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Statistics {
    pub core: u32,
    /// The length of the collection period in seconds: the time since the
    /// sensor's previous record for the core, or since its start.
    ///
    /// `0` when the length does not fit in 16 bits.
    pub period: u16,
    /// Protocol, packet count and packet size of each kind.
    ///
    /// This is always the total for the core, whether or not `channels` is
    /// filled.
    pub stats: Vec<(RawEventKind, u64, u64)>,
    /// A breakdown of the total in `stats` by capture channel, not an addition
    /// to it.
    ///
    /// There is one entry per (`input_port`, `channel_vlan`). An empty list
    /// means the total was not divided by channel; an untagged channel is an
    /// entry whose `channel_vlan` is `None`, not an empty list.
    pub channels: Vec<ChannelStatistics>,
}

/// The part of a core's traffic that arrived on one capture channel.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ChannelStatistics {
    /// The device name of the sensor's input port.
    pub input_port: String,
    /// The VLAN ID of the channel tag, or `None` for an untagged channel.
    ///
    /// 4095, a reserved ID, marks the entry that collects, for one input port,
    /// the channels beyond the producer's limit on entries. This crate enforces
    /// no limit.
    pub channel_vlan: Option<u16>,
    /// The counts of the channel, one item per kind.
    pub counts: Vec<ChannelCount>,
}

/// The traffic of one kind on a capture channel.
///
/// An item whose `kind` is `Statistics` counts all packets received on the
/// channel, and its `events` is 0.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ChannelCount {
    /// The kind of the records counted.
    pub kind: RawEventKind,
    /// The number of records.
    pub events: u64,
    /// The number of packets.
    pub packets: u64,
    /// The number of frame bytes.
    pub bytes: u64,
}

impl Display for Statistics {
    fn fmt(&self, f: &mut Formatter) -> std::fmt::Result {
        let stats = self
            .stats
            .iter()
            .map(|(rt, cnt, size)| format!("{rt:?}/{size}/{cnt}"))
            .collect::<Vec<_>>();
        write!(
            f,
            "{}\t{}\t{}\t{}",
            self.core,
            self.period,
            stats.join(","),
            display_json_list(&self.channels)?,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ingest::RawEventKind;

    fn statistics(channels: Vec<ChannelStatistics>) -> Statistics {
        Statistics {
            core: 1,
            period: 60,
            stats: vec![
                (RawEventKind::Dns, 100, 1024),
                (RawEventKind::Http, 200, 2048),
            ],
            channels,
        }
    }

    fn channels() -> Vec<ChannelStatistics> {
        vec![
            ChannelStatistics {
                input_port: "0000:3b:00.0".to_string(),
                channel_vlan: Some(100),
                counts: vec![
                    ChannelCount {
                        kind: RawEventKind::Statistics,
                        events: 0,
                        packets: 250,
                        bytes: 2560,
                    },
                    ChannelCount {
                        kind: RawEventKind::Dns,
                        events: 7,
                        packets: 100,
                        bytes: 1024,
                    },
                    ChannelCount {
                        kind: RawEventKind::MalformedDns,
                        events: 1,
                        packets: 2,
                        bytes: u64::MAX,
                    },
                ],
            },
            ChannelStatistics {
                input_port: "0000:3b:00.0".to_string(),
                channel_vlan: None,
                counts: vec![ChannelCount {
                    kind: RawEventKind::Http,
                    events: 3,
                    packets: 200,
                    bytes: 2048,
                }],
            },
        ]
    }

    #[test]
    fn test_statistics_display_without_channels() {
        assert_eq!(
            statistics(vec![]).to_string(),
            "1\t60\tDns/1024/100,Http/2048/200\t-"
        );
    }

    #[test]
    fn test_statistics_display_with_channels() {
        assert_eq!(
            statistics(channels()).to_string(),
            concat!(
                "1\t60\tDns/1024/100,Http/2048/200\t",
                r#"[{"input_port":"0000:3b:00.0","channel_vlan":100,"counts":["#,
                r#"{"kind":"Statistics","events":0,"packets":250,"bytes":2560},"#,
                r#"{"kind":"Dns","events":7,"packets":100,"bytes":1024},"#,
                r#"{"kind":"MalformedDns","events":1,"packets":2,"bytes":18446744073709551615}]},"#,
                r#"{"input_port":"0000:3b:00.0","channel_vlan":null,"counts":["#,
                r#"{"kind":"Http","events":3,"packets":200,"bytes":2048}]}]"#,
            )
        );
    }

    #[test]
    fn test_statistics_bincode_round_trip_and_field_order() {
        for channels in [vec![], channels()] {
            let stats = statistics(channels);
            let bytes = bincode::serialize(&stats).unwrap();
            assert_eq!(bincode::deserialize::<Statistics>(&bytes).unwrap(), stats);

            // Tuples independently pin the serialized field order.
            let channels: Vec<_> = stats
                .channels
                .iter()
                .map(|channel| {
                    let counts: Vec<_> = channel
                        .counts
                        .iter()
                        .map(|count| (count.kind, count.events, count.packets, count.bytes))
                        .collect();
                    (&channel.input_port, channel.channel_vlan, counts)
                })
                .collect();
            let fields = (stats.core, stats.period, &stats.stats, channels);
            assert_eq!(bytes, bincode::serialize(&fields).unwrap());
        }
    }
}

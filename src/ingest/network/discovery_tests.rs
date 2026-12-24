use serde::de::DeserializeOwned;

use super::*;

const TIME: i64 = 1_000_000_001;
const ORIGIN_COLUMNS: [&str; 3] = ["0000:3b:00.0", "100", "20"];
const MAC: [u8; 6] = [0, 10, 188, 222, 240, 18];

fn json<T: Serialize>(value: &T) -> String {
    serde_json::to_string(value).unwrap()
}

fn assert_record<T>(record: &T, expected: &[String]) -> Vec<String>
where
    T: Serialize + DeserializeOwned + Eq + std::fmt::Debug + Display + ResponseRangeData,
{
    let bytes = bincode::serialize(record).unwrap();
    assert_eq!(&bincode::deserialize::<T>(&bytes).unwrap(), record);
    let display = record.to_string();
    let columns: Vec<_> = display.split('\t').map(str::to_owned).collect();
    assert_eq!(columns, expected);
    assert!(!display.contains(['\r', '\n']));

    let response = record.response_data(2_000_000_002, "sensor").unwrap();
    let envelope: Option<(i64, String, Vec<u8>)> = bincode::deserialize(&response).unwrap();
    let (timestamp, sensor, row) = envelope.unwrap();
    assert_eq!(timestamp, 2_000_000_002);
    assert_eq!(sensor, "sensor");
    let row = String::from_utf8(row).unwrap();
    assert_eq!(row.split('\t').count(), expected.len() + 2);
    assert_eq!(
        row,
        format!("1970-01-01T00:00:02.000000002+00:00\tsensor\t{display}")
    );
    columns
}

fn assert_json<T>(column: &str, expected: &T)
where
    T: DeserializeOwned + Eq + std::fmt::Debug,
{
    assert_eq!(&serde_json::from_str::<T>(column).unwrap(), expected);
}

fn origin(populated: bool) -> CaptureOrigin {
    if populated {
        CaptureOrigin {
            input_port: "0000:3b:00.0".into(),
            channel_vlan: Some(100),
            vlan: Some(20),
        }
    } else {
        CaptureOrigin::default()
    }
}

fn origin_columns(populated: bool) -> [String; 3] {
    if populated { ORIGIN_COLUMNS } else { ["-"; 3] }.map(str::to_owned)
}

fn common_columns(mac: bool) -> Vec<String> {
    [
        "192.0.2.1",
        "1234",
        "ff02::fb",
        "5353",
        "1970-01-01T00:00:01.000000001+00:00",
        if mac { "00:0a:bc:de:f0:12" } else { "-" },
    ]
    .map(str::to_owned)
    .to_vec()
}

// Independent tuples pin field order, which a same-type round trip cannot check.
macro_rules! assert_wire_fields {
    ($record:expr, $($field:ident),+ $(,)?) => {
        assert_eq!(
            bincode::serialize(&$record).unwrap(),
            bincode::serialize(&($(&$record.$field,)+)).unwrap(),
        );
    };
}

#[test]
fn tcp_syn_contract() {
    for populated in [true, false] {
        let record = TcpSyn {
            orig_addr: "192.0.2.1".parse().unwrap(),
            orig_port: 1234,
            resp_addr: "ff02::fb".parse().unwrap(),
            resp_port: 5353,
            start_time: TIME,
            eth_src_mac: populated.then_some(MAC),
            eth_dst_mac: populated.then_some([255; 6]),
            ip_ttl: 64,
            df: true,
            tcp_flags: 194,
            window: 65535,
            window_scale: populated.then_some(7),
            mss: populated.then_some(1460),
            options: if populated { vec![2, 1, 3, 0] } else { vec![] },
            origin: origin(populated),
        };
        let mut expected = common_columns(populated);
        expected.extend(
            [
                if populated { "ff:ff:ff:ff:ff:ff" } else { "-" },
                "64",
                "true",
                "194",
                "65535",
                if populated { "7" } else { "-" },
                if populated { "1460" } else { "-" },
                if populated { "[2,1,3,0]" } else { "-" },
            ]
            .map(str::to_owned),
        );
        expected.extend(origin_columns(populated));
        let columns = assert_record(&record, &expected);
        assert_eq!(columns.len(), 17);
        if populated {
            assert_json(columns.get(13).unwrap(), &record.options);
        }
        assert_wire_fields!(
            record,
            orig_addr,
            orig_port,
            resp_addr,
            resp_port,
            start_time,
            eth_src_mac,
            eth_dst_mac,
            ip_ttl,
            df,
            tcp_flags,
            window,
            window_scale,
            mss,
            options,
            origin
        );
    }
}

fn dns_question() -> DnsQuestion {
    DnsQuestion {
        name: "Printer\t\n,local".into(),
        qtype: 255,
        qclass: 0x8001,
    }
}

fn dns_answer(name: &str) -> DnsResourceRecord {
    DnsResourceRecord {
        name: name.into(),
        rtype: 16,
        class: 0x8001,
        ttl: 120,
        data: DnsRecordData::Txt(vec![b"key=tab\tnewline\n,comma".to_vec(), vec![255]]),
    }
}

fn edns() -> DnsEdns {
    DnsEdns {
        udp_payload_size: 1232,
        extended_rcode: 1,
        version: 0,
        dnssec_ok: true,
        options: vec![DnsEdnsOption {
            code: 65000,
            data: vec![0, 255],
        }],
    }
}

macro_rules! dns_discovery_contract {
    ($test:ident, $record:ident) => {
        #[test]
        fn $test() {
            for populated in [true, false] {
                let record = $record {
                    orig_addr: "192.0.2.1".parse().unwrap(),
                    orig_port: 1234,
                    resp_addr: "ff02::fb".parse().unwrap(),
                    resp_port: 5353,
                    start_time: TIME,
                    eth_src_mac: populated.then_some(MAC),
                    trans_id: 42,
                    flags: 0x8400,
                    questions: if populated {
                        vec![dns_question()]
                    } else {
                        vec![]
                    },
                    answers: if populated {
                        vec![dns_answer("answer.local")]
                    } else {
                        vec![]
                    },
                    authorities: if populated {
                        vec![dns_answer("authority.local")]
                    } else {
                        vec![]
                    },
                    additionals: if populated {
                        vec![dns_answer("additional.local")]
                    } else {
                        vec![]
                    },
                    edns: populated.then(edns),
                    origin: origin(populated),
                };
                let mut expected = common_columns(populated);
                expected.extend(["42".into(), "33792".into()]);
                if populated {
                    expected.extend([
                        json(&record.questions),
                        json(&record.answers),
                        json(&record.authorities),
                        json(&record.additionals),
                        json(&record.edns),
                    ]);
                } else {
                    expected.extend(vec!["-".into(); 5]);
                }
                expected.extend(origin_columns(populated));
                let columns = assert_record(&record, &expected);
                assert_eq!(columns.len(), 16);
                if populated {
                    assert_json(columns.get(8).unwrap(), &record.questions);
                    assert_json(columns.get(9).unwrap(), &record.answers);
                    assert_json(columns.get(10).unwrap(), &record.authorities);
                    assert_json(columns.get(11).unwrap(), &record.additionals);
                    assert_json(columns.get(12).unwrap(), &record.edns);
                    assert_eq!(record.questions.first().unwrap().qclass, 0x8001);
                    assert_eq!(record.answers.first().unwrap().class, 0x8001);
                }
                assert_wire_fields!(
                    record,
                    orig_addr,
                    orig_port,
                    resp_addr,
                    resp_port,
                    start_time,
                    eth_src_mac,
                    trans_id,
                    flags,
                    questions,
                    answers,
                    authorities,
                    additionals,
                    edns,
                    origin
                );
            }
        }
    };
}

dns_discovery_contract!(mdns_contract, Mdns);
dns_discovery_contract!(llmnr_contract, Llmnr);

#[test]
#[allow(clippy::too_many_lines)]
fn nbns_contract() {
    let names = vec![NbstatName {
        name: "HOST".into(),
        suffix: 32,
        flags: 0x8400,
    }];
    let addresses = vec![NbAddress {
        flags: 0x8000,
        addr: "192.0.2.1".parse().unwrap(),
    }];
    let data = [
        NbnsRecordData::Nb(addresses.clone()),
        NbnsRecordData::Nbstat {
            names: names.clone(),
            unit_id: MAC,
            statistics: vec![0, 255],
        },
        NbnsRecordData::Raw(vec![255, 0, 9, 10]),
    ];
    for (index, value) in data.iter().enumerate() {
        let bytes = bincode::serialize(value).unwrap();
        assert_eq!(
            bytes.get(..4).unwrap(),
            &u32::try_from(index).unwrap().to_le_bytes()
        );
    }
    assert_wire_fields!(names.first().unwrap(), name, suffix, flags);
    assert_wire_fields!(addresses.first().unwrap(), flags, addr);
    for populated in [true, false] {
        let records = if populated {
            data.iter()
                .map(|value| NbnsResourceRecord {
                    name: "HOST".into(),
                    suffix: 32,
                    scope: "local".into(),
                    rtype: 32,
                    class: 1,
                    ttl: 60,
                    data: value.clone(),
                })
                .collect()
        } else {
            vec![]
        };
        let record = Nbns {
            orig_addr: "192.0.2.1".parse().unwrap(),
            orig_port: 1234,
            resp_addr: "ff02::fb".parse().unwrap(),
            resp_port: 5353,
            start_time: TIME,
            eth_src_mac: populated.then_some(MAC),
            trans_id: 65535,
            flags: 0x8910,
            questions: if populated {
                vec![NbnsQuestion {
                    name: "bad\u{fffd}\t\n,label".into(),
                    suffix: 0,
                    scope: "scope".into(),
                    qtype: 32,
                    qclass: 1,
                }]
            } else {
                vec![]
            },
            answers: records,
            authorities: vec![],
            additionals: vec![],
            origin: origin(populated),
        };
        let record = if populated {
            Nbns {
                authorities: record
                    .answers
                    .iter()
                    .cloned()
                    .map(|answer| NbnsResourceRecord { ttl: 120, ..answer })
                    .collect(),
                additionals: record
                    .answers
                    .iter()
                    .cloned()
                    .map(|answer| NbnsResourceRecord { ttl: 180, ..answer })
                    .collect(),
                ..record
            }
        } else {
            record
        };
        let mut expected = common_columns(populated);
        expected.extend(["65535".into(), "35088".into()]);
        if populated {
            expected.extend([
                json(&record.questions),
                json(&record.answers),
                json(&record.authorities),
                json(&record.additionals),
            ]);
        } else {
            expected.extend(vec!["-".into(); 4]);
        }
        expected.extend(origin_columns(populated));
        let columns = assert_record(&record, &expected);
        assert_eq!(columns.len(), 15);
        if populated {
            assert_json(columns.get(8).unwrap(), &record.questions);
            assert_json(columns.get(9).unwrap(), &record.answers);
            assert_json(columns.get(10).unwrap(), &record.authorities);
            assert_json(columns.get(11).unwrap(), &record.additionals);
            assert_wire_fields!(
                record.questions.first().unwrap(),
                name,
                suffix,
                scope,
                qtype,
                qclass
            );
            for answer in &record.answers {
                assert_wire_fields!(answer, name, suffix, scope, rtype, class, ttl, data);
            }
            let json: serde_json::Value = serde_json::from_str(columns.get(9).unwrap()).unwrap();
            assert_eq!(
                json.pointer("/2/data/Raw"),
                Some(&serde_json::json!([255, 0, 9, 10]))
            );
        }
        assert_wire_fields!(
            record,
            orig_addr,
            orig_port,
            resp_addr,
            resp_port,
            start_time,
            eth_src_mac,
            trans_id,
            flags,
            questions,
            answers,
            authorities,
            additionals,
            origin
        );
    }
}

#[test]
fn nbns_record_data_payload_wire_contract() {
    for populated in [true, false] {
        let addresses = if populated {
            vec![NbAddress {
                flags: 0x8000,
                addr: "192.0.2.1".parse().unwrap(),
            }]
        } else {
            vec![]
        };
        let names = if populated {
            vec![NbstatName {
                name: "HOST".into(),
                suffix: 32,
                flags: 0x8400,
            }]
        } else {
            vec![]
        };
        let statistics = if populated { vec![0, 255] } else { vec![] };
        // Pin enum payload order independently of the derived deserializer.
        let cases = [
            (
                NbnsRecordData::Nb(addresses.clone()),
                bincode::serialize(&(0_u32, addresses)).unwrap(),
            ),
            (
                NbnsRecordData::Nbstat {
                    names: names.clone(),
                    unit_id: MAC,
                    statistics: statistics.clone(),
                },
                bincode::serialize(&(1_u32, names, MAC, &statistics)).unwrap(),
            ),
            (
                NbnsRecordData::Raw(statistics.clone()),
                bincode::serialize(&(2_u32, statistics)).unwrap(),
            ),
        ];
        for (data, expected) in cases {
            assert_eq!(bincode::serialize(&data).unwrap(), expected);
            assert_eq!(
                bincode::deserialize::<NbnsRecordData>(&expected).unwrap(),
                data
            );
        }
    }
}

#[test]
fn ssdp_contract() {
    for populated in [true, false] {
        let record = Ssdp {
            orig_addr: "192.0.2.1".parse().unwrap(),
            orig_port: 1234,
            resp_addr: "ff02::fb".parse().unwrap(),
            resp_port: 5353,
            start_time: TIME,
            eth_src_mac: populated.then_some(MAC),
            start_line: if populated {
                "NOTIFY\t*\r\nHTTP/1.1".into()
            } else {
                String::new()
            },
            headers: if populated {
                vec![
                    SsdpHeader {
                        name: "sErVeR".into(),
                        value: "value\twith\n,comma\r".into(),
                    },
                    SsdpHeader {
                        name: "NT".into(),
                        value: "upnp:rootdevice".into(),
                    },
                    SsdpHeader {
                        name: "NT".into(),
                        value: "second".into(),
                    },
                ]
            } else {
                vec![]
            },
            origin: origin(populated),
        };
        let mut expected = common_columns(populated);
        expected.push(if populated {
            "NOTIFY *  HTTP/1.1".into()
        } else {
            "-".into()
        });
        expected.push(if populated {
            json(&record.headers)
        } else {
            "-".into()
        });
        expected.extend(origin_columns(populated));
        let columns = assert_record(&record, &expected);
        assert_eq!(columns.len(), 11);
        if populated {
            assert_json(columns.get(7).unwrap(), &record.headers);
            assert_wire_fields!(record.headers.first().unwrap(), name, value);
        }
        assert_wire_fields!(
            record,
            orig_addr,
            orig_port,
            resp_addr,
            resp_port,
            start_time,
            eth_src_mac,
            start_line,
            headers,
            origin
        );
    }
}

fn status(code: u16) -> Dhcpv6Status {
    Dhcpv6Status {
        code,
        message: "unavailable\t\n,\u{fffd}".into(),
    }
}

fn options(code: u16) -> Vec<Dhcpv6Option> {
    vec![
        Dhcpv6Option {
            code,
            data: vec![0, 255],
        },
        // A second Status Code stays raw at the same scope.
        Dhcpv6Option {
            code: 13,
            data: vec![0, 1, b'x'],
        },
    ]
}

fn dhcpv6_fixture() -> Dhcpv6 {
    Dhcpv6 {
        orig_addr: "192.0.2.1".parse().unwrap(),
        orig_port: 1234,
        resp_addr: "ff02::fb".parse().unwrap(),
        resp_port: 5353,
        start_time: TIME,
        eth_src_mac: Some(MAC),
        relays: [12, 13]
            .into_iter()
            .map(|msg_type| Dhcpv6Relay {
                msg_type,
                hop_count: msg_type - 11,
                link_addr: "2001:db8::1".parse().unwrap(),
                peer_addr: "fe80::1".parse().unwrap(),
                options: options(65000 + u16::from(msg_type)),
            })
            .collect(),
        msg_type: 7,
        transaction_id: 0x00ab_cdef,
        client_duid: vec![0, 171, 255],
        server_duid: vec![16, 205, 239],
        ia_na: vec![Dhcpv6Ia {
            iaid: 1,
            t1: 100,
            t2: 200,
            addresses: vec![Dhcpv6Address {
                addr: "2001:db8::2".parse().unwrap(),
                preferred_lifetime: 300,
                valid_lifetime: 400,
                status: Some(status(3)),
                options: options(65003),
            }],
            status: Some(status(2)),
            options: options(65002),
        }],
        ia_pd: vec![Dhcpv6IaPd {
            iaid: 2,
            t1: 110,
            t2: 220,
            prefixes: vec![Dhcpv6Prefix {
                prefix: "2001:db8:1::".parse().unwrap(),
                prefix_len: 64,
                preferred_lifetime: 330,
                valid_lifetime: 440,
                status: Some(status(5)),
                options: options(65005),
            }],
            status: Some(status(4)),
            options: options(65004),
        }],
        status: Some(status(1)),
        options: options(65001),
        origin: origin(true),
    }
}

#[test]
fn dhcpv6_contract() {
    let full = dhcpv6_fixture();
    // Truncated fixed parts are retained whole in the enclosing scope.
    let mut full = full;
    full.options.extend([3, 25].map(|code| Dhcpv6Option {
        code,
        data: vec![0],
    }));
    full.ia_na.first_mut().unwrap().options.push(Dhcpv6Option {
        code: 5,
        data: vec![0],
    });
    full.ia_pd.first_mut().unwrap().options.push(Dhcpv6Option {
        code: 26,
        data: vec![0],
    });
    for populated in [true, false] {
        let record = if populated {
            full.clone()
        } else {
            Dhcpv6 {
                eth_src_mac: None,
                relays: vec![],
                client_duid: vec![],
                server_duid: vec![],
                ia_na: vec![],
                ia_pd: vec![],
                status: None,
                options: vec![],
                origin: origin(false),
                ..full.clone()
            }
        };
        let mut expected = common_columns(populated);
        expected.push(if populated {
            json(&record.relays)
        } else {
            "-".into()
        });
        expected.extend(["7".into(), "11259375".into()]);
        expected.extend(if populated {
            ["00abff".into(), "10cdef".into()]
        } else {
            ["-".into(), "-".into()]
        });
        if populated {
            expected.extend([
                json(&record.ia_na),
                json(&record.ia_pd),
                json(&record.status),
                json(&record.options),
            ]);
        } else {
            expected.extend(vec!["-".into(); 4]);
        }
        expected.extend(origin_columns(populated));
        let columns = assert_record(&record, &expected);
        assert_eq!(columns.len(), 18);
        if populated {
            assert_json(columns.get(6).unwrap(), &record.relays);
            assert_json(columns.get(11).unwrap(), &record.ia_na);
            assert_json(columns.get(12).unwrap(), &record.ia_pd);
            assert_json(columns.get(13).unwrap(), &record.status);
            assert_json(columns.get(14).unwrap(), &record.options);
        }
        assert_wire_fields!(
            record,
            orig_addr,
            orig_port,
            resp_addr,
            resp_port,
            start_time,
            eth_src_mac,
            relays,
            msg_type,
            transaction_id,
            client_duid,
            server_duid,
            ia_na,
            ia_pd,
            status,
            options,
            origin
        );
    }
}

#[test]
fn dhcpv6_nested_wire_contract() {
    let full = dhcpv6_fixture();
    for relay in &full.relays {
        assert_wire_fields!(relay, msg_type, hop_count, link_addr, peer_addr, options);
    }
    for ia in &full.ia_na {
        assert_wire_fields!(ia, iaid, t1, t2, addresses, status, options);
        for addr in &ia.addresses {
            assert_wire_fields!(
                addr,
                addr,
                preferred_lifetime,
                valid_lifetime,
                status,
                options
            );
        }
    }
    for ia in &full.ia_pd {
        assert_wire_fields!(ia, iaid, t1, t2, prefixes, status, options);
        for prefix in &ia.prefixes {
            assert_wire_fields!(
                prefix,
                prefix,
                prefix_len,
                preferred_lifetime,
                valid_lifetime,
                status,
                options
            );
        }
    }
    assert_wire_fields!(full.status.as_ref().unwrap(), code, message);
    for option in &full.options {
        assert_wire_fields!(option, code, data);
    }
}

#[test]
fn dhcpv6_empty_nested_scopes() {
    let mut record = dhcpv6_fixture();
    for relay in &mut record.relays {
        relay.options.clear();
    }
    for ia in &mut record.ia_na {
        for address in &mut ia.addresses {
            address.status = None;
            address.options.clear();
        }
        ia.status = None;
        ia.options.clear();
    }
    for ia in &mut record.ia_pd {
        for prefix in &mut ia.prefixes {
            prefix.status = None;
            prefix.options.clear();
        }
        ia.status = None;
        ia.options.clear();
    }
    let bytes = bincode::serialize(&record).unwrap();
    assert_eq!(bincode::deserialize::<Dhcpv6>(&bytes).unwrap(), record);
    record.ia_na.first_mut().unwrap().addresses.clear();
    record.ia_pd.first_mut().unwrap().prefixes.clear();
    let bytes = bincode::serialize(&record).unwrap();
    assert_eq!(bincode::deserialize::<Dhcpv6>(&bytes).unwrap(), record);
}

#[test]
#[allow(clippy::too_many_lines)] // Three packets with all of their columns.
fn ndp_contract() {
    let router_advertisement = Ndp {
        orig_addr: "fe80::1".parse().unwrap(),
        resp_addr: "ff02::1".parse().unwrap(),
        start_time: TIME,
        eth_src_mac: Some(MAC),
        eth_dst_mac: Some([51, 51, 0, 0, 0, 1]),
        icmp_type: 134,
        icmp_code: 0,
        hop_limit: 255,
        target_addr: None,
        link_addr: Some(MAC),
        flags: 0xc0,
        router_lifetime: Some(1800),
        prefixes: vec![
            NdpPrefix {
                prefix: "2001:db8:1::".parse().unwrap(),
                length: 64,
                flags: 0xc0,
                valid_lifetime: 2_592_000,
                preferred_lifetime: 604_800,
            },
            NdpPrefix {
                prefix: "fd00::".parse().unwrap(),
                length: 48,
                flags: 0,
                valid_lifetime: u32::MAX,
                preferred_lifetime: 0,
            },
        ],
        dns_servers: vec![
            "2001:db8::53".parse().unwrap(),
            "2001:db8::54".parse().unwrap(),
        ],
        mtu: Some(1500),
        origin: origin(true),
    };
    let neighbor_advertisement = Ndp {
        orig_addr: "fe80::2".parse().unwrap(),
        resp_addr: "fe80::1".parse().unwrap(),
        eth_dst_mac: Some([255; 6]),
        icmp_type: 136,
        target_addr: Some("2001:db8::2".parse().unwrap()),
        link_addr: Some([2, 0, 0, 0, 0, 2]),
        flags: 0x60,
        router_lifetime: None,
        prefixes: vec![],
        dns_servers: vec![],
        mtu: None,
        ..router_advertisement.clone()
    };
    let empty = Ndp {
        eth_src_mac: None,
        eth_dst_mac: None,
        icmp_type: 133,
        icmp_code: 1,
        hop_limit: 64,
        target_addr: None,
        link_addr: None,
        flags: 0,
        origin: origin(false),
        ..neighbor_advertisement.clone()
    };
    let cases = [
        (
            router_advertisement,
            [
                "fe80::1",
                "ff02::1",
                "1970-01-01T00:00:01.000000001+00:00",
                "00:0a:bc:de:f0:12",
                "33:33:00:00:00:01",
                "134",
                "0",
                "255",
                "-",
                "00:0a:bc:de:f0:12",
                "192",
                "1800",
                concat!(
                    r#"[{"prefix":"2001:db8:1::","length":64,"flags":192,"#,
                    r#""valid_lifetime":2592000,"preferred_lifetime":604800},"#,
                    r#"{"prefix":"fd00::","length":48,"flags":0,"#,
                    r#""valid_lifetime":4294967295,"preferred_lifetime":0}]"#,
                ),
                "2001:db8::53,2001:db8::54",
                "1500",
                "0000:3b:00.0",
                "100",
                "20",
            ],
        ),
        (
            neighbor_advertisement,
            [
                "fe80::2",
                "fe80::1",
                "1970-01-01T00:00:01.000000001+00:00",
                "00:0a:bc:de:f0:12",
                "ff:ff:ff:ff:ff:ff",
                "136",
                "0",
                "255",
                "2001:db8::2",
                "02:00:00:00:00:02",
                "96",
                "-",
                "-",
                "-",
                "-",
                "0000:3b:00.0",
                "100",
                "20",
            ],
        ),
        (
            empty,
            [
                "fe80::2",
                "fe80::1",
                "1970-01-01T00:00:01.000000001+00:00",
                "-",
                "-",
                "133",
                "1",
                "64",
                "-",
                "-",
                "0",
                "-",
                "-",
                "-",
                "-",
                "-",
                "-",
                "-",
            ],
        ),
    ];
    for (record, expected) in cases {
        // Also checks the bincode round trip and the range response.
        assert_record(&record, &expected.map(str::to_owned));
        assert_wire_fields!(
            record,
            orig_addr,
            resp_addr,
            start_time,
            eth_src_mac,
            eth_dst_mac,
            icmp_type,
            icmp_code,
            hop_limit,
            target_addr,
            link_addr,
            flags,
            router_lifetime,
            prefixes,
            dns_servers,
            mtu,
            origin
        );
        for prefix in &record.prefixes {
            let bytes = bincode::serialize(prefix).unwrap();
            assert_eq!(&bincode::deserialize::<NdpPrefix>(&bytes).unwrap(), prefix);
            assert_wire_fields!(
                prefix,
                prefix,
                length,
                flags,
                valid_lifetime,
                preferred_lifetime
            );
        }
    }
}

#[test]
fn ndp_zero_is_not_absent() {
    let record = Ndp {
        orig_addr: "::".parse().unwrap(),
        resp_addr: "ff02::1".parse().unwrap(),
        start_time: 0,
        eth_src_mac: Some([0; 6]),
        eth_dst_mac: Some([0; 6]),
        icmp_type: 134,
        icmp_code: 0,
        hop_limit: 0,
        target_addr: Some("::".parse().unwrap()),
        link_addr: Some([0; 6]),
        flags: 0,
        router_lifetime: Some(0),
        prefixes: vec![],
        dns_servers: vec!["::".parse().unwrap()],
        mtu: Some(0),
        origin: origin(false),
    };
    let mac = "00:00:00:00:00:00";
    let expected = [
        "::",
        "ff02::1",
        "1970-01-01T00:00:00+00:00",
        mac,
        mac,
        "134",
        "0",
        "0",
        "::",
        mac,
        "0",
        "0",
        "-",
        "::",
        "0",
        "-",
        "-",
        "-",
    ];
    assert_record(&record, &expected.map(str::to_owned));
}

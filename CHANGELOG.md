# Changelog

This file documents recent notable changes to this project. The format of this
file is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/), and
this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.44.0](https://github.com/aicers/giganto-client/compare/0.43.0...0.44.0) - 2026-12-28

### Added

- [**breaking**] add SMB overwrite, truncation, open and server flag fields and DCE/RPC pipe fields, and document early SMB records ([#407](https://github.com/aicers/giganto-client/pull/407))

### Other

- tell what an empty answer to an NTLM login over HTTP means ([#404](https://github.com/aicers/giganto-client/pull/404))

## [0.43.0](https://github.com/aicers/giganto-client/compare/0.42.0...0.43.0) - 2026-12-26

### Added

- [**breaking**] add login attempts and omitted attempt counts to FTP records ([#401](https://github.com/aicers/giganto-client/pull/401))

## [0.42.0](https://github.com/aicers/giganto-client/compare/0.41.0...0.42.0) - 2026-12-25

### Added

- [**breaking**] add record kinds and structures for macOS process, file, network and other endpoint events ([#398](https://github.com/aicers/giganto-client/pull/398))

## [0.41.0](https://github.com/aicers/giganto-client/compare/0.40.0...0.41.0) - 2026-12-25

### Added

- [**breaking**] number the parts of FTP and NFS connections and count the entries left out of DCE/RPC, LDAP, MQTT and HTTP lists ([#396](https://github.com/aicers/giganto-client/pull/396))
- [**breaking**] let sensors announce where their packets are stored and request PCAP from those sensors across Giganto nodes ([#392](https://github.com/aicers/giganto-client/pull/392))

### Other

- describe the meaning and units of unclear network event fields ([#393](https://github.com/aicers/giganto-client/pull/393))

## [0.40.0](https://github.com/aicers/giganto-client/compare/0.39.0...0.40.0) - 2026-12-24

### Added

- [**breaking**] read the policy id and request order from the time series stream start message ([#389](https://github.com/aicers/giganto-client/pull/389))

### Other

- update shared instruction blocks to 0.7.4 ([#386](https://github.com/aicers/giganto-client/pull/386))

## [0.39.0](https://github.com/aicers/giganto-client/compare/0.38.0...0.39.0) - 2026-12-24

### Added

- [**breaking**] widen SMB records to describe open files and add IPv6 neighbor discovery records ([#385](https://github.com/aicers/giganto-client/pull/385))
- [**breaking**] add missed bytes, JA4, file hashes and other protocol metadata to network records ([#384](https://github.com/aicers/giganto-client/pull/384))
- [**breaking**] add capture origin, channel statistics and Community ID to network records ([#382](https://github.com/aicers/giganto-client/pull/382))

## [0.38.0](https://github.com/aicers/giganto-client/compare/0.37.0...0.38.0) - 2026-12-17

### Added

- [**breaking**] add endpoint verdicts with nested evidence records ([#375](https://github.com/aicers/giganto-client/pull/375))

## [0.37.0](https://github.com/aicers/giganto-client/compare/0.36.0...0.37.0) - 2026-12-09

### Added

- [**breaking**] add stream record variants for host record kinds ([#373](https://github.com/aicers/giganto-client/pull/373))

### Other

- update shared instruction blocks to 0.7.0 ([#370](https://github.com/aicers/giganto-client/pull/370))

## [0.36.0](https://github.com/aicers/giganto-client/compare/0.35.0...0.36.0) - 2026-12-06

### Added

- [**breaking**] add TCP SYN and discovery records ([#369](https://github.com/aicers/giganto-client/pull/369))
- [**breaking**] separate DNS record sections and extend DHCP and RADIUS fields ([#367](https://github.com/aicers/giganto-client/pull/367))

## [0.35.0](https://github.com/aicers/giganto-client/compare/0.34.0...0.35.0) - 2026-12-02

### Added

- [**breaking**] add Sysmon 4/16/255, AMSI and ETW records ([#362](https://github.com/aicers/giganto-client/pull/362))

## [0.34.0](https://github.com/aicers/giganto-client/compare/0.33.0...0.34.0) - 2026-12-02

### Added

- [**breaking**] add endpoint host state records and streaming support ([#360](https://github.com/aicers/giganto-client/pull/360))

### Other

- update shared instruction blocks to 0.6.6 ([#357](https://github.com/aicers/giganto-client/pull/357))

## [0.33.0](https://github.com/aicers/giganto-client/compare/0.32.0...0.33.0) - 2026-11-29

### Added

- [**breaking**] add ARP raw records and stream support ([#355](https://github.com/aicers/giganto-client/pull/355))

## [0.32.0](https://github.com/aicers/giganto-client/compare/0.31.0...0.32.0) - 2026-11-26

### Added

- [**breaking**] add HTTP request header fields to Http ([#352](https://github.com/aicers/giganto-client/pull/352))

### Other

- [**breaking**] stop parsing "timeseries" as PeriodicTimeSeries ([#348](https://github.com/aicers/giganto-client/pull/348))

## [0.31.0](https://github.com/aicers/giganto-client/compare/0.30.0...0.31.0) - 2026-11-24

### Added

- [**breaking**] add the endpoint host header and endpoint record kinds ([#345](https://github.com/aicers/giganto-client/pull/345))

## [0.30.0](https://github.com/aicers/giganto-client/compare/0.29.3...0.30.0) - 2026-11-24

### Added

- [**breaking**] add identification fields to Dhcp and Kerberos ([#342](https://github.com/aicers/giganto-client/pull/342))
- *(publish)* [**breaking**] add a replay-end frame to the time-series generator stream ([#340](https://github.com/aicers/giganto-client/pull/340))

## [0.29.3](https://github.com/aicers/giganto-client/compare/0.29.2...0.29.3) - 2026-11-22

### Added

- add RequestStreamRecord::raw_event_kind conversion to RawEventKind ([#335](https://github.com/aicers/giganto-client/pull/335))

### Other

- update shared instruction blocks to 0.6.4 ([#334](https://github.com/aicers/giganto-client/pull/334))
- update shared instruction blocks to 0.6.3 ([#331](https://github.com/aicers/giganto-client/pull/331))
- drop the chrono round-trip test and dev-dependency ([#329](https://github.com/aicers/giganto-client/pull/329))

## [0.29.2](https://github.com/aicers/giganto-client/compare/0.29.1...0.29.2) - 2026-11-20

### Changed

- giganto-client now depends on `jiff` 1 in place of 0.2. The time text it
  writes for range data is unchanged.

## [0.29.1] - 2026-11-01

### Changed

- giganto-client now depends on `quinn` with its default features turned off,
  so it no longer brings `ring`, `rustls`, or quinn's Tokio runtime support
  into a dependent's build. Its own API is unchanged. A dependent that got any
  of quinn 0.11's default features (`rustls-ring`, `runtime-tokio`,
  `platform-verifier`, `log`, and `bloom`) only through giganto-client must
  now enable them on its own `quinn` dependency. For example,
  `Endpoint::client` and `Endpoint::server` need a crypto provider (`ring` or
  `aws-lc-rs`, usually through `rustls-ring` or `rustls-aws-lc-rs`) and an
  async runtime such as `runtime-tokio`. A dependent whose own `quinn`
  dependency keeps its default features sees no change.

## [0.29.0] - 2026-10-22

### Added

- Added a multi-source range read and a re-read with per-source status to the
  publish protocol. `MessageCode::MultiSourceRange` carries a
  `RequestMultiSourceRange`, which reads one event kind from several sources,
  each from its own start, up to a shared end and a shared total count.
  `MessageCode::RawDataWithStatus` carries a `RequestRawData` and re-reads the
  given events like `MessageCode::RawData`, but also reports sources it cannot
  serve. Both responses end, after the usual `None` terminator, with one
  `RangeStatus` frame: either a `SourceStatus` (`Served`, `NoNode` or
  `Failed`) per requested source, or a failure of the whole request. The new
  `send_range_status` and `receive_range_status` functions write and read that
  frame. `MessageCode` gained variants, so downstream exhaustive matches on it
  need new arms.

### Changed

- String fields and formatted lists in tab-separated output now consistently
  replace tabs, line feeds, and carriage returns with spaces. Empty string values
  in fields previously printed directly now appear as `-`.
- Added the public `HandshakeError::InvalidVersionRequirement` variant;
  downstream exhaustive matches on `HandshakeError` may need updating.

### Fixed

- Invalid server handshake version requirements now return an error with the
  original parsing error as its source instead of panicking, before waiting for
  a peer stream. Client and server handshakes share receive-error conversion,
  so server receive failures now distinguish `ConnectionClosed`,
  `MessageTooLarge`, and the original `ReadError` instead of `InvalidMessage`.
- Fixed `send_event` and `send_range_data_request` transmitting a message prefix
  before body serialization or length validation fails.
- Fixed incorrect TCP CWR flag representation in NetFlow5 string output and
  publish query responses.
- Fixed incorrect millisecond-to-second conversion of NetFlow5 `first` and
  `last` fields in string output and publish query responses. Values now
  consistently use three fractional digits to preserve millisecond precision.

## [0.28.0] - 2026-06-16

### Changed

- Range-data datetime fields (record timestamps and struct time columns) now
  serialize as RFC 3339 with a fixed `+00:00` UTC offset instead of
  epoch-decimal text. The canonical strftime contract is exposed as
  `RFC3339_RANGE_DATA_FORMAT` (`%Y-%m-%dT%H:%M:%S%.f%:z`). Consumers parsing
  range-data text must switch to RFC 3339.

## [0.27.0] - 2026-04-03

### Added

- Added `options` field (`Vec<(u8, Vec<u8>)>`) to the `Dhcp` struct to store all
  DHCP option tag-value pairs, enabling extensible option storage without
  requiring new fields.

### Changed

- Renamed `OpLog.agent_name` to `service_name` to align with the service naming
  convention. This changes the public struct field name and the corresponding
  serialized field key.
- Renamed Kerberos-related fields to use the official terminology:
  - `client_name` -> `cname`
  - `service_name` -> `sname`
  This aligns the field names with the Kerberos specification, where `sname` and
  `cname` are the standard terms.

## [0.26.0] - 2026-02-05

### Changed

- Modified `DceRpc` event structure.
- Added runtime buffer sizing logic `prepare_buf` to prevent OOM during receive
  and safely handle variable frame sizes.

### Fixed

- Fixed inconsistent formatting of negative timestamps in `convert_time_format`.
  Sub-second negative values (e.g. -1) now correctly preserve their sign instead
  of being rendered as a positive value.

## [0.25.0] - 2025-11-26

### Changed

- Changed timestamp-related fields in network protocol and Sysmon structs from
  `jiff::Timestamp` to `i64` to reduce serialized payload size. This affects
  `start_time`, `creation_utc_time`, and `previous_creation_utc_time`.

### Removed

- Removed `end_time` field from all network event structures.

### Fixed

- Fixed missing `image_loaded` field in `ImageLoaded` struct `Display`
  implementation. The field is now included in the CSV export output to
  prevent field mismatches during parsing.

## [0.24.0] - 2025-09-25

### Added

- Added session information fields to all network event structures:
  - `duration` field (`i64`) to track session duration
  - `orig_pkts` and `resp_pkts` fields (`u64`) for packet counts
  - `orig_l2_bytes` and `resp_l2_bytes` fields (`u64`) for L2 byte counts
  - This affects all network event structures: `Conn`, `Dns`, `Http`, `Rdp`,
    `Smtp`, `Ntlm`, `Kerberos`, `Ssh`, `DceRpc`, `Ftp`, `Mqtt`, `Ldap`, `Tls`,
    `Smb`, `Nfs`, `Bootp`, `Dhcp`, `Radius`, and `MalformedDns`
  - The `start_time` field represents the session start time and complements
    the existing `end_time` field.
- Added `Radius`, `MalformedDns` event structure.
- Added `Icmp` event structure for tracking ICMP protocol communications. The
  structure includes a `payload` field that stores the original ICMP packet
  payload for detailed analysis, which is useful for detecting potential C&C
  activities through ICMP tunneling.

### Fixed

- Fixed special character handling in HTTP event CSV export. The `user_agent` and
  `post_body` fields now properly sanitize horizontal tabs (0x09), line feeds
  (0x0a), and carriage returns (0x0d) by replacing them with spaces to ensure
  proper CSV parsing.

### Changed

- **BREAKING**: Migrated from Chrono to Jiff crate for time handling. Time fields
  now use `jiff::Timestamp` instead of `chrono::DateTime<Utc>` for improved type
  safety and performance:
  - Network events: `start_time` and `end_time` fields now use `jiff::Timestamp`
  - Sysmon events: time fields like `creation_utc_time` now use `jiff::Timestamp`
  - Users must update their code to work with `jiff::Timestamp` types
- Modified `Ftp` event to store vector of commands.
- Updated CSV export format to include new session information fields
- Added `StreamRequestPayload` enum to encapsulate different stream request
  types (semi-supervised, time series generator, and pcap extraction).
  - Updated `send_stream_request`, `receive_stream_request` functions to use
    `StreamRequestPayload` for sending and receiving requests, removing the need
    for `NodeType` enum.
- Renamed `timestamp` field to `start_time` in `PcapFilter` struct for consistency
  with protocol event structures.

## [0.23.0] - 2025-06-18

### Changed

- Renamed `last_time` to `end_time` in all network event structures for improved
  clarity and consistency with future `start_time` field.
  - This change affects all network event structures: `Dns`, `Http`, `Rdp`, `Smtp`,
    `Ntlm`, `Kerberos`, `Ssh`, `DceRpc`, `Ftp`, `Mqtt`, `Ldap`, `Tls`, `Smb`, `Nfs`,
    `Bootp`, `Dhcp`, and `PcapFilter`.
- Renamed `duration` to `end_time` in the `Conn` raw event structure for consistency
  with other network event structures.
- Renamed `referrer` to `referer` throughout the codebase for consistency with
  the HTTP header field name.
  - This change aligns with the official HTTP standard and ensures accurate representation
    of the `Referer` header in variable names, struct fields, and documentation.
- Changed HTTP event field structure.
  - Merged `orig_filenames` and `resp_filenames` into `filenames`.
  - Merged `orig_mime_types` and `resp_mime_types` into `mime_types`.
  - Renamed `post_body` to `body`.

### Removed

- Removed `init_tracing` function to align giganto-client's responsibilities as
  a communication library.

## [0.22.0] - 2025-01-24

### Changed

- Renamed `Crusher` to `TimeSeriesGenerator` for consistency with the
  review-database. Updated identifers include:
  - `NodeType::Crusher` to `NodeType::TimeSeriesGenerator`
  - `RequestCrusherStream` to `RequestTimeSeriesGeneratorStream`
  - `receive_crusher_stream_start_message` to `receive_time_series_generator_stream_start_message`
  - `receive_crusher_data` to `receive_time_series_generator_data`
- Similarly, identifiers referencing semi-supervised learning engines have been
  renamed. Below are the result of the changes:
  - `NodeType::SemiSupervised`
  - `RequestSemiSupervisedStream`
  - `send_semi_supervised_stream_start_message`
  - `receive_semi_supervised_stream_start_message`
  - `receive_semi_supervised_data`

## [0.21.0] - 2024-11-21

### Added

- Added `sensor` field to `OpLog`.

### Changed

- Changed `source` to `sensor`, which is a more appropriate term for the name of
  the device that sensed/captured the raw event.

### Removed

- Removed the unused `source` within the `Netflow5`, `Netflow9`, `SecuLog`.

## [0.20.0] - 2024-09-10

### Changed

- Rename the `chwaddr` field in `Bootp` to `chaddr`.
- Add `all()` function to `RequestStreamRecord` for automatic vector generation
  of all variants.

## [0.19.0] - 2024-06-28

### Added

- Added `Bootp`,`Dhcp` to the `RequestStreamRecord` to handle requests for new
  protocols in the giganto publish module.

### Changed

- Fixed `RequestStreamRecord`, `NodeType` to use strum crate for type change
  between string and enum.

## [0.18.0] - 2024-06-27

### Added

- Added `Bootp` and `Dhcp` event structures.

### Changed

- Modified connection log structure to include total L2 frame length of a session.
- Apply rustfmt's option `group_imports=StdExternalCrate`.
  - Modify the code with the command `cargo fmt -- --config group_imports=StdExternalCrate`.
    This command must be applied automatically or manually before all future
    pull requests are submitted.
  - Add `--config group_imports=StdExternalCrate` to the CI process like:
    - `cargo fmt -- --check --config group_imports=StdExternalCrate`

## [0.17.0] - 2024-05-16

### Added

- Added `CloseStreamError` to `PublishError` to handle error types added by
  `quinn` version update.

### Changed

- Modified tls event structure to store: `client_cipher_suites`,
  `client_extensions`, `extensions`
- Bump dependencies.
  - Update quinn to version 0.11.
  - Update rustls to version 0.23.
  - Update rcgen to version 0.13.

## [0.16.0] - 2024-02-16

### Changed

- Modified event structure to store NTLM error information.
- Modified connection event structure to report connection state.
- Modified http and smtp event structure to store state information.
- Modified ssh event structure.

## [0.15.2] - 2023-11-16

### Added

- Added source field to `Netflow5`, `Netflow9`.

## [0.15.1] - 2023-11-08

### Added

- Added source field to `SecuLog`.

## [0.15.0] - 2023-11-07

### Changed

- Renamed ingest::log::Oplog|Seculog -> ingest::log::OpLog|SecuLog

## [0.14.0] - 2023-11-07

### Changed

- Removed REconvergeKindType
- Moved and renamed crate::ingest::RecordType to crate::RawEventKind
- Renamed RecordType::Oplog to RawEventKind::OpLog and RecordType::Seculog to RawEventKind::SecuLog

## [0.13.2] - 2023-11-01

### Added

- Add security logs event.

## [0.13.1] - 2023-10-20

### Added

- Add `Netflow5`, `Netflow9` event.

## [0.13.0] - 2023-09-26

### Changed

- Modify Kerberos event structure to report Kerberos error

## [0.12.2] - 2023-08-23

### Added

- Added sysmon events (`FileCreate`, `FileDelete`) to publish stream data.

## [0.12.1] - 2023-08-17

### Added

- Added sysmon events to publish range data.

## [0.12.0] - 2023-08-14

### Security

- The default features of chrono that might cause SEGFAULT were turned off. See
  [RUSTSEC-2020-0071](https://rustsec.org/advisories/RUSTSEC-2020-0071) for details.

### Changed

- Changed Sysmon events.
  - Added `agent_name`, `agent_id` field to sysmon events for use as a key.
  - Modified `DateTime<Utc>` to `i64` timestamp.

## [0.11.1] - 2023-07-26

### Added

- Added sysmon event structs.

### Changed

- Add `core` field to statistics structure. `core` value can be used to identify
  statistics value from different core of same machine.

## [0.11.0] - 2023-07-04

### Added

- Supports the SMB protocol.
- Supports the NFS protocol.

## [0.10.0] - 2023-06-22

### Added

- Supports the TLS protocol.

### Changed

- Changed the type of Tls::proto field from u16 to u8. (The `proto` field type
  for all protocols in `giganto-client` must be `u8`).

## [0.9.0] - 2023-06-20

### Changed

- Change `Log`, `PeriodicTimeSeries` to `ReqRange` in enum `MessageCode`. So
  when requesting data for analysis, `REconverge` use `MessageCode::ReqRange`.
- Change the data types that `send_raw_events` and `receive_raw_events` send and
  receive to `Vec<(i64, String, Vec<u8>)>`.

### Removed

- remove `RequestTimeSeriesRange` structure. So when requesting data for analysis,
  `REconverge` use `RequestRange` structure.

## [0.8.0] - 2023-06-12

### Added

- Supports the LDAP protocol.

### Changed

- Expanded `struct Http` in the ingest protocol to improve file handling capabilities:
  - `orig_filenames: Vec<String>`
  - `orig_mime_types: Vec<String>`
  - `resp_filenames: Vec<String>`
  - `resp_mime_types: Vec<String>`
- Modify `Ftp`, `Mqtt`'s `proto` type to u8 from u16.

### Removed

- Moved `send_ack_timestamp` to Giganto.
- remove `RequestTimeSeriesRange` structure. So when requesting data for analysis,
  `REconverge` use `RequestRange` structure.

## [0.7.0] - 2023-05-12

### Changed

- Updated quinn from 0.9 to 0.10, and rustls from 0.20 to 0.21. As
  giganto-client exposes quinn's structs in its public API, it is important to
  make sure you update your direct dependencies on both quinn and rustls to the
  same versions as required by giganto-client.

### Removed

- Moved `send_crusher_stream_start_message` and `send_crusher_data` to Giganto.
- Removed `is_reproduce` from `server_handshake`.

## [0.6.0] - 2023-05-08

### Added

- Supports the MQTT protocol.

### Removed

- `convert_time_format` function is no longer available as a public function in
  the API. It has been made private to avoid exposing the internal protocol
  format used for network transmission.

## [0.5.0] - 2023-04-26

### Changed

- Added the source field to the CSV record of an FTP connection. This additional
  field makes the FTP record compatible with other CSV records.
- `RecordType` became `#[non_exhaustive]`. This change ensures that adding new
  record types in the future will not result in breaking changes for downstream
  users who have exhaustively matched on the `RecordType` variants. This makes
  it easier for both the library maintainers and users to evolve the codebase
  and adapt to new requirements without introducing breaking changes.

## [0.4.0] - 2023-04-21

### Added

- Add response data message's source to network event's TSV-formatted value.
- Supports the FTP protocol.

## [0.3.1] - 2023-04-17

### Added

- Add `MessageCode::RawData = 3`
- Add struct `RequestRawData`
- Add `send_raw_events`, `receive_raw_events` to publish api

## [0.3.0] - 2023-03-31

### Changed

- Add source values to log and time series response data message.
- Move the network event's TSV-formatted source value to the response data message.

## [0.2.0] - 2023-03-29

### Changed

- Change the field type of `RequestHogStream` to `Option<Vec<String>>` to
  support multiple sources.
- Change field name `duration` to `last_time`. (Except Conn struct)
- Renamed variable `des_ip` to `dst_ip` for consistency with the naming
  convention of `src_ip`.

## [0.1.0] - 2023-03-27

### Added

- Move from giganto

[0.29.1]: https://github.com/aicers/giganto-client/compare/0.29.0...0.29.1
[0.29.0]: https://github.com/aicers/giganto-client/compare/0.28.0...0.29.0
[0.28.0]: https://github.com/aicers/giganto-client/compare/0.27.0...0.28.0
[0.27.0]: https://github.com/aicers/giganto-client/compare/0.26.0...0.27.0
[0.26.0]: https://github.com/aicers/giganto-client/compare/0.25.0...0.26.0
[0.25.0]: https://github.com/aicers/giganto-client/compare/0.24.0...0.25.0
[0.24.0]: https://github.com/aicers/giganto-client/compare/0.23.0...0.24.0
[0.23.0]: https://github.com/aicers/giganto-client/compare/0.22.0...0.23.0
[0.22.0]: https://github.com/aicers/giganto-client/compare/0.21.0...0.22.0
[0.21.0]: https://github.com/aicers/giganto-client/compare/0.20.0...0.21.0
[0.20.0]: https://github.com/aicers/giganto-client/compare/0.19.0...0.20.0
[0.19.0]: https://github.com/aicers/giganto-client/compare/0.18.0...0.19.0
[0.18.0]: https://github.com/aicers/giganto-client/compare/0.17.0...0.18.0
[0.17.0]: https://github.com/aicers/giganto-client/compare/0.16.0...0.17.0
[0.16.0]: https://github.com/aicers/giganto-client/compare/0.15.2...0.16.0
[0.15.2]: https://github.com/aicers/giganto-client/compare/0.15.1...0.15.2
[0.15.1]: https://github.com/aicers/giganto-client/compare/0.15.0...0.15.1
[0.15.0]: https://github.com/aicers/giganto-client/compare/0.14.0...0.15.0
[0.14.0]: https://github.com/aicers/giganto-client/compare/0.13.2...0.14.0
[0.13.2]: https://github.com/aicers/giganto-client/compare/0.13.1...0.13.2
[0.13.1]: https://github.com/aicers/giganto-client/compare/0.13.0...0.13.1
[0.13.0]: https://github.com/aicers/giganto-client/compare/0.12.2...0.13.0
[0.12.2]: https://github.com/aicers/giganto-client/compare/0.12.1...0.12.2
[0.12.1]: https://github.com/aicers/giganto-client/compare/0.12.0...0.12.1
[0.12.0]: https://github.com/aicers/giganto-client/compare/0.11.1...0.12.0
[0.11.1]: https://github.com/aicers/giganto-client/compare/0.11.0...0.11.1
[0.11.0]: https://github.com/aicers/giganto-client/compare/0.10.0...0.11.0
[0.10.0]: https://github.com/aicers/giganto-client/compare/0.9.0...0.10.0
[0.9.0]: https://github.com/aicers/giganto-client/compare/0.8.0...0.9.0
[0.8.0]: https://github.com/aicers/giganto-client/compare/0.7.0...0.8.0
[0.7.0]: https://github.com/aicers/giganto-client/compare/0.6.0...0.7.0
[0.6.0]: https://github.com/aicers/giganto-client/compare/0.5.0...0.6.0
[0.5.0]: https://github.com/aicers/giganto-client/compare/0.4.0...0.5.0
[0.4.0]: https://github.com/aicers/giganto-client/compare/0.3.1...0.4.0
[0.3.1]: https://github.com/aicers/giganto-client/compare/0.3.0...0.3.1
[0.3.0]: https://github.com/aicers/giganto-client/compare/0.2.0...0.3.0
[0.2.0]: https://github.com/aicers/giganto-client/compare/0.1.0...0.2.0
[0.1.0]: https://github.com/aicers/giganto-client/tree/0.1.0

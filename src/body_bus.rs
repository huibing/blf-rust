//! LIN, Ethernet, WLAN and AFDX object decoders.
//!
//! Split out of [`crate::body`] to keep the CAN family readable; the plumbing
//! (`Cursor`, `after_header`, `payload_at`, `body_fields!`) is shared.

use crate::body::{ObjectBody, after_header, body_fields, payload_at};
use crate::error::Result;

// --------------------------------------------------------------------- LIN

/// A LIN message (type 11).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LinMessage {
    /// Application channel.
    pub channel: u16,
    /// Frame identifier (0..=0x3F).
    pub id: u8,
    /// Data length code.
    pub dlc: u8,
    /// Payload.
    pub data: [u8; 8],
    /// Frame slot state machine id.
    pub fsm_id: u8,
    /// Frame slot state machine state.
    pub fsm_state: u8,
    /// Header duration in 10 µs units.
    pub header_time: u8,
    /// Full frame duration in 10 µs units.
    pub full_time: u8,
    /// Checksum.
    pub crc: u16,
    /// Direction (`0` = Rx, `1` = Tx).
    pub dir: u8,
}

impl ObjectBody for LinMessage {
    const TYPES: &'static [u32] = &[11];

    fn decode(record: &[u8]) -> Result<Self> {
        let mut c = after_header(record, 52, "LIN message")?;
        let channel = c.u16("LIN message")?;
        let id = c.u8("LIN message")?;
        let dlc = c.u8("LIN message")?;
        let mut data = [0u8; 8];
        data.copy_from_slice(c.bytes(8, "LIN message")?);
        let fsm_id = c.u8("LIN message")?;
        let fsm_state = c.u8("LIN message")?;
        let header_time = c.u8("LIN message")?;
        let full_time = c.u8("LIN message")?;
        let crc = c.u16("LIN message")?;
        let dir = c.u8("LIN message")?;
        Ok(Self {
            channel,
            id,
            dlc,
            data,
            fsm_id,
            fsm_state,
            header_time,
            full_time,
            crc,
            dir,
        })
    }
}

/// A LIN checksum error (type 12); same layout as [`LinMessage`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LinCrcError {
    /// Application channel.
    pub channel: u16,
    /// Frame identifier.
    pub id: u8,
    /// Data length code.
    pub dlc: u8,
    /// Payload.
    pub data: [u8; 8],
    /// Frame slot state machine id.
    pub fsm_id: u8,
    /// Frame slot state machine state.
    pub fsm_state: u8,
    /// Header duration.
    pub header_time: u8,
    /// Full frame duration.
    pub full_time: u8,
    /// Checksum that was received.
    pub crc: u16,
    /// Direction.
    pub dir: u8,
}

impl ObjectBody for LinCrcError {
    const TYPES: &'static [u32] = &[12];

    fn decode(record: &[u8]) -> Result<Self> {
        let m = LinMessage::decode(record)?;
        Ok(Self {
            channel: m.channel,
            id: m.id,
            dlc: m.dlc,
            data: m.data,
            fsm_id: m.fsm_id,
            fsm_state: m.fsm_state,
            header_time: m.header_time,
            full_time: m.full_time,
            crc: m.crc,
            dir: m.dir,
        })
    }
}

/// A LIN DLC info record (type 13).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LinDlcInfo {
    /// Application channel.
    pub channel: u16,
    /// Frame identifier.
    pub id: u8,
    /// Detected data length code.
    pub dlc: u8,
}

body_fields!(LinDlcInfo, &[13], 36, "LIN DLC info", {
    channel: u16, id: u8, dlc: u8,
});

/// A LIN receive error (type 14).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LinReceiveError {
    /// Application channel.
    pub channel: u16,
    /// Frame identifier.
    pub id: u8,
    /// Data length code.
    pub dlc: u8,
    /// Frame slot state machine id.
    pub fsm_id: u8,
    /// Frame slot state machine state.
    pub fsm_state: u8,
    /// Header duration.
    pub header_time: u8,
    /// Full frame duration.
    pub full_time: u8,
    /// Reason for the error state.
    pub state_reason: u8,
    /// Byte that triggered the error.
    pub offending_byte: u8,
    /// Non-zero for a short frame.
    pub short_error: u8,
    /// Non-zero when the timeout happened during DLC detection.
    pub timeout_during_dlc_detection: u8,
}

body_fields!(LinReceiveError, &[14], 44, "LIN receive error", {
    channel: u16, id: u8, dlc: u8, fsm_id: u8, fsm_state: u8, header_time: u8,
    full_time: u8, state_reason: u8, offending_byte: u8, short_error: u8,
    timeout_during_dlc_detection: u8,
});

/// A LIN send error (type 15).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LinSendError {
    /// Application channel.
    pub channel: u16,
    /// Frame identifier.
    pub id: u8,
    /// Data length code.
    pub dlc: u8,
    /// Frame slot state machine id.
    pub fsm_id: u8,
    /// Frame slot state machine state.
    pub fsm_state: u8,
    /// Header duration.
    pub header_time: u8,
    /// Full frame duration.
    pub full_time: u8,
}

body_fields!(LinSendError, &[15], 40, "LIN send error", {
    channel: u16, id: u8, dlc: u8, fsm_id: u8, fsm_state: u8, header_time: u8,
    full_time: u8,
});

/// A LIN slave timeout (type 16).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LinSlaveTimeout {
    /// Application channel.
    pub channel: u16,
    /// Slave identifier.
    pub slave_id: u8,
    /// State the slave was in.
    pub state_id: u8,
    /// State that was expected.
    pub follow_state_id: u32,
}

body_fields!(LinSlaveTimeout, &[16], 40, "LIN slave timeout", {
    channel: u16, slave_id: u8, state_id: u8, follow_state_id: u32,
});

/// A LIN scheduler mode change (type 17).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LinSchedulerModeChange {
    /// Application channel.
    pub channel: u16,
    /// Previous mode.
    pub old_mode: u8,
    /// New mode.
    pub new_mode: u8,
    /// Previous slot.
    pub old_slot: u8,
    /// New slot.
    pub new_slot: u8,
    /// Non-zero when this is the first event after a wake-up.
    pub first_event_after_wake_up: u8,
}

body_fields!(LinSchedulerModeChange, &[17], 37, "LIN scheduler mode change", {
    channel: u16, old_mode: u8, new_mode: u8, old_slot: u8, new_slot: u8,
    first_event_after_wake_up: u8,
});

/// A LIN sync error (type 18).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LinSyncError {
    /// Application channel.
    pub channel: u16,
    /// Padding field.
    pub dummy: u16,
    /// The four measured time differences.
    pub time_diff: [u16; 4],
}

impl ObjectBody for LinSyncError {
    const TYPES: &'static [u32] = &[18];

    fn decode(record: &[u8]) -> Result<Self> {
        let mut c = after_header(record, 44, "LIN sync error")?;
        let channel = c.u16("LIN sync error")?;
        let dummy = c.u16("LIN sync error")?;
        let mut time_diff = [0u16; 4];
        for v in &mut time_diff {
            *v = c.u16("LIN sync error")?;
        }
        Ok(Self {
            channel,
            dummy,
            time_diff,
        })
    }
}

/// A LIN baudrate change (type 19).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LinBaudrateEvent {
    /// Application channel.
    pub channel: u16,
    /// Padding field.
    pub dummy: u16,
    /// Baudrate in bit/s.
    pub baudrate: i32,
}

body_fields!(LinBaudrateEvent, &[19], 40, "LIN baudrate", {
    channel: u16, dummy: u16, baudrate: i32,
});

/// A LIN sleep mode event (type 20).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LinSleepModeEvent {
    /// Application channel.
    pub channel: u16,
    /// Reason for the sleep.
    pub reason: u8,
    /// Flags.
    pub flags: u8,
}

body_fields!(LinSleepModeEvent, &[20], 36, "LIN sleep mode", {
    channel: u16, reason: u8, flags: u8,
});

/// A LIN wake-up event (type 21).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LinWakeupEvent {
    /// Application channel.
    pub channel: u16,
    /// Wake-up signal.
    pub signal: u8,
    /// Non-zero for an external wake-up.
    pub external: u8,
}

body_fields!(LinWakeupEvent, &[21], 36, "LIN wakeup", {
    channel: u16, signal: u8, external: u8,
});

/// A LIN checksum model record (type 42).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LinChecksumInfo {
    /// Application channel.
    pub channel: u16,
    /// Frame identifier.
    pub id: u8,
    /// Checksum model in use.
    pub checksum_model: u8,
}

body_fields!(LinChecksumInfo, &[42], 36, "LIN checksum info", {
    channel: u16, id: u8, checksum_model: u8,
});

/// A LIN spike event (type 43).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LinSpikeEvent {
    /// Application channel.
    pub channel: u16,
    /// Spike width.
    pub width: u32,
}

impl ObjectBody for LinSpikeEvent {
    const TYPES: &'static [u32] = &[43];

    fn decode(record: &[u8]) -> Result<Self> {
        let mut c = after_header(record, 40, "LIN spike")?;
        let channel = c.u16("LIN spike")?;
        c.skip(2, "LIN spike")?; // alignment padding
        let width = c.u32("LIN spike")?;
        Ok(Self { channel, width })
    }
}

/// LIN bus statistics (type 54).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct LinStatistic {
    /// Application channel.
    pub channel: u16,
    /// Bus load as a fraction (0.0..1.0).
    pub bus_load: f64,
    /// Bursts seen.
    pub bursts_total: u32,
    /// Bursts that overran.
    pub bursts_overrun: u32,
    /// Frames sent.
    pub frames_sent: u32,
    /// Frames received.
    pub frames_received: u32,
    /// Frames left unanswered.
    pub frames_unanswered: u32,
}

impl ObjectBody for LinStatistic {
    const TYPES: &'static [u32] = &[54];

    fn decode(record: &[u8]) -> Result<Self> {
        let mut c = after_header(record, 68, "LIN statistic")?;
        let channel = c.u16("LIN statistic")?;
        c.skip(6, "LIN statistic")?; // align the double to 8 bytes
        Ok(Self {
            channel,
            bus_load: c.f64("LIN statistic")?,
            bursts_total: c.u32("LIN statistic")?,
            bursts_overrun: c.u32("LIN statistic")?,
            frames_sent: c.u32("LIN statistic")?,
            frames_received: c.u32("LIN statistic")?,
            frames_unanswered: c.u32("LIN statistic")?,
        })
    }
}

/// A LIN message with per-byte timestamps (type 57).
///
/// The nested `VBLLINDatabyteTimestampEvent` occupies the first 112 bytes after
/// the object header; only the payload and the trailing scalars are exposed
/// here, the rest stays available in the raw record.
#[derive(Debug, Clone, PartialEq)]
pub struct LinMessage2 {
    /// Application channel (inside the nested bus event).
    pub channel: u16,
    /// Frame identifier.
    pub id: u8,
    /// Data length code.
    pub dlc: u8,
    /// Payload.
    pub data: [u8; 8],
    /// Checksum.
    pub crc: u16,
    /// Direction.
    pub dir: u8,
    /// Response baudrate.
    pub resp_baudrate: u32,
    /// Exact header baudrate.
    pub exact_header_baudrate: f64,
}

impl ObjectBody for LinMessage2 {
    const TYPES: &'static [u32] = &[57];

    fn decode(record: &[u8]) -> Result<Self> {
        let mut c = after_header(record, 184, "LIN message 2")?;
        c.skip(12, "LIN message 2")?; // mSOF + mEventBaudrate
        let channel = c.u16("LIN message 2")?;
        c.skip(2 + 16 + 16 + 2 + 2 + 4, "LIN message 2")?; // rest of the nested events
        let id = c.u8("LIN message 2")?;
        let dlc = c.u8("LIN message 2")?;
        c.skip(1, "LIN message 2")?; // mChecksumModel
        let mut data = [0u8; 8];
        data.copy_from_slice(c.bytes(8, "LIN message 2")?);
        let crc = c.u16("LIN message 2")?;
        let dir = c.u8("LIN message 2")?;
        c.skip(7, "LIN message 2")?; // simulated, ETF, FSM, reserved
        let resp_baudrate = c.u32("LIN message 2")?;
        let exact_header_baudrate = c.f64("LIN message 2")?;
        Ok(Self {
            channel,
            id,
            dlc,
            data,
            crc,
            dir,
            resp_baudrate,
            exact_header_baudrate,
        })
    }
}

/// A LIN send error with timing details (type 58).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct LinSendError2 {
    /// Application channel (inside the nested bus event).
    pub channel: u16,
    /// Frame identifier.
    pub id: u8,
    /// Data length code.
    pub dlc: u8,
    /// End of header timestamp.
    pub eoh: u64,
    /// Exact header baudrate.
    pub exact_header_baudrate: f64,
}

impl ObjectBody for LinSendError2 {
    const TYPES: &'static [u32] = &[58];

    fn decode(record: &[u8]) -> Result<Self> {
        let mut c = after_header(record, 104, "LIN send error 2")?;
        c.skip(12, "LIN send error 2")?; // mSOF + mEventBaudrate
        let channel = c.u16("LIN send error 2")?;
        c.skip(2 + 16 + 16 + 2 + 2, "LIN send error 2")?; // synch field event tail
        let id = c.u8("LIN send error 2")?;
        let dlc = c.u8("LIN send error 2")?;
        c.skip(1 + 1, "LIN send error 2")?; // checksum model + reserved
        let eoh = c.u64("LIN send error 2")?;
        c.skip(12, "LIN send error 2")?; // isETF, FSM, reserved, reserved2
        let exact_header_baudrate = c.f64("LIN send error 2")?;
        Ok(Self {
            channel,
            id,
            dlc,
            eoh,
            exact_header_baudrate,
        })
    }
}

/// A LIN sync error with timing details (type 59).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LinSyncError2 {
    /// Application channel (inside the nested bus event).
    pub channel: u16,
    /// The four measured time differences.
    pub time_diff: [u16; 4],
}

impl ObjectBody for LinSyncError2 {
    const TYPES: &'static [u32] = &[59];

    fn decode(record: &[u8]) -> Result<Self> {
        let mut c = after_header(record, 72, "LIN sync error 2")?;
        c.skip(12, "LIN sync error 2")?; // mSOF + mEventBaudrate
        let channel = c.u16("LIN sync error 2")?;
        c.skip(2 + 16 + 16, "LIN sync error 2")?; // synch break and delimiter
        let mut time_diff = [0u16; 4];
        for v in &mut time_diff {
            *v = c.u16("LIN sync error 2")?;
        }
        Ok(Self { channel, time_diff })
    }
}

/// A LIN checksum error with timing details (type 60).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct LinCrcError2 {
    /// Application channel (inside the nested bus event).
    pub channel: u16,
    /// Frame identifier.
    pub id: u8,
    /// Data length code.
    pub dlc: u8,
    /// Payload.
    pub data: [u8; 8],
    /// Checksum that was received.
    pub crc: u16,
    /// Direction.
    pub dir: u8,
    /// Exact header baudrate.
    pub exact_header_baudrate: f64,
}

impl ObjectBody for LinCrcError2 {
    const TYPES: &'static [u32] = &[60];

    fn decode(record: &[u8]) -> Result<Self> {
        let mut c = after_header(record, 184, "LIN CRC error 2")?;
        c.skip(12, "LIN CRC error 2")?; // mSOF + mEventBaudrate
        let channel = c.u16("LIN CRC error 2")?;
        c.skip(2 + 16 + 16 + 2 + 2 + 4, "LIN CRC error 2")?; // nested event tail
        let id = c.u8("LIN CRC error 2")?;
        let dlc = c.u8("LIN CRC error 2")?;
        c.skip(1, "LIN CRC error 2")?; // checksum model
        let mut data = [0u8; 8];
        data.copy_from_slice(c.bytes(8, "LIN CRC error 2")?);
        let crc = c.u16("LIN CRC error 2")?;
        let dir = c.u8("LIN CRC error 2")?;
        c.skip(15, "LIN CRC error 2")?; // fsm, simulated, reserved, baudrates
        let exact_header_baudrate = c.f64("LIN CRC error 2")?;
        Ok(Self {
            channel,
            id,
            dlc,
            data,
            crc,
            dir,
            exact_header_baudrate,
        })
    }
}

/// A LIN receive error with timing details (type 61).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct LinReceiveError2 {
    /// Application channel (inside the nested bus event).
    pub channel: u16,
    /// Frame identifier.
    pub id: u8,
    /// Data length code.
    pub dlc: u8,
    /// Payload.
    pub data: [u8; 8],
    /// Reason for the error state.
    pub state_reason: u8,
    /// Byte that triggered the error.
    pub offending_byte: u8,
    /// Exact header baudrate.
    pub exact_header_baudrate: f64,
}

impl ObjectBody for LinReceiveError2 {
    const TYPES: &'static [u32] = &[61];

    fn decode(record: &[u8]) -> Result<Self> {
        let mut c = after_header(record, 184, "LIN receive error 2")?;
        c.skip(12, "LIN receive error 2")?; // mSOF + mEventBaudrate
        let channel = c.u16("LIN receive error 2")?;
        c.skip(2 + 16 + 16 + 2 + 2 + 4, "LIN receive error 2")?; // nested event tail
        let id = c.u8("LIN receive error 2")?;
        let dlc = c.u8("LIN receive error 2")?;
        c.skip(1, "LIN receive error 2")?; // checksum model
        let mut data = [0u8; 8];
        data.copy_from_slice(c.bytes(8, "LIN receive error 2")?);
        c.skip(4, "LIN receive error 2")?; // fsm, short error, timeout, isETF
        let state_reason = c.u8("LIN receive error 2")?;
        let offending_byte = c.u8("LIN receive error 2")?;
        c.skip(14, "LIN receive error 2")?; // hasDatabytes, baudrate, reserved
        let exact_header_baudrate = c.f64("LIN receive error 2")?;
        Ok(Self {
            channel,
            id,
            dlc,
            data,
            state_reason,
            offending_byte,
            exact_header_baudrate,
        })
    }
}

/// A LIN wake-up event with bus timing (type 62).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LinWakeupEvent2 {
    /// Application channel (inside the nested bus event).
    pub channel: u16,
    /// Start-of-frame timestamp.
    pub sof: u64,
    /// Length info.
    pub length_info: u8,
    /// Wake-up signal.
    pub signal: u8,
    /// Non-zero for an external wake-up.
    pub external: u8,
}

impl ObjectBody for LinWakeupEvent2 {
    const TYPES: &'static [u32] = &[62];

    fn decode(record: &[u8]) -> Result<Self> {
        let mut c = after_header(record, 52, "LIN wakeup 2")?;
        let sof = c.u64("LIN wakeup 2")?;
        c.skip(4, "LIN wakeup 2")?; // event baudrate
        let channel = c.u16("LIN wakeup 2")?;
        c.skip(2, "LIN wakeup 2")?; // reserved
        Ok(Self {
            channel,
            sof,
            length_info: c.u8("LIN wakeup 2")?,
            signal: c.u8("LIN wakeup 2")?,
            external: c.u8("LIN wakeup 2")?,
        })
    }
}

/// A LIN spike event with bus timing (type 63).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LinSpikeEvent2 {
    /// Application channel (inside the nested bus event).
    pub channel: u16,
    /// Start-of-frame timestamp.
    pub sof: u64,
    /// Spike width.
    pub width: u32,
    /// Non-zero for an internal spike.
    pub internal: u8,
}

impl ObjectBody for LinSpikeEvent2 {
    const TYPES: &'static [u32] = &[63];

    fn decode(record: &[u8]) -> Result<Self> {
        let mut c = after_header(record, 56, "LIN spike 2")?;
        let sof = c.u64("LIN spike 2")?;
        c.skip(4, "LIN spike 2")?; // event baudrate
        let channel = c.u16("LIN spike 2")?;
        c.skip(2, "LIN spike 2")?; // reserved
        let width = c.u32("LIN spike 2")?;
        let internal = c.u8("LIN spike 2")?;
        Ok(Self {
            channel,
            sof,
            width,
            internal,
        })
    }
}

/// A LIN long-dominant-signal event (type 64).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LinLongDomSignal {
    /// Application channel (inside the nested bus event).
    pub channel: u16,
    /// Start-of-frame timestamp.
    pub sof: u64,
    /// Signal type.
    pub signal_type: u8,
}

impl ObjectBody for LinLongDomSignal {
    const TYPES: &'static [u32] = &[64];

    fn decode(record: &[u8]) -> Result<Self> {
        let mut c = after_header(record, 52, "LIN long dominant signal")?;
        let sof = c.u64("LIN long dominant signal")?;
        c.skip(4, "LIN long dominant signal")?;
        let channel = c.u16("LIN long dominant signal")?;
        c.skip(2, "LIN long dominant signal")?;
        let signal_type = c.u8("LIN long dominant signal")?;
        Ok(Self {
            channel,
            sof,
            signal_type,
        })
    }
}

/// A LIN long-dominant-signal event with a length (type 75).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LinLongDomSignal2 {
    /// Application channel (inside the nested bus event).
    pub channel: u16,
    /// Start-of-frame timestamp.
    pub sof: u64,
    /// Signal type.
    pub signal_type: u8,
    /// Measured length.
    pub length: u64,
}

impl ObjectBody for LinLongDomSignal2 {
    const TYPES: &'static [u32] = &[75];

    fn decode(record: &[u8]) -> Result<Self> {
        let mut c = after_header(record, 64, "LIN long dominant signal 2")?;
        let sof = c.u64("LIN long dominant signal 2")?;
        c.skip(4, "LIN long dominant signal 2")?;
        let channel = c.u16("LIN long dominant signal 2")?;
        c.skip(2, "LIN long dominant signal 2")?;
        let signal_type = c.u8("LIN long dominant signal 2")?;
        c.skip(7, "LIN long dominant signal 2")?;
        let length = c.u64("LIN long dominant signal 2")?;
        Ok(Self {
            channel,
            sof,
            signal_type,
            length,
        })
    }
}

/// A LIN unexpected wake-up (type 87).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LinUnexpectedWakeup {
    /// Application channel (inside the nested bus event).
    pub channel: u16,
    /// Start-of-frame timestamp.
    pub sof: u64,
    /// Measured width.
    pub width: u64,
    /// Wake-up signal.
    pub signal: u8,
}

impl ObjectBody for LinUnexpectedWakeup {
    const TYPES: &'static [u32] = &[87];

    fn decode(record: &[u8]) -> Result<Self> {
        let mut c = after_header(record, 64, "LIN unexpected wakeup")?;
        let sof = c.u64("LIN unexpected wakeup")?;
        c.skip(4, "LIN unexpected wakeup")?;
        let channel = c.u16("LIN unexpected wakeup")?;
        c.skip(2, "LIN unexpected wakeup")?;
        let width = c.u64("LIN unexpected wakeup")?;
        let signal = c.u8("LIN unexpected wakeup")?;
        Ok(Self {
            channel,
            sof,
            width,
            signal,
        })
    }
}

/// A LIN short or slow response (type 88).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinShortOrSlowResponse {
    /// Application channel (inside the nested bus event).
    pub channel: u16,
    /// Number of response bytes that were seen.
    pub number_of_resp_bytes: u32,
    /// The response bytes.
    pub resp_bytes: Vec<u8>,
    /// Non-zero for a slow response.
    pub slow_response: u8,
    /// Non-zero when a break interrupted the response.
    pub interrupted_by_break: u8,
}

impl ObjectBody for LinShortOrSlowResponse {
    const TYPES: &'static [u32] = &[88];

    fn decode(record: &[u8]) -> Result<Self> {
        let mut c = after_header(record, 160, "LIN short or slow response")?;
        c.skip(12, "LIN short or slow response")?;
        let channel = c.u16("LIN short or slow response")?;
        c.skip(2 + 16 + 16 + 2 + 2 + 4, "LIN short or slow response")?;
        let number_of_resp_bytes = c.u32("LIN short or slow response")?;
        let resp_bytes = c.bytes(9, "LIN short or slow response")?.to_vec();
        let slow_response = c.u8("LIN short or slow response")?;
        let interrupted_by_break = c.u8("LIN short or slow response")?;
        Ok(Self {
            channel,
            number_of_resp_bytes,
            resp_bytes,
            slow_response,
            interrupted_by_break,
        })
    }
}

/// A LIN disturbance event (type 89).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LinDisturbanceEvent {
    /// Application channel.
    pub channel: u16,
    /// Frame identifier.
    pub id: u8,
    /// Identifier of the disturbing frame.
    pub disturbing_frame_id: u8,
    /// Disturbance type.
    pub disturbance_type: u32,
    /// Byte index of the disturbance.
    pub byte_index: u32,
    /// Bit index of the disturbance.
    pub bit_index: u32,
    /// Bit offset in sixteenths of a bit.
    pub bit_offset_in_sixteenth_bits: u32,
    /// Length in sixteenths of a bit.
    pub disturbance_length_in_sixteenth_bits: u32,
}

body_fields!(LinDisturbanceEvent, &[89], 56, "LIN disturbance", {
    channel: u16, id: u8, disturbing_frame_id: u8, disturbance_type: u32,
    byte_index: u32, bit_index: u32, bit_offset_in_sixteenth_bits: u32,
    disturbance_length_in_sixteenth_bits: u32,
});

/// A LIN short or slow response with timing details (type 105).
#[derive(Debug, Clone, PartialEq)]
pub struct LinShortOrSlowResponse2 {
    /// Application channel (inside the nested bus event).
    pub channel: u16,
    /// Number of response bytes that were seen.
    pub number_of_resp_bytes: u32,
    /// The response bytes.
    pub resp_bytes: Vec<u8>,
    /// Non-zero for a slow response.
    pub slow_response: u8,
    /// Exact header baudrate.
    pub exact_header_baudrate: f64,
}

impl ObjectBody for LinShortOrSlowResponse2 {
    const TYPES: &'static [u32] = &[105];

    fn decode(record: &[u8]) -> Result<Self> {
        let mut c = after_header(record, 176, "LIN short or slow response 2")?;
        c.skip(12, "LIN short or slow response 2")?;
        let channel = c.u16("LIN short or slow response 2")?;
        c.skip(2 + 16 + 16 + 2 + 2 + 4, "LIN short or slow response 2")?;
        let number_of_resp_bytes = c.u32("LIN short or slow response 2")?;
        let resp_bytes = c.bytes(9, "LIN short or slow response 2")?.to_vec();
        let slow_response = c.u8("LIN short or slow response 2")?;
        c.skip(2, "LIN short or slow response 2")?; // interrupted, reserved
        let exact_header_baudrate = c.f64("LIN short or slow response 2")?;
        Ok(Self {
            channel,
            number_of_resp_bytes,
            resp_bytes,
            slow_response,
            exact_header_baudrate,
        })
    }
}

// ------------------------------------------------- Ethernet, WLAN and AFDX

/// A WLAN frame (type 93).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WlanFrame {
    /// Application channel.
    pub channel: u16,
    /// Frame flags.
    pub flags: u16,
    /// Direction.
    pub dir: u8,
    /// Radio channel.
    pub radio_channel: u8,
    /// Signal strength.
    pub signal_strength: i16,
    /// Signal quality.
    pub signal_quality: u16,
    /// Frame bytes.
    pub frame: Vec<u8>,
}

impl ObjectBody for WlanFrame {
    const TYPES: &'static [u32] = &[93];

    fn decode(record: &[u8]) -> Result<Self> {
        let mut c = after_header(record, 0x30, "WLAN frame")?;
        let channel = c.u16("WLAN frame")?;
        let flags = c.u16("WLAN frame")?;
        let dir = c.u8("WLAN frame")?;
        let radio_channel = c.u8("WLAN frame")?;
        let signal_strength = c.i16("WLAN frame")?;
        let signal_quality = c.u16("WLAN frame")?;
        let frame_length = c.u16("WLAN frame")? as usize;
        Ok(Self {
            channel,
            flags,
            dir,
            radio_channel,
            signal_strength,
            signal_quality,
            frame: payload_at(record, 0x30, frame_length, "WLAN frame")?,
        })
    }
}

/// WLAN statistics (type 94).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WlanStatistic {
    /// Application channel.
    pub channel: u16,
    /// Flags.
    pub flags: u16,
    /// Received packets.
    pub rx_packet_count: u32,
    /// Received bytes.
    pub rx_byte_count: u32,
    /// Transmitted packets.
    pub tx_packet_count: u32,
    /// Transmitted bytes.
    pub tx_byte_count: u32,
    /// Collisions.
    pub collision_count: u32,
    /// Errors.
    pub error_count: u32,
}

body_fields!(WlanStatistic, &[94], 60, "WLAN statistic", {
    channel: u16, flags: u16, rx_packet_count: u32, rx_byte_count: u32,
    tx_packet_count: u32, tx_byte_count: u32, collision_count: u32, error_count: u32,
});

/// An AFDX frame (type 97).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AfdxFrame {
    /// Source MAC address.
    pub source_address: [u8; 6],
    /// Application channel.
    pub channel: u16,
    /// Destination MAC address.
    pub destination_address: [u8; 6],
    /// Direction.
    pub dir: u16,
    /// Ether type.
    pub ether_type: u16,
    /// VLAN tag protocol id.
    pub tpid: u16,
    /// VLAN tag control information.
    pub tci: u16,
    /// Ethernet channel.
    pub eth_channel: u8,
    /// AFDX flags.
    pub afdx_flags: u16,
    /// Bandwidth allocation gap in µs.
    pub bag_usec: u32,
    /// Payload bytes.
    pub payload: Vec<u8>,
}

impl ObjectBody for AfdxFrame {
    const TYPES: &'static [u32] = &[97];

    fn decode(record: &[u8]) -> Result<Self> {
        let mut c = after_header(record, 0x48, "AFDX frame")?;
        let mut source_address = [0u8; 6];
        source_address.copy_from_slice(c.bytes(6, "AFDX frame")?);
        let channel = c.u16("AFDX frame")?;
        let mut destination_address = [0u8; 6];
        destination_address.copy_from_slice(c.bytes(6, "AFDX frame")?);
        let dir = c.u16("AFDX frame")?;
        let ether_type = c.u16("AFDX frame")?;
        let tpid = c.u16("AFDX frame")?;
        let tci = c.u16("AFDX frame")?;
        let eth_channel = c.u8("AFDX frame")?;
        c.skip(1, "AFDX frame")?; // alignment padding
        let afdx_flags = c.u16("AFDX frame")?;
        c.skip(2, "AFDX frame")?; // alignment padding
        let bag_usec = c.u32("AFDX frame")?;
        let payload_length = c.u16("AFDX frame")? as usize;
        Ok(Self {
            source_address,
            channel,
            destination_address,
            dir,
            ether_type,
            tpid,
            tci,
            eth_channel,
            afdx_flags,
            bag_usec,
            payload: payload_at(record, 0x48, payload_length, "AFDX frame")?,
        })
    }
}

/// AFDX statistics (type 98).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AfdxStatistic {
    /// Application channel.
    pub channel: u16,
    /// Flags.
    pub flags: u16,
    /// Received packets.
    pub rx_packet_count: u32,
    /// Received bytes.
    pub rx_byte_count: u32,
    /// Transmitted packets.
    pub tx_packet_count: u32,
    /// Transmitted bytes.
    pub tx_byte_count: u32,
    /// Collisions.
    pub collision_count: u32,
    /// Errors.
    pub error_count: u32,
    /// Dropped redundant packets.
    pub dropped_redundant_packet_count: u32,
    /// Redundancy errors.
    pub redundant_error_packet_count: u32,
    /// Integrity errors.
    pub integrity_error_packet_count: u32,
    /// Average period, ms.
    pub avrg_period_msec: u32,
    /// Average jitter, µs.
    pub avrg_jitter_usec: u32,
    /// Virtual link id.
    pub vl_id: u32,
    /// Measurement duration.
    pub stat_duration: u32,
}

body_fields!(AfdxStatistic, &[98], 88, "AFDX statistic", {
    channel: u16, flags: u16, rx_packet_count: u32, rx_byte_count: u32,
    tx_packet_count: u32, tx_byte_count: u32, collision_count: u32, error_count: u32,
    dropped_redundant_packet_count: u32, redundant_error_packet_count: u32,
    integrity_error_packet_count: u32, avrg_period_msec: u32, avrg_jitter_usec: u32,
    vl_id: u32, stat_duration: u32,
});

/// An Ethernet receive error (type 102).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EthernetRxError {
    /// Structure length as written by the producer.
    pub struct_length: u16,
    /// Application channel.
    pub channel: u16,
    /// Direction.
    pub dir: u16,
    /// Hardware channel.
    pub hardware_channel: u16,
    /// Frame checksum.
    pub fcs: u32,
    /// Frame data length.
    pub frame_data_length: u16,
    /// Error flags.
    pub error: u32,
    /// The frame bytes.
    pub frame: Vec<u8>,
}

impl ObjectBody for EthernetRxError {
    const TYPES: &'static [u32] = &[102];

    fn decode(record: &[u8]) -> Result<Self> {
        let mut c = after_header(record, 0x38, "Ethernet RX error")?;
        let struct_length = c.u16("Ethernet RX error")?;
        let channel = c.u16("Ethernet RX error")?;
        let dir = c.u16("Ethernet RX error")?;
        let hardware_channel = c.u16("Ethernet RX error")?;
        let fcs = c.u32("Ethernet RX error")?;
        let frame_data_length = c.u16("Ethernet RX error")?;
        c.skip(2, "Ethernet RX error")?; // reserved
        let error = c.u32("Ethernet RX error")?;
        Ok(Self {
            struct_length,
            channel,
            dir,
            hardware_channel,
            fcs,
            frame_data_length,
            error,
            frame: payload_at(
                record,
                0x38,
                frame_data_length as usize,
                "Ethernet RX error",
            )?,
        })
    }
}

/// An Ethernet link status record (type 103).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EthernetStatus {
    /// Application channel.
    pub channel: u16,
    /// Flags.
    pub flags: u16,
    /// Link status.
    pub link_status: u8,
    /// PHY type.
    pub ethernet_phy: u8,
    /// Duplex mode.
    pub duplex: u8,
    /// MDI mode.
    pub mdi: u8,
    /// Connector type.
    pub connector: u8,
    /// Clock mode.
    pub clock_mode: u8,
    /// Number of pairs.
    pub pairs: u8,
    /// Hardware channel.
    pub hardware_channel: u8,
    /// Bitrate in bit/s.
    pub bitrate: u32,
}

body_fields!(EthernetStatus, &[103], 48, "Ethernet status", {
    channel: u16, flags: u16, link_status: u8, ethernet_phy: u8, duplex: u8, mdi: u8,
    connector: u8, clock_mode: u8, pairs: u8, hardware_channel: u8, bitrate: u32,
});

/// AFDX line status (type 106).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AfdxStatus {
    /// Application channel.
    pub channel: u16,
    /// Status of line A, as raw bytes.
    pub status_a: Vec<u8>,
    /// Status of line B, as raw bytes.
    pub status_b: Vec<u8>,
}

impl ObjectBody for AfdxStatus {
    const TYPES: &'static [u32] = &[106];

    fn decode(record: &[u8]) -> Result<Self> {
        let mut c = after_header(record, 34, "AFDX status")?;
        let channel = c.u16("AFDX status")?;
        let rest = record.len().saturating_sub(34);
        let half = rest / 2;
        Ok(Self {
            channel,
            status_a: payload_at(record, 34, half, "AFDX status")?,
            status_b: payload_at(record, 34 + half, half, "AFDX status")?,
        })
    }
}

/// AFDX bus statistics (type 107).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AfdxBusStatistic {
    /// Application channel.
    pub channel: u16,
    /// Flags.
    pub flags: u16,
    /// Measurement duration.
    pub stat_duration: u32,
    /// Received packets (hardware).
    pub rx_packet_count_hw: u32,
    /// Transmitted packets (hardware).
    pub tx_packet_count_hw: u32,
    /// Receive errors (hardware).
    pub rx_error_count_hw: u32,
    /// Transmit errors (hardware).
    pub tx_error_count_hw: u32,
    /// Received bytes (hardware).
    pub rx_bytes_hw: u32,
    /// Transmitted bytes (hardware).
    pub tx_bytes_hw: u32,
    /// Received packets.
    pub rx_packet_count: u32,
    /// Transmitted packets.
    pub tx_packet_count: u32,
    /// Dropped packets.
    pub dropped_packet_count: u32,
    /// Invalid packets.
    pub invalid_packet_count: u32,
    /// Lost packets.
    pub lost_packet_count: u32,
    /// Line.
    pub line: u8,
    /// Link status.
    pub link_status: u8,
    /// Link speed.
    pub link_speed: u16,
    /// Link-lost counter.
    pub link_lost: u16,
}

body_fields!(AfdxBusStatistic, &[107], 74, "AFDX bus statistic", {
    channel: u16, flags: u16, stat_duration: u32, rx_packet_count_hw: u32,
    tx_packet_count_hw: u32, rx_error_count_hw: u32, tx_error_count_hw: u32,
    rx_bytes_hw: u32, tx_bytes_hw: u32, rx_packet_count: u32, tx_packet_count: u32,
    dropped_packet_count: u32, invalid_packet_count: u32, lost_packet_count: u32,
    line: u8, link_status: u8, link_speed: u16, link_lost: u16,
});

/// An AFDX error event (type 109).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AfdxErrorEvent {
    /// Application channel.
    pub channel: u16,
    /// Error level.
    pub error_level: u16,
    /// Source identifier.
    pub source_identifier: u32,
    /// Error text, NUL padded.
    pub error_text: Vec<u8>,
    /// Error attributes, NUL padded.
    pub error_attributes: Vec<u8>,
}

impl ObjectBody for AfdxErrorEvent {
    const TYPES: &'static [u32] = &[109];

    fn decode(record: &[u8]) -> Result<Self> {
        const TEXT_LEN: usize = 512;
        let mut c = after_header(record, 40, "AFDX error event")?;
        let channel = c.u16("AFDX error event")?;
        let error_level = c.u16("AFDX error event")?;
        let source_identifier = c.u32("AFDX error event")?;
        Ok(Self {
            channel,
            error_level,
            source_identifier,
            error_text: payload_at(record, 40, TEXT_LEN, "AFDX error event")?,
            error_attributes: payload_at(record, 40 + TEXT_LEN, TEXT_LEN, "AFDX error event")?,
        })
    }
}

/// Ethernet statistics (type 114).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EthernetStatistic {
    /// Application channel.
    pub channel: u16,
    /// Received packets (hardware).
    pub rx_ok_hw: u64,
    /// Transmitted packets (hardware).
    pub tx_ok_hw: u64,
    /// Receive errors (hardware).
    pub rx_error_hw: u64,
    /// Transmit errors (hardware).
    pub tx_error_hw: u64,
    /// Received bytes (hardware).
    pub rx_bytes_hw: u64,
    /// Transmitted bytes (hardware).
    pub tx_bytes_hw: u64,
    /// Receive buffer overruns (hardware).
    pub rx_no_buffer_hw: u64,
    /// Signal quality indicator.
    pub sqi: i16,
    /// Hardware channel.
    pub hardware_channel: u16,
}

impl ObjectBody for EthernetStatistic {
    const TYPES: &'static [u32] = &[114];

    fn decode(record: &[u8]) -> Result<Self> {
        let mut c = after_header(record, 96, "Ethernet statistic")?;
        let channel = c.u16("Ethernet statistic")?;
        c.skip(6, "Ethernet statistic")?; // align the u64 counters
        Ok(Self {
            channel,
            rx_ok_hw: c.u64("Ethernet statistic")?,
            tx_ok_hw: c.u64("Ethernet statistic")?,
            rx_error_hw: c.u64("Ethernet statistic")?,
            tx_error_hw: c.u64("Ethernet statistic")?,
            rx_bytes_hw: c.u64("Ethernet statistic")?,
            tx_bytes_hw: c.u64("Ethernet statistic")?,
            rx_no_buffer_hw: c.u64("Ethernet statistic")?,
            sqi: c.i16("Ethernet statistic")?,
            hardware_channel: c.u16("Ethernet statistic")?,
        })
    }
}

/// An extended Ethernet frame (types 120 and 121).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EthernetFrameEx {
    /// Structure length as written by the producer.
    pub struct_length: u16,
    /// Frame flags.
    pub flags: u16,
    /// Application channel.
    pub channel: u16,
    /// Hardware channel.
    pub hardware_channel: u16,
    /// Frame duration.
    pub frame_duration: u64,
    /// Frame checksum.
    pub frame_checksum: u32,
    /// Direction.
    pub dir: u16,
    /// Frame length.
    pub frame_length: u16,
    /// Frame handle.
    pub frame_handle: u32,
    /// The frame bytes.
    pub frame: Vec<u8>,
}

impl ObjectBody for EthernetFrameEx {
    const TYPES: &'static [u32] = &[120, 121];

    fn decode(record: &[u8]) -> Result<Self> {
        let mut c = after_header(record, 0x40, "Ethernet frame ex")?;
        let struct_length = c.u16("Ethernet frame ex")?;
        let flags = c.u16("Ethernet frame ex")?;
        let channel = c.u16("Ethernet frame ex")?;
        let hardware_channel = c.u16("Ethernet frame ex")?;
        let frame_duration = c.u64("Ethernet frame ex")?;
        let frame_checksum = c.u32("Ethernet frame ex")?;
        let dir = c.u16("Ethernet frame ex")?;
        let frame_length = c.u16("Ethernet frame ex")?;
        let frame_handle = c.u32("Ethernet frame ex")?;
        Ok(Self {
            struct_length,
            flags,
            channel,
            hardware_channel,
            frame_duration,
            frame_checksum,
            dir,
            frame_length,
            frame_handle,
            frame: payload_at(record, 0x40, frame_length as usize, "Ethernet frame ex")?,
        })
    }
}

/// An extended Ethernet error (types 122 and 123).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EthernetErrorEx {
    /// Structure length as written by the producer.
    pub struct_length: u16,
    /// Frame flags.
    pub flags: u16,
    /// Application channel.
    pub channel: u16,
    /// Hardware channel.
    pub hardware_channel: u16,
    /// Frame duration.
    pub frame_duration: u64,
    /// Frame checksum.
    pub frame_checksum: u32,
    /// Direction.
    pub dir: u16,
    /// Frame length.
    pub frame_length: u16,
    /// Frame handle.
    pub frame_handle: u32,
    /// Error flags.
    pub error: u32,
    /// The frame bytes.
    pub frame: Vec<u8>,
}

impl ObjectBody for EthernetErrorEx {
    const TYPES: &'static [u32] = &[122, 123];

    fn decode(record: &[u8]) -> Result<Self> {
        let mut c = after_header(record, 0x40, "Ethernet error ex")?;
        let struct_length = c.u16("Ethernet error ex")?;
        let flags = c.u16("Ethernet error ex")?;
        let channel = c.u16("Ethernet error ex")?;
        let hardware_channel = c.u16("Ethernet error ex")?;
        let frame_duration = c.u64("Ethernet error ex")?;
        let frame_checksum = c.u32("Ethernet error ex")?;
        let dir = c.u16("Ethernet error ex")?;
        let frame_length = c.u16("Ethernet error ex")?;
        let frame_handle = c.u32("Ethernet error ex")?;
        let error = c.u32("Ethernet error ex")?;
        Ok(Self {
            struct_length,
            flags,
            channel,
            hardware_channel,
            frame_duration,
            frame_checksum,
            dir,
            frame_length,
            frame_handle,
            error,
            frame: payload_at(record, 0x40, frame_length as usize, "Ethernet error ex")?,
        })
    }
}

// ---------------------------------------------------------------- FlexRay

/// A FlexRay data frame (type 29).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlexRayData {
    /// Application channel.
    pub channel: u16,
    /// Multiplexer value.
    pub mux: u8,
    /// Payload length in bytes.
    pub len: u8,
    /// Message (frame) identifier.
    pub message_id: u16,
    /// Header CRC.
    pub crc: u16,
    /// Direction.
    pub dir: u8,
    /// Payload, up to 12 bytes.
    pub data: Vec<u8>,
}

impl ObjectBody for FlexRayData {
    const TYPES: &'static [u32] = &[29];

    fn decode(record: &[u8]) -> Result<Self> {
        let mut c = after_header(record, 0x38, "FlexRay data")?;
        let channel = c.u16("FlexRay data")?;
        let mux = c.u8("FlexRay data")?;
        let len = c.u8("FlexRay data")?;
        let message_id = c.u16("FlexRay data")?;
        let crc = c.u16("FlexRay data")?;
        let dir = c.u8("FlexRay data")?;
        c.skip(1 + 2, "FlexRay data")?; // dummy1, dummy2
        let n = (len as usize).min(12);
        Ok(Self {
            channel,
            mux,
            len,
            message_id,
            crc,
            dir,
            data: c.bytes(n, "FlexRay data")?.to_vec(),
        })
    }
}

/// A FlexRay sync frame (type 30).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlexRaySync {
    /// Application channel.
    pub channel: u16,
    /// Multiplexer value.
    pub mux: u8,
    /// Payload length in bytes.
    pub len: u8,
    /// Message (frame) identifier.
    pub message_id: u16,
    /// Header CRC.
    pub crc: u16,
    /// Direction.
    pub dir: u8,
    /// Cycle number.
    pub cycle: u8,
    /// Payload, up to 11 bytes.
    pub data: Vec<u8>,
}

impl ObjectBody for FlexRaySync {
    const TYPES: &'static [u32] = &[30];

    fn decode(record: &[u8]) -> Result<Self> {
        let mut c = after_header(record, 0x38, "FlexRay sync")?;
        let channel = c.u16("FlexRay sync")?;
        let mux = c.u8("FlexRay sync")?;
        let len = c.u8("FlexRay sync")?;
        let message_id = c.u16("FlexRay sync")?;
        let crc = c.u16("FlexRay sync")?;
        let dir = c.u8("FlexRay sync")?;
        c.skip(1 + 2, "FlexRay sync")?; // dummy1, dummy2
        let n = (len as usize).min(11);
        let data = c.bytes(n, "FlexRay sync")?.to_vec();
        let cycle = c.u8("FlexRay sync")?;
        Ok(Self {
            channel,
            mux,
            len,
            message_id,
            crc,
            dir,
            cycle,
            data,
        })
    }
}

/// A FlexRay start-of-cycle record (type 40).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FlexRayStartCycle {
    /// Application channel.
    pub channel: u16,
    /// Structure version.
    pub version: u16,
    /// Channel mask.
    pub channel_mask: u16,
    /// Direction.
    pub dir: u8,
    /// Cycle number.
    pub cycle: u8,
    /// Client index.
    pub client_index: u32,
    /// Cluster number.
    pub cluster_no: u32,
    /// Network management vector length.
    pub nm_size: u16,
    /// Network management vector.
    pub nm_data: [u8; 12],
    /// Tag.
    pub tag: u32,
}

impl ObjectBody for FlexRayStartCycle {
    const TYPES: &'static [u32] = &[40];

    fn decode(record: &[u8]) -> Result<Self> {
        let mut c = after_header(record, 0x5a, "FlexRay start cycle")?;
        let channel = c.u16("FlexRay start cycle")?;
        let version = c.u16("FlexRay start cycle")?;
        let channel_mask = c.u16("FlexRay start cycle")?;
        let dir = c.u8("FlexRay start cycle")?;
        let cycle = c.u8("FlexRay start cycle")?;
        let client_index = c.u32("FlexRay start cycle")?;
        let cluster_no = c.u32("FlexRay start cycle")?;
        let nm_size = c.u16("FlexRay start cycle")?;
        let mut nm_data = [0u8; 12];
        nm_data.copy_from_slice(c.bytes(12, "FlexRay start cycle")?);
        c.skip(2, "FlexRay start cycle")?; // alignment padding
        let tag = c.u32("FlexRay start cycle")?;
        Ok(Self {
            channel,
            version,
            channel_mask,
            dir,
            cycle,
            client_index,
            cluster_no,
            nm_size,
            nm_data,
            tag,
        })
    }
}

/// A FlexRay V6 frame (type 41).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlexRayMessage {
    /// Application channel.
    pub channel: u16,
    /// Direction.
    pub dir: u8,
    /// Low time.
    pub low_time: u8,
    /// FPGA tick.
    pub fpga_tick: u32,
    /// FPGA tick overflow counter.
    pub fpga_tick_overflow: u32,
    /// Client index.
    pub client_index: u32,
    /// Cluster time.
    pub cluster_time: u32,
    /// Frame identifier.
    pub frame_id: u16,
    /// Header CRC.
    pub header_crc: u16,
    /// Frame state flags.
    pub frame_state: u16,
    /// Payload length in bytes.
    pub length: u8,
    /// Cycle number.
    pub cycle: u8,
    /// Header bit mask.
    pub header_bit_mask: u8,
    /// Payload, up to 64 bytes.
    pub data: Vec<u8>,
}

impl ObjectBody for FlexRayMessage {
    const TYPES: &'static [u32] = &[41];

    fn decode(record: &[u8]) -> Result<Self> {
        let mut c = after_header(record, 0x40, "FlexRay message")?;
        let channel = c.u16("FlexRay message")?;
        let dir = c.u8("FlexRay message")?;
        let low_time = c.u8("FlexRay message")?;
        let fpga_tick = c.u32("FlexRay message")?;
        let fpga_tick_overflow = c.u32("FlexRay message")?;
        let client_index = c.u32("FlexRay message")?;
        let cluster_time = c.u32("FlexRay message")?;
        let frame_id = c.u16("FlexRay message")?;
        let header_crc = c.u16("FlexRay message")?;
        let frame_state = c.u16("FlexRay message")?;
        let length = c.u8("FlexRay message")?;
        let cycle = c.u8("FlexRay message")?;
        let header_bit_mask = c.u8("FlexRay message")?;
        c.skip(1 + 2, "FlexRay message")?; // reserved
        let n = (length as usize).min(64);
        Ok(Self {
            channel,
            dir,
            low_time,
            fpga_tick,
            fpga_tick_overflow,
            client_index,
            cluster_time,
            frame_id,
            header_crc,
            frame_state,
            length,
            cycle,
            header_bit_mask,
            data: c.bytes(n, "FlexRay message")?.to_vec(),
        })
    }
}

/// A FlexRay status record (type 45).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FlexRayVfrStatus {
    /// Application channel.
    pub channel: u16,
    /// Structure version.
    pub version: u16,
    /// Channel mask.
    pub channel_mask: u16,
    /// Cycle number.
    pub cycle: u8,
    /// Client index.
    pub client_index: u32,
    /// Cluster number.
    pub cluster_no: u32,
    /// Wake-up status.
    pub wus: u32,
    /// Communication controller sync state.
    pub cc_sync_state: u32,
    /// Tag.
    pub tag: u32,
}

impl ObjectBody for FlexRayVfrStatus {
    const TYPES: &'static [u32] = &[45];

    fn decode(record: &[u8]) -> Result<Self> {
        let mut c = after_header(record, 0x40, "FlexRay status")?;
        let channel = c.u16("FlexRay status")?;
        let version = c.u16("FlexRay status")?;
        let channel_mask = c.u16("FlexRay status")?;
        let cycle = c.u8("FlexRay status")?;
        c.skip(1, "FlexRay status")?; // alignment padding
        let client_index = c.u32("FlexRay status")?;
        let cluster_no = c.u32("FlexRay status")?;
        let wus = c.u32("FlexRay status")?;
        let cc_sync_state = c.u32("FlexRay status")?;
        let tag = c.u32("FlexRay status")?;
        Ok(Self {
            channel,
            version,
            channel_mask,
            cycle,
            client_index,
            cluster_no,
            wus,
            cc_sync_state,
            tag,
        })
    }
}

/// A FlexRay error record (type 47).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FlexRayError {
    /// Application channel.
    pub channel: u16,
    /// Structure version.
    pub version: u16,
    /// Channel mask.
    pub channel_mask: u16,
    /// Cycle number.
    pub cycle: u8,
    /// Client index.
    pub client_index: u32,
    /// Cluster number.
    pub cluster_no: u32,
    /// Tag.
    pub tag: u32,
}

impl ObjectBody for FlexRayError {
    const TYPES: &'static [u32] = &[47];

    fn decode(record: &[u8]) -> Result<Self> {
        let mut c = after_header(record, 0x46, "FlexRay error")?;
        let channel = c.u16("FlexRay error")?;
        let version = c.u16("FlexRay error")?;
        let channel_mask = c.u16("FlexRay error")?;
        let cycle = c.u8("FlexRay error")?;
        c.skip(1, "FlexRay error")?; // alignment padding
        let client_index = c.u32("FlexRay error")?;
        let cluster_no = c.u32("FlexRay error")?;
        let tag = c.u32("FlexRay error")?;
        Ok(Self {
            channel,
            version,
            channel_mask,
            cycle,
            client_index,
            cluster_no,
            tag,
        })
    }
}

/// A FlexRay status event (type 48).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FlexRayStatusEvent {
    /// Application channel.
    pub channel: u16,
    /// Structure version.
    pub version: u16,
    /// Status type.
    pub status_type: u16,
    /// First information mask.
    pub info_mask1: u16,
    /// Second information mask.
    pub info_mask2: u16,
    /// Third information mask.
    pub info_mask3: u16,
}

body_fields!(FlexRayStatusEvent, &[48], 0x2c, "FlexRay status event", {
    channel: u16, version: u16, status_type: u16, info_mask1: u16, info_mask2: u16,
    info_mask3: u16,
});

/// A FlexRay V6 start-of-cycle event (type 49).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FlexRayStartCycleEvent {
    /// Application channel.
    pub channel: u16,
    /// Direction.
    pub dir: u8,
    /// Low time.
    pub low_time: u8,
    /// FPGA tick.
    pub fpga_tick: u32,
    /// FPGA tick overflow counter.
    pub fpga_tick_overflow: u32,
    /// Client index.
    pub client_index: u32,
    /// Cluster time.
    pub cluster_time: u32,
    /// Cycle data bytes.
    pub cycle_data: [u8; 2],
}

impl ObjectBody for FlexRayStartCycleEvent {
    const TYPES: &'static [u32] = &[49];

    fn decode(record: &[u8]) -> Result<Self> {
        let mut c = after_header(record, 0x38, "FlexRay start cycle event")?;
        let channel = c.u16("FlexRay start cycle event")?;
        let dir = c.u8("FlexRay start cycle event")?;
        let low_time = c.u8("FlexRay start cycle event")?;
        let fpga_tick = c.u32("FlexRay start cycle event")?;
        let fpga_tick_overflow = c.u32("FlexRay start cycle event")?;
        let client_index = c.u32("FlexRay start cycle event")?;
        let cluster_time = c.u32("FlexRay start cycle event")?;
        let mut cycle_data = [0u8; 2];
        cycle_data.copy_from_slice(c.bytes(2, "FlexRay start cycle event")?);
        Ok(Self {
            channel,
            dir,
            low_time,
            fpga_tick,
            fpga_tick_overflow,
            client_index,
            cluster_time,
            cycle_data,
        })
    }
}

/// A FlexRay received message (type 50).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlexRayReceiveMsg {
    /// Application channel.
    pub channel: u16,
    /// Structure version.
    pub version: u16,
    /// Channel mask.
    pub channel_mask: u16,
    /// Direction.
    pub dir: u8,
    /// Client index.
    pub client_index: u32,
    /// Cluster number.
    pub cluster_no: u32,
    /// Frame identifier.
    pub frame_id: u16,
    /// First header CRC.
    pub header_crc1: u16,
    /// Second header CRC.
    pub header_crc2: u16,
    /// Byte count.
    pub byte_count: u16,
    /// Number of valid payload bytes.
    pub data_count: u16,
    /// Cycle number.
    pub cycle: u8,
    /// Tag.
    pub tag: u32,
    /// Frame flags.
    pub frame_flags: u32,
    /// Application parameter.
    pub app_parameter: u32,
    /// Payload.
    pub data: Vec<u8>,
}

impl ObjectBody for FlexRayReceiveMsg {
    const TYPES: &'static [u32] = &[50];

    fn decode(record: &[u8]) -> Result<Self> {
        let mut c = after_header(record, 0x4c, "FlexRay receive message")?;
        let channel = c.u16("FlexRay receive message")?;
        let version = c.u16("FlexRay receive message")?;
        let channel_mask = c.u16("FlexRay receive message")?;
        let dir = c.u8("FlexRay receive message")?;
        c.skip(1, "FlexRay receive message")?; // alignment padding
        let client_index = c.u32("FlexRay receive message")?;
        let cluster_no = c.u32("FlexRay receive message")?;
        let frame_id = c.u16("FlexRay receive message")?;
        let header_crc1 = c.u16("FlexRay receive message")?;
        let header_crc2 = c.u16("FlexRay receive message")?;
        let byte_count = c.u16("FlexRay receive message")?;
        let data_count = c.u16("FlexRay receive message")?;
        let cycle = c.u8("FlexRay receive message")?;
        c.skip(1, "FlexRay receive message")?; // alignment padding
        let tag = c.u32("FlexRay receive message")?;
        c.skip(4, "FlexRay receive message")?; // mData
        let frame_flags = c.u32("FlexRay receive message")?;
        let app_parameter = c.u32("FlexRay receive message")?;
        let n = (data_count as usize).min(254);
        Ok(Self {
            channel,
            version,
            channel_mask,
            dir,
            client_index,
            cluster_no,
            frame_id,
            header_crc1,
            header_crc2,
            byte_count,
            data_count,
            cycle,
            tag,
            frame_flags,
            app_parameter,
            data: c.bytes(n, "FlexRay receive message")?.to_vec(),
        })
    }
}

/// A FlexRay received message with extended timing (type 66).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlexRayReceiveMsgEx {
    /// Application channel.
    pub channel: u16,
    /// Structure version.
    pub version: u16,
    /// Channel mask.
    pub channel_mask: u16,
    /// Direction.
    pub dir: u16,
    /// Client index.
    pub client_index: u32,
    /// Cluster number.
    pub cluster_no: u32,
    /// Frame identifier.
    pub frame_id: u16,
    /// Number of valid payload bytes.
    pub data_count: u16,
    /// Cycle number.
    pub cycle: u16,
    /// Tag.
    pub tag: u32,
    /// Frame flags.
    pub frame_flags: u32,
    /// Application parameter.
    pub app_parameter: u32,
    /// Frame CRC.
    pub frame_crc: u32,
    /// Frame length in ns.
    pub frame_length_ns: u32,
    /// PDU offset.
    pub pdu_offset: u16,
    /// BLF log mask.
    pub blf_log_mask: u16,
    /// Payload.
    pub data: Vec<u8>,
}

impl ObjectBody for FlexRayReceiveMsgEx {
    const TYPES: &'static [u32] = &[66];

    fn decode(record: &[u8]) -> Result<Self> {
        let mut c = after_header(record, 0x74, "FlexRay receive message ex")?;
        let channel = c.u16("FlexRay receive message ex")?;
        let version = c.u16("FlexRay receive message ex")?;
        let channel_mask = c.u16("FlexRay receive message ex")?;
        let dir = c.u16("FlexRay receive message ex")?;
        let client_index = c.u32("FlexRay receive message ex")?;
        let cluster_no = c.u32("FlexRay receive message ex")?;
        let frame_id = c.u16("FlexRay receive message ex")?;
        c.skip(2 + 2, "FlexRay receive message ex")?; // header CRCs
        c.skip(2, "FlexRay receive message ex")?; // byte count
        let data_count = c.u16("FlexRay receive message ex")?;
        let cycle = c.u16("FlexRay receive message ex")?;
        let tag = c.u32("FlexRay receive message ex")?;
        c.skip(4, "FlexRay receive message ex")?; // mData
        let frame_flags = c.u32("FlexRay receive message ex")?;
        let app_parameter = c.u32("FlexRay receive message ex")?;
        let frame_crc = c.u32("FlexRay receive message ex")?;
        let frame_length_ns = c.u32("FlexRay receive message ex")?;
        c.skip(2, "FlexRay receive message ex")?; // frame id 1
        let pdu_offset = c.u16("FlexRay receive message ex")?;
        let blf_log_mask = c.u16("FlexRay receive message ex")?;
        c.skip(2 + 24, "FlexRay receive message ex")?; // reserved word and array
        let n = (data_count as usize).min(254);
        Ok(Self {
            channel,
            version,
            channel_mask,
            dir,
            client_index,
            cluster_no,
            frame_id,
            data_count,
            cycle,
            tag,
            frame_flags,
            app_parameter,
            frame_crc,
            frame_length_ns,
            pdu_offset,
            blf_log_mask,
            data: c.bytes(n, "FlexRay receive message ex")?.to_vec(),
        })
    }
}

// ------------------------------------------------------- A429 and J1708

/// An ARINC 429 word (type 113).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct A429Message {
    /// The four raw word bytes.
    pub a429_data: [u8; 4],
    /// Application channel.
    pub channel: u16,
    /// Direction.
    pub dir: u8,
    /// Bus bitrate in bit/s.
    pub bitrate: u32,
    /// Reason for a decode error, zero when the word is valid.
    pub err_reason: i32,
    /// Bit position of the error.
    pub err_position: u16,
    /// Gap to the previous word.
    pub frame_gap: u64,
    /// Frame length.
    pub frame_length: u32,
    /// Message control word.
    pub msg_ctrl: u16,
    /// Cycle time in µs.
    pub cycle_time: u32,
    /// Error flags.
    pub error: u32,
    /// Bit length of the last bit.
    pub bit_len_of_last_bit: u32,
}

impl ObjectBody for A429Message {
    const TYPES: &'static [u32] = &[113];

    fn decode(record: &[u8]) -> Result<Self> {
        let mut c = after_header(record, 0x54, "A429 message")?;
        let mut a429_data = [0u8; 4];
        a429_data.copy_from_slice(c.bytes(4, "A429 message")?);
        let channel = c.u16("A429 message")?;
        let dir = c.u8("A429 message")?;
        c.skip(1, "A429 message")?; // reserved
        let bitrate = c.u32("A429 message")?;
        let err_reason = c.i32("A429 message")?;
        let err_position = c.u16("A429 message")?;
        c.skip(6, "A429 message")?; // alignment padding
        let frame_gap = c.u64("A429 message")?;
        let frame_length = c.u32("A429 message")?;
        let msg_ctrl = c.u16("A429 message")?;
        c.skip(2, "A429 message")?; // alignment padding
        let cycle_time = c.u32("A429 message")?;
        let error = c.u32("A429 message")?;
        let bit_len_of_last_bit = c.u32("A429 message")?;
        Ok(Self {
            a429_data,
            channel,
            dir,
            bitrate,
            err_reason,
            err_position,
            frame_gap,
            frame_length,
            msg_ctrl,
            cycle_time,
            error,
            bit_len_of_last_bit,
        })
    }
}

/// An ARINC 429 error event (type 110).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct A429Error {
    /// Application channel.
    pub channel: u16,
    /// Error type.
    pub error_type: u16,
    /// Source identifier.
    pub source_identifier: u32,
    /// Reason for the error.
    pub err_reason: u32,
    /// Error text, NUL padded.
    pub error_text: Vec<u8>,
    /// Error attributes, NUL padded.
    pub error_attributes: Vec<u8>,
}

impl ObjectBody for A429Error {
    const TYPES: &'static [u32] = &[110];

    fn decode(record: &[u8]) -> Result<Self> {
        const TEXT_LEN: usize = 512;
        let mut c = after_header(record, 0x2c, "A429 error")?;
        let channel = c.u16("A429 error")?;
        let error_type = c.u16("A429 error")?;
        let source_identifier = c.u32("A429 error")?;
        let err_reason = c.u32("A429 error")?;
        Ok(Self {
            channel,
            error_type,
            source_identifier,
            err_reason,
            error_text: payload_at(record, 0x2c, TEXT_LEN, "A429 error")?,
            error_attributes: payload_at(record, 0x2c + TEXT_LEN, TEXT_LEN, "A429 error")?,
        })
    }
}

/// ARINC 429 line status (type 111).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct A429Status {
    /// Application channel.
    pub channel: u16,
    /// Direction.
    pub dir: u8,
    /// Parity mode.
    pub parity: u16,
    /// Minimum gap.
    pub min_gap: u32,
    /// Current bitrate.
    pub bitrate: u32,
    /// Minimum bitrate.
    pub min_bitrate: u32,
    /// Maximum bitrate.
    pub max_bitrate: u32,
}

impl ObjectBody for A429Status {
    const TYPES: &'static [u32] = &[111];

    fn decode(record: &[u8]) -> Result<Self> {
        let mut c = after_header(record, 0x38, "A429 status")?;
        let channel = c.u16("A429 status")?;
        let dir = c.u8("A429 status")?;
        c.skip(1, "A429 status")?; // alignment padding
        let parity = c.u16("A429 status")?;
        c.skip(2, "A429 status")?; // alignment padding
        Ok(Self {
            channel,
            dir,
            parity,
            min_gap: c.u32("A429 status")?,
            bitrate: c.u32("A429 status")?,
            min_bitrate: c.u32("A429 status")?,
            max_bitrate: c.u32("A429 status")?,
        })
    }
}

/// ARINC 429 bus statistics (type 112).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct A429BusStatistic {
    /// Application channel.
    pub channel: u16,
    /// Direction.
    pub dir: u8,
    /// Bus load in per mille.
    pub bus_load: u32,
    /// Words transferred.
    pub data_total: u32,
    /// Errors seen.
    pub error_total: u32,
    /// Current bitrate.
    pub bitrate: u32,
    /// Parity errors.
    pub parity_errors: u16,
    /// Bitrate errors.
    pub bitrate_errors: u16,
    /// Gap errors.
    pub gap_errors: u16,
    /// Line errors.
    pub line_errors: u16,
    /// Format errors.
    pub format_errors: u16,
    /// Duty-factor errors.
    pub duty_factor_errors: u16,
    /// Word-length errors.
    pub word_len_errors: u16,
    /// Coding errors.
    pub coding_errors: u16,
    /// Idle errors.
    pub idle_errors: u16,
    /// Level errors.
    pub level_errors: u16,
    /// Per-label word counts, 256 entries.
    pub label_count: Vec<u16>,
}

impl ObjectBody for A429BusStatistic {
    const TYPES: &'static [u32] = &[112];

    fn decode(record: &[u8]) -> Result<Self> {
        let mut c = after_header(record, 0x48, "A429 bus statistic")?;
        let channel = c.u16("A429 bus statistic")?;
        let dir = c.u8("A429 bus statistic")?;
        c.skip(1, "A429 bus statistic")?; // alignment padding
        let bus_load = c.u32("A429 bus statistic")?;
        let data_total = c.u32("A429 bus statistic")?;
        let error_total = c.u32("A429 bus statistic")?;
        let bitrate = c.u32("A429 bus statistic")?;
        let parity_errors = c.u16("A429 bus statistic")?;
        let bitrate_errors = c.u16("A429 bus statistic")?;
        let gap_errors = c.u16("A429 bus statistic")?;
        let line_errors = c.u16("A429 bus statistic")?;
        let format_errors = c.u16("A429 bus statistic")?;
        let duty_factor_errors = c.u16("A429 bus statistic")?;
        let word_len_errors = c.u16("A429 bus statistic")?;
        let coding_errors = c.u16("A429 bus statistic")?;
        let idle_errors = c.u16("A429 bus statistic")?;
        let level_errors = c.u16("A429 bus statistic")?;
        let mut label_count = Vec::with_capacity(256);
        for _ in 0..256 {
            label_count.push(c.u16("A429 bus statistic")?);
        }
        Ok(Self {
            channel,
            dir,
            bus_load,
            data_total,
            error_total,
            bitrate,
            parity_errors,
            bitrate_errors,
            gap_errors,
            line_errors,
            format_errors,
            duty_factor_errors,
            word_len_errors,
            coding_errors,
            idle_errors,
            level_errors,
            label_count,
        })
    }
}

/// A J1708 message (types 55 and 56).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct J1708Message {
    /// Application channel.
    pub channel: u16,
    /// Direction.
    pub dir: u8,
    /// Error flags.
    pub error: u16,
    /// Payload length.
    pub size: u8,
    /// Payload, up to 255 bytes.
    pub data: Vec<u8>,
}

impl ObjectBody for J1708Message {
    const TYPES: &'static [u32] = &[55, 56];

    fn decode(record: &[u8]) -> Result<Self> {
        let mut c = after_header(record, 0x27, "J1708 message")?;
        let channel = c.u16("J1708 message")?;
        let dir = c.u8("J1708 message")?;
        c.skip(1, "J1708 message")?; // alignment padding
        let error = c.u16("J1708 message")?;
        let size = c.u8("J1708 message")?;
        let n = (size as usize).min(255);
        Ok(Self {
            channel,
            dir,
            error,
            size,
            data: c.bytes(n, "J1708 message")?.to_vec(),
        })
    }
}

// -------------------------------------------- general and bookkeeping events

/// A GPS position sample (type 46).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct GpsEvent {
    /// Flags.
    pub flags: u32,
    /// Application channel.
    pub channel: u16,
    /// Latitude in degrees.
    pub latitude: f64,
    /// Longitude in degrees.
    pub longitude: f64,
    /// Altitude in metres.
    pub altitude: f64,
    /// Speed.
    pub speed: f64,
    /// Course in degrees.
    pub course: f64,
}

impl ObjectBody for GpsEvent {
    const TYPES: &'static [u32] = &[46];

    fn decode(record: &[u8]) -> Result<Self> {
        let mut c = after_header(record, 0x50, "GPS event")?;
        let flags = c.u32("GPS event")?;
        let channel = c.u16("GPS event")?;
        c.skip(2, "GPS event")?; // reserved
        Ok(Self {
            flags,
            channel,
            latitude: c.f64("GPS event")?,
            longitude: c.f64("GPS event")?,
            altitude: c.f64("GPS event")?,
            speed: c.f64("GPS event")?,
            course: c.f64("GPS event")?,
        })
    }
}

/// A real-time clock sample (type 51).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RealtimeClock {
    /// Clock value.
    pub time: u64,
    /// Offset of the logging clock.
    pub logging_offset: u64,
}

body_fields!(RealtimeClock, &[51], 48, "realtime clock", {
    time: u64, logging_offset: u64,
});

/// A K-Line status event (type 99).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KLineStatusEvent {
    /// Status type.
    pub status_type: u16,
    /// Length of the data field.
    pub data_len: u16,
    /// Port.
    pub port: u32,
    /// The three data words.
    pub data: [u64; 3],
}

impl ObjectBody for KLineStatusEvent {
    const TYPES: &'static [u32] = &[99];

    fn decode(record: &[u8]) -> Result<Self> {
        let mut c = after_header(record, 0x48, "K-Line status")?;
        let status_type = c.u16("K-Line status")?;
        let data_len = c.u16("K-Line status")?;
        let port = c.u32("K-Line status")?;
        c.skip(4, "K-Line status")?; // reserved
        let mut data = [0u64; 3];
        for v in &mut data {
            *v = c.u64("K-Line status")?;
        }
        Ok(Self {
            status_type,
            data_len,
            port,
            data,
        })
    }
}

/// The start of a data-loss interval (type 125).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DataLostBegin {
    /// Identifier of the queue that lost events.
    pub queue_identifier: u32,
}

body_fields!(DataLostBegin, &[125], 36, "data lost begin", {
    queue_identifier: u32,
});

/// The end of a data-loss interval (type 126).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DataLostEnd {
    /// Identifier of the queue that lost events.
    pub queue_identifier: u32,
    /// Timestamp of the first lost event.
    pub first_object_lost_timestamp: u64,
    /// Number of events that were lost.
    pub number_of_lost_events: u32,
}

impl ObjectBody for DataLostEnd {
    const TYPES: &'static [u32] = &[126];

    fn decode(record: &[u8]) -> Result<Self> {
        let mut c = after_header(record, 0x34, "data lost end")?;
        let queue_identifier = c.u32("data lost end")?;
        c.skip(4, "data lost end")?; // alignment padding
        Ok(Self {
            queue_identifier,
            first_object_lost_timestamp: c.u64("data lost end")?,
            number_of_lost_events: c.u32("data lost end")?,
        })
    }
}

/// A queue high-water mark (type 127).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WaterMarkEvent {
    /// State of the queue.
    pub queue_state: u32,
}

body_fields!(WaterMarkEvent, &[127], 36, "water mark", {
    queue_state: u32,
});

/// A serial port event (type 90).
///
/// The record carries the raw bytes plus a parallel array of per-byte
/// timestamps, both length-prefixed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SerialEvent {
    /// Flags.
    pub flags: u32,
    /// Port number.
    pub port: u32,
    /// Baudrate in bit/s.
    pub baudrate: u32,
    /// The received or transmitted bytes.
    pub data: Vec<u8>,
    /// Timestamps, eight bytes per byte of `data`.
    pub timestamps: Vec<u8>,
}

impl ObjectBody for SerialEvent {
    const TYPES: &'static [u32] = &[90];

    fn decode(record: &[u8]) -> Result<Self> {
        let mut c = after_header(record, 0x38, "serial event")?;
        let flags = c.u32("serial event")?;
        let port = c.u32("serial event")?;
        let baudrate = c.u32("serial event")?;
        c.skip(4, "serial event")?; // reserved
        let data_length = c.u32("serial event")? as usize;
        let timestamp_length = c.u32("serial event")? as usize;
        let data = payload_at(record, 0x40, data_length, "serial event")?;
        let timestamps = payload_at(record, 0x40 + data_length, timestamp_length, "serial event")?;
        Ok(Self {
            flags,
            port,
            baudrate,
            data,
            timestamps,
        })
    }
}

/// An application trigger (type 5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AppTrigger {
    /// Pre-trigger time.
    pub pre_trigger_time: u64,
    /// Post-trigger time.
    pub post_trigger_time: u64,
    /// Application channel.
    pub channel: u16,
    /// Flags.
    pub flags: u16,
    /// Application specific field.
    pub app_specific2: u32,
}

body_fields!(AppTrigger, &[5], 56, "application trigger", {
    pre_trigger_time: u64, post_trigger_time: u64, channel: u16, flags: u16,
    app_specific2: u32,
});

/// A global marker (type 96).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GlobalMarker {
    /// Object type this marker comments on.
    pub commented_event_type: u32,
    /// Foreground colour.
    pub foreground_color: u32,
    /// Background colour.
    pub background_color: u32,
    /// Non-zero when the marker can be relocated.
    pub is_relocatable: u8,
    /// Group name.
    pub group_name: Vec<u8>,
    /// Marker name.
    pub marker_name: Vec<u8>,
    /// Description.
    pub description: Vec<u8>,
}

impl ObjectBody for GlobalMarker {
    const TYPES: &'static [u32] = &[96];

    fn decode(record: &[u8]) -> Result<Self> {
        let mut c = after_header(record, 0x3c, "global marker")?;
        let commented_event_type = c.u32("global marker")?;
        let foreground_color = c.u32("global marker")?;
        let background_color = c.u32("global marker")?;
        let is_relocatable = c.u8("global marker")?;
        c.skip(3, "global marker")?; // alignment padding
        let group_name_length = c.u32("global marker")? as usize;
        let marker_name_length = c.u32("global marker")? as usize;
        let description_length = c.u32("global marker")? as usize;
        let group_name = payload_at(record, 0x48, group_name_length, "global marker")?;
        let marker_name = payload_at(
            record,
            0x48 + group_name_length,
            marker_name_length,
            "global marker",
        )?;
        let description = payload_at(
            record,
            0x48 + group_name_length + marker_name_length,
            description_length,
            "global marker",
        )?;
        Ok(Self {
            commented_event_type,
            foreground_color,
            background_color,
            is_relocatable,
            group_name,
            marker_name,
            description,
        })
    }
}

/// A function bus declaration (type 124).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FunctionBus {
    /// Object type of the declaration.
    pub object_type: u32,
    /// VE type.
    pub ve_type: u32,
    /// Name.
    pub name: Vec<u8>,
    /// Payload.
    pub data: Vec<u8>,
}

impl ObjectBody for FunctionBus {
    const TYPES: &'static [u32] = &[124];

    fn decode(record: &[u8]) -> Result<Self> {
        let mut c = after_header(record, 0x2c, "function bus")?;
        let object_type = c.u32("function bus")?;
        let ve_type = c.u32("function bus")?;
        let name_length = c.u32("function bus")? as usize;
        let data_length = c.u32("function bus")? as usize;
        let name = payload_at(record, 0x30, name_length, "function bus")?;
        let data = payload_at(record, 0x30 + name_length, data_length, "function bus")?;
        Ok(Self {
            object_type,
            ve_type,
            name,
            data,
        })
    }
}

/// A trigger condition (type 128).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TriggerCondition {
    /// Trigger state.
    pub state: u32,
    /// Name of the trigger block.
    pub block_name: Vec<u8>,
    /// The condition expression.
    pub condition: Vec<u8>,
}

impl ObjectBody for TriggerCondition {
    const TYPES: &'static [u32] = &[128];

    fn decode(record: &[u8]) -> Result<Self> {
        let mut c = after_header(record, 0x28, "trigger condition")?;
        let state = c.u32("trigger condition")?;
        let name_length = c.u32("trigger condition")? as usize;
        let condition_length = c.u32("trigger condition")? as usize;
        let block_name = payload_at(record, 0x2c, name_length, "trigger condition")?;
        let condition = payload_at(
            record,
            0x2c + name_length,
            condition_length,
            "trigger condition",
        )?;
        Ok(Self {
            state,
            block_name,
            condition,
        })
    }
}

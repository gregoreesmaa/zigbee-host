//! Monitor & Test (MT) serial wire framing for Zigbee Network Processor (ZNP).
//!
//! Wire format:
//! `SOF (0xFE) | LEN (0..=250) | CMD0 (Type[7:5] | Subsys[4:0]) | CMD1 | PAYLOAD[LEN] | FCS`
//!
//! Where `FCS` is the bitwise XOR of `LEN`, `CMD0`, `CMD1`, and all `PAYLOAD` bytes.

use alloc::vec::Vec;

/// Start-of-frame delimiter byte.
pub const SOF: u8 = 0xFE;

/// Maximum MT frame payload length in bytes.
pub const MAX_PAYLOAD_LEN: usize = 250;

/// Minimum encoded frame length (`SOF + LEN + CMD0 + CMD1 + FCS`).
pub const MIN_FRAME_LEN: usize = 5;

/// Maximum encoded frame length (`MIN_FRAME_LEN + MAX_PAYLOAD_LEN`).
pub const MAX_FRAME_LEN: usize = MIN_FRAME_LEN + MAX_PAYLOAD_LEN;

/// Framing encode/decode errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameError {
    /// Payload exceeds [`MAX_PAYLOAD_LEN`] (250 bytes).
    PayloadTooLong(usize),
    /// Destination buffer is too small for the encoded frame.
    BufferTooSmall { required: usize, available: usize },
}

/// MT command type encoded in bits `[7:5]` of `CMD0`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum MtCmdType {
    /// Poll frame (`0x00`).
    Poll = 0x00,
    /// Synchronous request (`0x20`).
    Sreq = 0x20,
    /// Asynchronous request or indication (`0x40`).
    Areq = 0x40,
    /// Synchronous response (`0x60`).
    Srsp = 0x60,
}

impl MtCmdType {
    /// Decode command type from `CMD0` byte.
    #[inline]
    pub const fn from_cmd0(cmd0: u8) -> Option<Self> {
        match cmd0 & 0xE0 {
            0x00 => Some(Self::Poll),
            0x20 => Some(Self::Sreq),
            0x40 => Some(Self::Areq),
            0x60 => Some(Self::Srsp),
            _ => None,
        }
    }

    /// Return the shifted bits `[7:5]` representation.
    #[inline]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }
}

/// MT subsystem encoded in bits `[4:0]` of `CMD0`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MtSubsys {
    /// RPC error interface (`0x00`).
    RpcError,
    /// System interface (`0x01`).
    Sys,
    /// MAC interface (`0x02`).
    Mac,
    /// NWK interface (`0x03`).
    Nwk,
    /// Application Framework (`0x04`).
    Af,
    /// Zigbee Device Object (`0x05`).
    Zdo,
    /// Simple API (`0x06`).
    Sapi,
    /// Utility interface (`0x07`).
    Util,
    /// Application Configuration / BDB (`0x0F`).
    AppCnf,
    /// Green Power (`0x15`).
    Gp,
    /// Any other 5-bit subsystem identifier.
    Unknown(u8),
}

impl MtSubsys {
    /// Decode subsystem from the lower 5 bits of `CMD0`.
    #[inline]
    pub const fn from_cmd0(cmd0: u8) -> Self {
        Self::from_u8(cmd0 & 0x1F)
    }

    /// Decode subsystem from a raw 5-bit value.
    #[inline]
    pub const fn from_u8(raw: u8) -> Self {
        match raw & 0x1F {
            0x00 => Self::RpcError,
            0x01 => Self::Sys,
            0x02 => Self::Mac,
            0x03 => Self::Nwk,
            0x04 => Self::Af,
            0x05 => Self::Zdo,
            0x06 => Self::Sapi,
            0x07 => Self::Util,
            0x0F => Self::AppCnf,
            0x15 => Self::Gp,
            other => Self::Unknown(other),
        }
    }

    /// Encode subsystem as its 5-bit integer value.
    #[inline]
    pub const fn as_u8(self) -> u8 {
        match self {
            Self::RpcError => 0x00,
            Self::Sys => 0x01,
            Self::Mac => 0x02,
            Self::Nwk => 0x03,
            Self::Af => 0x04,
            Self::Zdo => 0x05,
            Self::Sapi => 0x06,
            Self::Util => 0x07,
            Self::AppCnf => 0x0F,
            Self::Gp => 0x15,
            Self::Unknown(v) => v & 0x1F,
        }
    }
}

/// Borrowed view of a decoded or outgoing MT serial frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MtFrameRef<'a> {
    pub cmd_type: MtCmdType,
    pub subsys: MtSubsys,
    pub cmd1: u8,
    pub payload: &'a [u8],
}

impl<'a> MtFrameRef<'a> {
    /// Construct a new borrowed MT frame.
    #[inline]
    pub const fn new(cmd_type: MtCmdType, subsys: MtSubsys, cmd1: u8, payload: &'a [u8]) -> Self {
        Self {
            cmd_type,
            subsys,
            cmd1,
            payload,
        }
    }

    /// Construct a borrowed synchronous request frame (`SREQ`).
    #[inline]
    pub const fn sreq(subsys: MtSubsys, cmd1: u8, payload: &'a [u8]) -> Self {
        Self::new(MtCmdType::Sreq, subsys, cmd1, payload)
    }

    /// Construct a borrowed synchronous response frame (`SRSP`).
    #[inline]
    pub const fn srsp(subsys: MtSubsys, cmd1: u8, payload: &'a [u8]) -> Self {
        Self::new(MtCmdType::Srsp, subsys, cmd1, payload)
    }

    /// Construct a borrowed asynchronous request or indication frame (`AREQ`).
    #[inline]
    pub const fn areq(subsys: MtSubsys, cmd1: u8, payload: &'a [u8]) -> Self {
        Self::new(MtCmdType::Areq, subsys, cmd1, payload)
    }

    /// Compute the `CMD0` header byte.
    #[inline]
    pub const fn cmd0(&self) -> u8 {
        self.cmd_type.as_u8() | self.subsys.as_u8()
    }

    /// Return total wire-encoded frame length in bytes.
    #[inline]
    pub const fn encoded_len(&self) -> usize {
        self.payload.len().saturating_add(MIN_FRAME_LEN)
    }

    /// Encode this frame into `out`, returning the number of bytes written.
    pub fn encode_into(&self, out: &mut [u8]) -> Result<usize, FrameError> {
        let payload_len = self.payload.len();
        if payload_len > MAX_PAYLOAD_LEN {
            return Err(FrameError::PayloadTooLong(payload_len));
        }
        let total = payload_len + MIN_FRAME_LEN;
        if out.len() < total {
            return Err(FrameError::BufferTooSmall {
                required: total,
                available: out.len(),
            });
        }

        let len_u8 = payload_len as u8;
        let cmd0 = self.cmd0();
        let fcs = xor_bytes(len_u8 ^ cmd0 ^ self.cmd1, self.payload);

        out[0] = SOF;
        out[1] = len_u8;
        out[2] = cmd0;
        out[3] = self.cmd1;
        out[4..4 + payload_len].copy_from_slice(self.payload);
        out[4 + payload_len] = fcs;

        Ok(total)
    }

    /// Allocate an owned [`MtFrame`] copy of this frame.
    #[inline]
    pub fn to_owned(&self) -> MtFrame {
        MtFrame {
            cmd_type: self.cmd_type,
            subsys: self.subsys,
            cmd1: self.cmd1,
            payload: self.payload.to_vec(),
        }
    }
}

/// Decoded or outgoing MT serial frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MtFrame {
    pub cmd_type: MtCmdType,
    pub subsys: MtSubsys,
    pub cmd1: u8,
    pub payload: Vec<u8>,
}

impl MtFrame {
    /// Construct a new MT frame.
    #[inline]
    pub fn new(cmd_type: MtCmdType, subsys: MtSubsys, cmd1: u8, payload: Vec<u8>) -> Self {
        Self {
            cmd_type,
            subsys,
            cmd1,
            payload,
        }
    }

    /// Construct a synchronous request frame (`SREQ`).
    #[inline]
    pub fn sreq(subsys: MtSubsys, cmd1: u8, payload: Vec<u8>) -> Self {
        Self::new(MtCmdType::Sreq, subsys, cmd1, payload)
    }

    /// Construct a synchronous response frame (`SRSP`).
    #[inline]
    pub fn srsp(subsys: MtSubsys, cmd1: u8, payload: Vec<u8>) -> Self {
        Self::new(MtCmdType::Srsp, subsys, cmd1, payload)
    }

    /// Construct an asynchronous request or indication frame (`AREQ`).
    #[inline]
    pub fn areq(subsys: MtSubsys, cmd1: u8, payload: Vec<u8>) -> Self {
        Self::new(MtCmdType::Areq, subsys, cmd1, payload)
    }

    /// Borrow this frame as an [`MtFrameRef`].
    #[inline]
    pub fn as_ref(&self) -> MtFrameRef<'_> {
        MtFrameRef::new(self.cmd_type, self.subsys, self.cmd1, &self.payload)
    }

    /// Compute the `CMD0` header byte.
    #[inline]
    pub const fn cmd0(&self) -> u8 {
        self.cmd_type.as_u8() | self.subsys.as_u8()
    }

    /// Return total wire-encoded frame length in bytes.
    #[inline]
    pub fn encoded_len(&self) -> usize {
        self.payload.len().saturating_add(MIN_FRAME_LEN)
    }

    /// Encode this frame into `out`, returning the number of bytes written.
    #[inline]
    pub fn encode_into(&self, out: &mut [u8]) -> Result<usize, FrameError> {
        self.as_ref().encode_into(out)
    }

    /// Fallible allocation-backed frame encoding.
    pub fn try_encode(&self) -> Result<Vec<u8>, FrameError> {
        let payload_len = self.payload.len();
        if payload_len > MAX_PAYLOAD_LEN {
            return Err(FrameError::PayloadTooLong(payload_len));
        }
        let mut buf = alloc::vec![0u8; payload_len + MIN_FRAME_LEN];
        self.encode_into(&mut buf)?;
        Ok(buf)
    }

    /// Infallible wire encoding into a freshly allocated `Vec<u8>`.
    ///
    /// If `self.payload.len() > MAX_PAYLOAD_LEN`, the payload is truncated to
    /// [`MAX_PAYLOAD_LEN`] bytes so this method never panics.
    pub fn encode(&self) -> Vec<u8> {
        let payload_len = self.payload.len().min(MAX_PAYLOAD_LEN);
        let payload = &self.payload[..payload_len];
        let len_u8 = payload_len as u8;
        let cmd0 = self.cmd0();
        let fcs = xor_bytes(len_u8 ^ cmd0 ^ self.cmd1, payload);

        let mut buf = Vec::with_capacity(payload_len + MIN_FRAME_LEN);
        buf.extend_from_slice(&[SOF, len_u8, cmd0, self.cmd1]);
        buf.extend_from_slice(payload);
        buf.push(fcs);
        buf
    }
}

/// Word-wide XOR fold over `bytes`, starting from `acc`.
#[inline]
fn xor_bytes(mut acc: u8, bytes: &[u8]) -> u8 {
    let (chunks, remainder) = bytes.as_chunks::<4>();
    let mut word = 0u32;
    for &chunk in chunks {
        word ^= u32::from_ne_bytes(chunk);
    }
    let folded = word ^ (word >> 16);
    acc ^= (folded ^ (folded >> 8)) as u8;
    for &b in remainder {
        acc ^= b;
    }
    acc
}

/// Compute XOR frame check sequence over `len`, `cmd0`, `cmd1`, and `payload`.
#[inline]
pub fn compute_fcs(len: u8, cmd0: u8, cmd1: u8, payload: &[u8]) -> u8 {
    xor_bytes(len ^ cmd0 ^ cmd1, payload)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DecoderState {
    WaitSof,
    ReadLen,
    ReadCmd0,
    ReadCmd1,
    ReadPayload,
    ReadFcs,
}

/// Zero-panic streaming MT frame decoder with automatic resynchronization.
///
/// Accepts arbitrary byte chunks or single bytes. On invalid length, invalid
/// `CMD0` type, or FCS mismatch, the decoder searches the buffered bytes for
/// an embedded `SOF` (`0xFE`) and replays from there so a valid frame closely
/// following corrupted data is not lost.
#[derive(Debug, Clone)]
pub struct MtFrameDecoder {
    state: DecoderState,
    expected_len: usize,
    cmd0: u8,
    cmd1: u8,
    fcs: u8,
    payload: Vec<u8>,
    bad_fcs_count: u64,
    resync_count: u64,
}

impl Default for MtFrameDecoder {
    fn default() -> Self {
        Self::new()
    }
}

impl MtFrameDecoder {
    /// Create a new streaming decoder.
    pub fn new() -> Self {
        Self {
            state: DecoderState::WaitSof,
            expected_len: 0,
            cmd0: 0,
            cmd1: 0,
            fcs: 0,
            payload: Vec::new(),
            bad_fcs_count: 0,
            resync_count: 0,
        }
    }

    /// Reset parser state, discarding any partial frame.
    pub fn reset(&mut self) {
        self.state = DecoderState::WaitSof;
        self.expected_len = 0;
        self.cmd0 = 0;
        self.cmd1 = 0;
        self.fcs = 0;
        self.payload.clear();
    }

    /// Number of frames rejected due to an invalid FCS.
    #[inline]
    pub const fn bad_fcs_count(&self) -> u64 {
        self.bad_fcs_count
    }

    /// Number of resynchronization events triggered by invalid headers or bad FCS.
    #[inline]
    pub const fn resync_count(&self) -> u64 {
        self.resync_count
    }

    /// Feed a slice of bytes into the decoder, invoking `on_frame` with a
    /// borrowed [`MtFrameRef`] for each complete valid frame.
    ///
    /// Preserves the internal payload buffer capacity across frames so steady-state
    /// decoding performs zero heap allocations.
    pub fn feed_with<F: FnMut(MtFrameRef<'_>)>(&mut self, bytes: &[u8], mut on_frame: F) {
        self.feed_slice_with(bytes, &mut on_frame);
    }

    /// Feed a single byte into the decoder.
    pub fn push_byte(&mut self, byte: u8) -> Option<MtFrame> {
        let mut out = None;
        self.feed_with(&[byte], |frame| {
            if out.is_none() {
                out = Some(frame.to_owned());
            }
        });
        out
    }

    /// Feed a slice of bytes into the decoder, returning all complete valid frames.
    pub fn feed(&mut self, bytes: &[u8]) -> Vec<MtFrame> {
        let mut frames = Vec::new();
        self.feed_with(bytes, |frame| frames.push(frame.to_owned()));
        frames
    }

    fn feed_slice_with<F: FnMut(MtFrameRef<'_>)>(&mut self, mut rem: &[u8], on_frame: &mut F) {
        let mut replay_buf = [0u8; MAX_FRAME_LEN];
        let mut replay_pos = 0usize;
        let mut replay_len = 0usize;

        loop {
            let from_replay = replay_pos < replay_len;
            let src = if from_replay {
                &replay_buf[replay_pos..replay_len]
            } else if !rem.is_empty() {
                rem
            } else {
                break;
            };

            match self.state {
                DecoderState::WaitSof => {
                    if let Some(pos) = src.iter().position(|&b| b == SOF) {
                        self.state = DecoderState::ReadLen;
                        let advance = pos + 1;
                        if from_replay {
                            replay_pos += advance;
                        } else {
                            rem = &rem[advance..];
                        }
                    } else if from_replay {
                        replay_pos = replay_len;
                    } else {
                        break;
                    }
                }
                DecoderState::ReadPayload => {
                    let needed = self.expected_len.saturating_sub(self.payload.len());
                    let take = needed.min(src.len());
                    let chunk = &src[..take];
                    self.payload.extend_from_slice(chunk);
                    self.fcs = xor_bytes(self.fcs, chunk);
                    if from_replay {
                        replay_pos += take;
                    } else {
                        rem = &rem[take..];
                    }
                    if self.payload.len() >= self.expected_len {
                        self.state = DecoderState::ReadFcs;
                    }
                }
                _ => {
                    let byte = src[0];
                    if from_replay {
                        replay_pos += 1;
                    } else {
                        rem = &rem[1..];
                    }
                    if let Some(reconstructed_len) = self.feed_byte_step(byte, on_frame) {
                        if replay_pos < replay_len {
                            // Resync triggered mid-replay: all bytes since the current SOF
                            // already occupy replay_buf[start..replay_pos]. Rewind in-place.
                            let start = replay_pos.saturating_sub(reconstructed_len);
                            self.reset();
                            if let Some(off) = replay_buf[start..replay_pos]
                                .iter()
                                .position(|&b| b == SOF)
                            {
                                replay_pos = start + off;
                            }
                        } else {
                            // Replay buffer is empty or exhausted; reconstruct into it.
                            let len = self.fill_resync_buffer(byte, &mut replay_buf);
                            self.reset();
                            if let Some(pos) = replay_buf[..len].iter().position(|&b| b == SOF) {
                                replay_pos = pos;
                                replay_len = len;
                            } else {
                                replay_pos = 0;
                                replay_len = 0;
                            }
                        }
                    }
                }
            }
        }
    }

    /// Process a single non-bulk byte. Returns `Some(reconstructed_len)` when a
    /// resynchronization replay is required from the buffered bytes since `SOF`.
    fn feed_byte_step<F: FnMut(MtFrameRef<'_>)>(
        &mut self,
        byte: u8,
        on_frame: &mut F,
    ) -> Option<usize> {
        match self.state {
            DecoderState::WaitSof => {
                if byte == SOF {
                    self.state = DecoderState::ReadLen;
                }
                None
            }
            DecoderState::ReadLen => {
                if usize::from(byte) > MAX_PAYLOAD_LEN {
                    self.resync_count = self.resync_count.saturating_add(1);
                    if byte == SOF {
                        // Treat this byte as a fresh SOF.
                        self.state = DecoderState::ReadLen;
                    } else {
                        self.reset();
                    }
                } else {
                    self.expected_len = usize::from(byte);
                    self.fcs = byte;
                    self.state = DecoderState::ReadCmd0;
                }
                None
            }
            DecoderState::ReadCmd0 => {
                if MtCmdType::from_cmd0(byte).is_none() {
                    self.resync_count = self.resync_count.saturating_add(1);
                    Some(2)
                } else {
                    self.cmd0 = byte;
                    self.fcs ^= byte;
                    self.state = DecoderState::ReadCmd1;
                    None
                }
            }
            DecoderState::ReadCmd1 => {
                self.cmd1 = byte;
                self.fcs ^= byte;
                self.payload.clear();
                if self.expected_len == 0 {
                    self.state = DecoderState::ReadFcs;
                } else {
                    self.payload.reserve(self.expected_len);
                    self.state = DecoderState::ReadPayload;
                }
                None
            }
            DecoderState::ReadPayload => {
                self.fcs ^= byte;
                self.payload.push(byte);
                if self.payload.len() >= self.expected_len {
                    self.state = DecoderState::ReadFcs;
                }
                None
            }
            DecoderState::ReadFcs => {
                if byte == self.fcs {
                    if let Some(cmd_type) = MtCmdType::from_cmd0(self.cmd0) {
                        let subsys = MtSubsys::from_cmd0(self.cmd0);
                        let frame = MtFrameRef::new(cmd_type, subsys, self.cmd1, &self.payload);
                        on_frame(frame);
                        self.reset();
                        return None;
                    }
                }
                self.bad_fcs_count = self.bad_fcs_count.saturating_add(1);
                self.resync_count = self.resync_count.saturating_add(1);
                Some(4 + self.payload.len().min(MAX_PAYLOAD_LEN))
            }
        }
    }

    /// Reconstruct bytes received since the current `SOF` into `buf`, returning
    /// the number of bytes written.
    #[cold]
    fn fill_resync_buffer(&self, bad_byte: u8, buf: &mut [u8; MAX_FRAME_LEN]) -> usize {
        match self.state {
            DecoderState::ReadCmd0 => {
                buf[0] = self.expected_len as u8;
                buf[1] = bad_byte;
                2
            }
            DecoderState::ReadFcs => {
                buf[0] = self.expected_len as u8;
                buf[1] = self.cmd0;
                buf[2] = self.cmd1;
                let payload_len = self.payload.len().min(MAX_PAYLOAD_LEN);
                buf[3..3 + payload_len].copy_from_slice(&self.payload[..payload_len]);
                buf[3 + payload_len] = bad_byte;
                4 + payload_len
            }
            _ => 0,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn roundtrip_encode_decode_empty_payload() {
        let frame = MtFrame::sreq(MtSubsys::Sys, 0x01, Vec::new());
        let encoded = frame.encode();
        assert_eq!(encoded, vec![0xFE, 0x00, 0x21, 0x01, 0x20]);

        let mut dec = MtFrameDecoder::new();
        let decoded = dec.feed(&encoded);
        assert_eq!(decoded, vec![frame]);
        assert_eq!(dec.bad_fcs_count(), 0);
        assert_eq!(dec.resync_count(), 0);
    }

    #[test]
    fn roundtrip_max_250_byte_payload() {
        let payload: Vec<u8> = (0..MAX_PAYLOAD_LEN)
            .map(|i| (i as u8).wrapping_mul(3))
            .collect();
        let frame = MtFrame::areq(MtSubsys::Af, 0x81, payload);
        let mut buf = [0u8; MAX_FRAME_LEN];
        let written = frame.encode_into(&mut buf).expect("max payload fits");
        assert_eq!(written, MAX_FRAME_LEN);

        // Byte-by-byte fragmented feed.
        let mut dec = MtFrameDecoder::new();
        let mut got = None;
        for (idx, &b) in buf[..written].iter().enumerate() {
            let res = dec.push_byte(b);
            if idx + 1 < written {
                assert!(res.is_none());
            } else {
                got = res;
            }
        }
        assert_eq!(got, Some(frame));
    }

    #[test]
    fn reject_oversized_payload_in_encode_into() {
        let frame = MtFrame::sreq(MtSubsys::Af, 0x01, vec![0xAA; MAX_PAYLOAD_LEN + 1]);
        let mut buf = [0u8; 300];
        assert_eq!(
            frame.encode_into(&mut buf),
            Err(FrameError::PayloadTooLong(MAX_PAYLOAD_LEN + 1))
        );
    }

    #[test]
    fn resync_on_garbage_and_bad_fcs() {
        let good1 = MtFrame::sreq(MtSubsys::Sys, 0x02, Vec::new());
        let good2 = MtFrame::srsp(MtSubsys::Sys, 0x01, vec![0x79, 0x01]);

        let mut bad = good1.encode();
        // Flip FCS byte.
        *bad.last_mut().unwrap() ^= 0xFF;

        let mut stream = Vec::new();
        stream.extend_from_slice(&[0x00, 0x55, 0xAA, 0xFE, 0xFF]); // garbage + bad len (0xFF > 250)
        stream.extend_from_slice(&bad); // bad FCS frame
        stream.extend_from_slice(&good1.encode());
        stream.extend_from_slice(&[0x12, 0x34]); // inter-frame noise
        stream.extend_from_slice(&good2.encode());

        let mut dec = MtFrameDecoder::new();
        let frames = dec.feed(&stream);
        assert_eq!(frames, vec![good1, good2]);
        assert_eq!(dec.bad_fcs_count(), 1);
        assert!(dec.resync_count() >= 2);
    }

    #[test]
    fn resync_recovers_frame_embedded_after_truncated_header() {
        let valid = MtFrame::sreq(MtSubsys::Sys, 0x01, Vec::new());
        // Start a fake frame with LEN=10, then immediately embed a real valid frame.
        let mut stream = vec![SOF, 0x0A, 0x21, 0x01];
        stream.extend_from_slice(&valid.encode());
        // Pad enough bytes so the fake 10-byte frame finishes and fails FCS, triggering replay.
        stream.extend_from_slice(&[0x00; 8]);

        let mut dec = MtFrameDecoder::new();
        let frames = dec.feed(&stream);
        assert_eq!(frames, vec![valid]);
        assert_eq!(dec.bad_fcs_count(), 1);
    }

    #[test]
    fn xor_bytes_matches_scalar_for_all_alignments() {
        let data: Vec<u8> = (0u8..=33).map(|i| i.wrapping_mul(37) ^ 0x5A).collect();
        for len in 0..=data.len() {
            let slice = &data[..len];
            let scalar = slice.iter().fold(0xA5u8, |acc, &b| acc ^ b);
            assert_eq!(xor_bytes(0xA5, slice), scalar);
        }
    }

    #[test]
    fn feed_with_reuses_payload_capacity_across_frames() {
        let f1 = MtFrameRef::sreq(MtSubsys::Af, 0x01, &[0x11; 64]);
        let f2 = MtFrameRef::srsp(MtSubsys::Sys, 0x02, &[0x22; 32]);
        let f3 = MtFrameRef::areq(MtSubsys::Zdo, 0xFF, &[0x33; 64]);
        let mut wire = Vec::new();
        let mut buf = [0u8; MAX_FRAME_LEN];
        for f in [f1, f2, f3] {
            let n = f.encode_into(&mut buf).unwrap();
            assert_eq!(n, f.encoded_len());
            wire.extend_from_slice(&buf[..n]);
        }

        let mut dec = MtFrameDecoder::new();
        let mut seen = Vec::new();
        dec.feed_with(&wire, |frame| {
            seen.push(frame.to_owned());
        });
        assert_eq!(seen, vec![f1.to_owned(), f2.to_owned(), f3.to_owned()]);
        let cap_after_first = dec.payload.capacity();
        assert!(cap_after_first >= 64);

        // Feeding the same stream again must not grow or reallocate the payload buffer.
        let mut count = 0usize;
        dec.feed_with(&wire, |_| count += 1);
        assert_eq!(count, 3);
        assert_eq!(dec.payload.capacity(), cap_after_first);
    }

    #[test]
    fn resync_iterative_worst_case_nested_sof_burst_recovers_cleanly() {
        // Craft the worst-case 255-byte nested-SOF burst:
        // [0xFE, 250, 0x21, 0xFE, 247, 0x21, 0xFE, 244, 0x21, ...]
        // Each outer frame fails FCS at the exact same final byte, triggering
        // ~83 chained resync replays iteratively in O(1) stack space.
        let mut burst = Vec::with_capacity(MAX_FRAME_LEN);
        let mut rem_payload = MAX_PAYLOAD_LEN as isize;
        while rem_payload >= 0 && burst.len() + 3 < MAX_FRAME_LEN {
            burst.push(SOF);
            burst.push(rem_payload as u8);
            burst.push(0x21); // SREQ | SYS
            rem_payload -= 3;
        }
        while burst.len() < MAX_FRAME_LEN - 1 {
            burst.push(0x00);
        }
        // Pick a final FCS byte that fails the outer frame's XOR check.
        let outer_fcs = compute_fcs(burst[1], burst[2], burst[3], &burst[4..]);
        burst.push(outer_fcs ^ 0xFF);
        assert_eq!(burst.len(), MAX_FRAME_LEN);

        // Append a valid frame immediately after the burst.
        let valid = MtFrame::sreq(MtSubsys::Sys, 0x02, vec![0xAA, 0xBB]);
        burst.extend_from_slice(&valid.encode());

        let mut dec = MtFrameDecoder::new();
        let frames = dec.feed(&burst);
        assert_eq!(frames, vec![valid]);
        assert!(dec.bad_fcs_count() >= 1);
        assert!(dec.resync_count() >= 1);
    }
}

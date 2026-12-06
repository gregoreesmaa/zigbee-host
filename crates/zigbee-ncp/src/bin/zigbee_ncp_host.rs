//! Host-side Zigbee 3.0 NCP trial daemon (`zigbee-ncp-host`).
//!
//! Bridges a MultiPAN RCP Spinel `IID 1` serial/TCP transport (HDLC-Lite framed)
//! to a Z-Stack 3.x.0 ZNP TCP server (`--listen 0.0.0.0:6638`) for stock
//! Zigbee2MQTT (`adapter: zstack`, `port: tcp://<host>:6638`) or ZHA, with
//! atomic file-backed NV persistence (`--nv-file`) and 20 ms tick cadence.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::env;
use std::fs::{self, File, OpenOptions};
use std::io::{self, ErrorKind, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process;
#[cfg(unix)]
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError, SyncSender};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use ieee802154_core::spinel::{decode_spinel_frame, encode_hdlc, HdlcDecoder, Iid, SpinelError};
use zeroize::Zeroize;
use zigbee_host::HostError;
use zigbee_ncp::ZigbeeNcp;
use zigbee_znp::NvStore;

const NV_FILE_MAGIC_V1: [u8; 8] = *b"ZNPNV1\0\0";
const NV_FILE_MAGIC_V2: [u8; 8] = *b"ZNPNV2\0\0";
const NV_SYS_ID_INTERNAL: u8 = 0xFE;
const NV_ITEM_TCLK_SEED: u16 = 0x0002;
const NV_SUB_TCLK_SEED: u16 = 0x0000;
const DEFAULT_COORDINATOR_IEEE: u64 = 0x0012_4B00_0000_0001;
const DEFAULT_LISTEN_ADDR: &str = "0.0.0.0:6638";
const DEFAULT_NV_FILE: &str = "/config/zigbee2mqtt/zigbee_ncp_nv.bin";
const DEFAULT_BAUD: u32 = 460_800;
const TICK_INTERVAL: Duration = Duration::from_millis(20);
const NV_FLUSH_DEBOUNCE: Duration = Duration::from_millis(300);
const HDLC_RX_BUF_CAP: usize = 2048;
const SPINEL_RX_READ_BUF_LEN: usize = 2048;
const ZNP_RX_READ_BUF_LEN: usize = 1024;
const EVENT_CHANNEL_CAP: usize = 256;
const MAX_EVENTS_PER_ITER: usize = 64;
const ZNP_WRITE_TIMEOUT: Duration = Duration::from_secs(2);
const RX_ERR_WINDOW: Duration = Duration::from_secs(60);
const RX_ERR_BURST_LIMIT: u32 = 5;

enum DaemonEvent {
    SpinelFrame(Vec<u8>),
    SpinelClosed,
    ClientConnected(TcpStream, SocketAddr),
    ZnpBytes { conn_id: u64, bytes: Vec<u8> },
    ZnpDisconnected { conn_id: u64, error: Option<String> },
}

struct RxErrorBucket {
    window_start: Instant,
    logged: u32,
    suppressed: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RateLimitDecision {
    Log { prior_suppressed: u64 },
    Suppress,
}

struct RxErrorRateLimiter {
    window: Duration,
    burst_limit: u32,
    buckets: BTreeMap<&'static str, RxErrorBucket>,
}

impl RxErrorRateLimiter {
    fn new(window: Duration, burst_limit: u32) -> Self {
        Self {
            window,
            burst_limit,
            buckets: BTreeMap::new(),
        }
    }

    fn check(&mut self, category: &'static str, now: Instant) -> RateLimitDecision {
        let bucket = self.buckets.entry(category).or_insert(RxErrorBucket {
            window_start: now,
            logged: 0,
            suppressed: 0,
        });

        if now.saturating_duration_since(bucket.window_start) >= self.window {
            let prior_suppressed = bucket.suppressed;
            bucket.window_start = now;
            bucket.logged = 1;
            bucket.suppressed = 0;
            return RateLimitDecision::Log { prior_suppressed };
        }

        if bucket.logged < self.burst_limit {
            bucket.logged += 1;
            RateLimitDecision::Log {
                prior_suppressed: 0,
            }
        } else {
            bucket.suppressed = bucket.suppressed.saturating_add(1);
            RateLimitDecision::Suppress
        }
    }

    fn flush_expired(&mut self, now: Instant, mut on_summary: impl FnMut(&'static str, u64)) {
        for (&category, bucket) in &mut self.buckets {
            if now.saturating_duration_since(bucket.window_start) >= self.window {
                if bucket.suppressed > 0 {
                    on_summary(category, bucket.suppressed);
                    bucket.suppressed = 0;
                }
                bucket.logged = 0;
                bucket.window_start = now;
            }
        }
    }
}

fn spinel_rx_error_category(err: &HostError) -> &'static str {
    match err {
        HostError::WrongIid(_) => "wrong_iid",
        HostError::Spinel(_) => "spinel",
        HostError::Frame(_) => "frame",
        HostError::Nwk(_) => "nwk",
        HostError::ApsZcl(_) => "aps_zcl",
        HostError::MissingPendingTclk(_) => "missing_pending_tclk",
    }
}

struct CliConfig {
    spinel: String,
    baud: u32,
    listen: String,
    nv_file: PathBuf,
    coordinator_ieee: u64,
    init_nwk_fc: u32,
    init_aps_fc: u32,
    spinel_wire_iid: u8,
    verbose: bool,
}

fn print_usage() {
    eprintln!(
        "Usage: zigbee-ncp-host --spinel <serial-path|tcp://host:port> [options]\n\
         \n\
         Options:\n\
           --spinel <target>        Spinel serial device or tcp://host:port (required)\n\
           --baud <rate>            Serial baud rate (default: {DEFAULT_BAUD})\n\
           --listen <addr>          ZNP TCP listen address (default: {DEFAULT_LISTEN_ADDR})\n\
           --nv-file <path>         NV persistence file (default: {DEFAULT_NV_FILE})\n\
           --ieee <hex>             Coordinator 64-bit IEEE address in hex (default: {DEFAULT_COORDINATOR_IEEE:#018x})\n\
           --init-nwk-fc <u32>      Minimum initial outgoing NWK frame counter (default: 1)\n\
           --init-aps-fc <u32>      Minimum initial outgoing APS frame counter (default: 1)\n\
           --spinel-wire-iid <0|1>  Spinel wire IID on transport (default: 1; use 0 for open-multipan if02)\n\
           --verbose                Log all ZNP TX/RX frames\n\
           -h, --help               Show this help message"
    );
}

fn parse_args() -> Result<CliConfig, String> {
    let mut spinel: Option<String> = None;
    let mut baud: u32 = DEFAULT_BAUD;
    let mut listen = DEFAULT_LISTEN_ADDR.to_string();
    let mut nv_file = PathBuf::from(DEFAULT_NV_FILE);
    let mut coordinator_ieee = DEFAULT_COORDINATOR_IEEE;
    let mut init_nwk_fc: u32 = 1;
    let mut init_aps_fc: u32 = 1;
    let mut spinel_wire_iid: u8 = 1;
    let mut verbose = false;

    let mut args = env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-h" | "--help" => {
                print_usage();
                process::exit(0);
            }
            "--spinel" => {
                spinel = Some(args.next().ok_or("--spinel requires a value")?);
            }
            "--baud" => {
                let raw = args.next().ok_or("--baud requires a value")?;
                baud = raw
                    .parse::<u32>()
                    .map_err(|_| format!("invalid --baud value: {raw}"))?;
            }
            "--listen" => {
                listen = args.next().ok_or("--listen requires a value")?;
            }
            "--nv-file" => {
                nv_file = PathBuf::from(args.next().ok_or("--nv-file requires a value")?);
            }
            "--ieee" => {
                let raw = args.next().ok_or("--ieee requires a value")?;
                let trimmed = raw.trim().trim_start_matches("0x").trim_start_matches("0X");
                coordinator_ieee = u64::from_str_radix(trimmed, 16)
                    .map_err(|_| format!("invalid --ieee hex value: {raw}"))?;
            }
            "--init-nwk-fc" => {
                let raw = args.next().ok_or("--init-nwk-fc requires a value")?;
                init_nwk_fc = raw
                    .parse::<u32>()
                    .map_err(|_| format!("invalid --init-nwk-fc value: {raw}"))?;
            }
            "--init-aps-fc" => {
                let raw = args.next().ok_or("--init-aps-fc requires a value")?;
                init_aps_fc = raw
                    .parse::<u32>()
                    .map_err(|_| format!("invalid --init-aps-fc value: {raw}"))?;
            }
            "--spinel-wire-iid" => {
                let raw = args.next().ok_or("--spinel-wire-iid requires a value")?;
                let val = raw
                    .parse::<u8>()
                    .map_err(|_| format!("invalid --spinel-wire-iid value: {raw}"))?;
                if val > 3 {
                    return Err(format!("--spinel-wire-iid must be 0..=3, got {val}"));
                }
                spinel_wire_iid = val;
            }
            "--verbose" => {
                verbose = true;
            }
            other => {
                return Err(format!("unknown argument: {other}"));
            }
        }
    }

    let spinel = spinel.ok_or("missing required --spinel <serial-path|tcp://host:port>")?;
    Ok(CliConfig {
        spinel,
        baud,
        listen,
        nv_file,
        coordinator_ieee,
        init_nwk_fc,
        init_aps_fc,
        spinel_wire_iid,
        verbose,
    })
}

/// File-backed [`NvStore`] with coalesced atomic write-and-rename persistence
/// and trailing IEEE CRC32 integrity verification (`ZNPNV2\0\0`).
const NV_FLUSH_RETRY_BACKOFF: Duration = Duration::from_secs(5);

struct FileNvStore {
    path: PathBuf,
    entries: BTreeMap<(u8, u16, u16), Vec<u8>>,
    dirty: bool,
    dirty_since: Option<Instant>,
    retry_after: Option<Instant>,
}

impl FileNvStore {
    fn open(path: PathBuf) -> io::Result<Self> {
        let mut entries = BTreeMap::new();
        if path.exists() {
            let mut bytes = fs::read(&path)?;
            let parsed_opt = decode_nv_file(&bytes);
            bytes.zeroize();
            if let Some(parsed) = parsed_opt {
                entries = parsed;
            } else {
                let ts = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                let mut backup_os = path.as_os_str().to_os_string();
                backup_os.push(format!(".corrupt.{ts}"));
                let backup_path = PathBuf::from(backup_os);
                match fs::rename(&path, &backup_path) {
                    Ok(()) => {
                        eprintln!(
                            "zigbee-ncp-host: warning: malformed NV file {}; backed up to {}",
                            path.display(),
                            backup_path.display()
                        );
                    }
                    Err(err) => {
                        eprintln!(
                            "zigbee-ncp-host: warning: malformed NV file {} (backup to {} failed: {err})",
                            path.display(),
                            backup_path.display()
                        );
                    }
                }
            }
        }
        Ok(Self {
            path,
            entries,
            dirty: false,
            dirty_since: None,
            retry_after: None,
        })
    }

    fn mark_dirty(&mut self) {
        self.dirty = true;
        if self.dirty_since.is_none() {
            self.dirty_since = Some(Instant::now());
        }
    }

    fn flush_if_dirty(&mut self) {
        if self.dirty && self.persist() {
            self.dirty = false;
            self.dirty_since = None;
            self.retry_after = None;
        }
    }

    fn flush_if_due(&mut self, now: Instant, debounce: Duration) {
        if let Some(retry_after) = self.retry_after {
            if now < retry_after {
                return;
            }
        }
        if let Some(since) = self.dirty_since {
            if now.saturating_duration_since(since) >= debounce {
                self.flush_if_dirty();
                if self.dirty {
                    self.retry_after = Some(now + NV_FLUSH_RETRY_BACKOFF);
                }
            }
        }
    }

    fn persist(&self) -> bool {
        if let Some(parent) = self.path.parent() {
            if !parent.as_os_str().is_empty() {
                let _ = fs::create_dir_all(parent);
            }
        }
        let mut encoded = encode_nv_file(&self.entries);
        let mut tmp_os = self.path.as_os_str().to_os_string();
        tmp_os.push(".tmp");
        let tmp_path = PathBuf::from(tmp_os);
        #[cfg(unix)]
        let created = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp_path);
        #[cfg(not(unix))]
        let created = File::create(&tmp_path);
        let write_res = created.and_then(|mut f| {
            f.write_all(&encoded)?;
            f.sync_all()
        });
        encoded.zeroize();
        match write_res {
            Ok(()) => {
                if let Err(err) = fs::rename(&tmp_path, &self.path) {
                    eprintln!(
                        "zigbee-ncp-host: failed to rename NV file {}: {err}",
                        self.path.display()
                    );
                    return false;
                }
                if let Some(parent) = self.path.parent() {
                    let dir_path = if parent.as_os_str().is_empty() {
                        Path::new(".")
                    } else {
                        parent
                    };
                    if let Ok(dir) = File::open(dir_path) {
                        let _ = dir.sync_all();
                    }
                }
                true
            }
            Err(err) => {
                eprintln!(
                    "zigbee-ncp-host: failed to write NV file {}: {err}",
                    tmp_path.display()
                );
                false
            }
        }
    }
}

impl Drop for FileNvStore {
    fn drop(&mut self) {
        for val in self.entries.values_mut() {
            val.zeroize();
        }
    }
}

impl NvStore for FileNvStore {
    fn get(&self, sys_id: u8, item_id: u16, sub_id: u16) -> Option<Vec<u8>> {
        self.entries.get(&(sys_id, item_id, sub_id)).cloned()
    }

    fn get_into(&self, sys_id: u8, item_id: u16, sub_id: u16, out: &mut [u8]) -> Option<usize> {
        let data = self.entries.get(&(sys_id, item_id, sub_id))?;
        let n = data.len().min(out.len());
        out[..n].copy_from_slice(&data[..n]);
        Some(data.len())
    }

    fn set(&mut self, sys_id: u8, item_id: u16, sub_id: u16, value: &[u8]) {
        let key = (sys_id, item_id, sub_id);
        if self.entries.get(&key).map(Vec::as_slice) == Some(value) {
            return;
        }
        if let Some(mut old) = self.entries.insert(key, value.to_vec()) {
            old.zeroize();
        }
        self.mark_dirty();
    }

    fn delete(&mut self, sys_id: u8, item_id: u16, sub_id: u16) -> bool {
        if let Some(mut old) = self.entries.remove(&(sys_id, item_id, sub_id)) {
            old.zeroize();
            self.mark_dirty();
            true
        } else {
            false
        }
    }

    fn len(&self, sys_id: u8, item_id: u16, sub_id: u16) -> Option<usize> {
        self.entries.get(&(sys_id, item_id, sub_id)).map(Vec::len)
    }
}

fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320u32 & mask);
        }
    }
    !crc
}

fn encode_nv_file(entries: &BTreeMap<(u8, u16, u16), Vec<u8>>) -> Vec<u8> {
    let body_entries_len: usize = entries.values().map(|v| 9 + v.len()).sum();
    let mut out = Vec::with_capacity(12 + body_entries_len + 4);
    out.extend_from_slice(&NV_FILE_MAGIC_V2);
    out.extend_from_slice(&(entries.len() as u32).to_le_bytes());
    for (&(sys_id, item_id, sub_id), val) in entries {
        out.push(sys_id);
        out.extend_from_slice(&item_id.to_le_bytes());
        out.extend_from_slice(&sub_id.to_le_bytes());
        out.extend_from_slice(&(val.len() as u32).to_le_bytes());
        out.extend_from_slice(val);
    }
    let crc = crc32_ieee(&out);
    out.extend_from_slice(&crc.to_le_bytes());
    out
}

fn decode_nv_entries(body: &[u8]) -> Option<BTreeMap<(u8, u16, u16), Vec<u8>>> {
    if body.len() < 12 {
        return None;
    }
    let count = u32::from_le_bytes([body[8], body[9], body[10], body[11]]) as usize;
    let mut pos = 12usize;
    let mut map = BTreeMap::new();
    for _ in 0..count {
        if body.len().saturating_sub(pos) < 9 {
            return None;
        }
        let sys_id = body[pos];
        let item_id = u16::from_le_bytes([body[pos + 1], body[pos + 2]]);
        let sub_id = u16::from_le_bytes([body[pos + 3], body[pos + 4]]);
        let len = u32::from_le_bytes([body[pos + 5], body[pos + 6], body[pos + 7], body[pos + 8]])
            as usize;
        pos += 9;
        if body.len().saturating_sub(pos) < len {
            return None;
        }
        let val = body[pos..pos + len].to_vec();
        pos += len;
        map.insert((sys_id, item_id, sub_id), val);
    }
    if pos != body.len() {
        return None;
    }
    Some(map)
}

fn decode_nv_file(bytes: &[u8]) -> Option<BTreeMap<(u8, u16, u16), Vec<u8>>> {
    if bytes.len() >= 16 && bytes[0..8] == NV_FILE_MAGIC_V2 {
        let body = &bytes[..bytes.len() - 4];
        let stored_crc = u32::from_le_bytes([
            bytes[bytes.len() - 4],
            bytes[bytes.len() - 3],
            bytes[bytes.len() - 2],
            bytes[bytes.len() - 1],
        ]);
        if crc32_ieee(body) != stored_crc {
            return None;
        }
        decode_nv_entries(body)
    } else if bytes.len() >= 12 && bytes[0..8] == NV_FILE_MAGIC_V1 {
        decode_nv_entries(bytes)
    } else {
        None
    }
}

fn load_or_create_tclk_seed(nv: &mut FileNvStore) -> [u8; 32] {
    if let Some(mut existing) = nv.get(NV_SYS_ID_INTERNAL, NV_ITEM_TCLK_SEED, NV_SUB_TCLK_SEED) {
        if existing.len() == 32 {
            let mut seed = [0u8; 32];
            seed.copy_from_slice(&existing);
            existing.zeroize();
            return seed;
        }
        existing.zeroize();
    }

    let mut seed = [0u8; 32];
    let got_urandom = File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut seed))
        .is_ok();
    if !got_urandom {
        #[cfg(unix)]
        {
            eprintln!(
                "FATAL: failed to read 32 bytes from /dev/urandom for TCLK seed; refusing insecure fallback"
            );
            process::exit(1);
        }
        #[cfg(not(unix))]
        {
            eprintln!(
                "WARNING: /dev/urandom unavailable; falling back to non-cryptographic TCLK seed (not suitable for production)"
            );
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0u128, |d| d.as_nanos());
            let pid = u64::from(process::id());
            let mut state = (nanos as u64) ^ ((nanos >> 64) as u64).rotate_left(17) ^ pid;
            for chunk in seed.as_chunks_mut::<8>().0 {
                state = state
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                *chunk = state.to_le_bytes();
            }
        }
    }
    nv.set(
        NV_SYS_ID_INTERNAL,
        NV_ITEM_TCLK_SEED,
        NV_SUB_TCLK_SEED,
        &seed,
    );
    seed
}

fn configure_serial_port(path: &Path, baud: u32) {
    #[cfg(unix)]
    {
        let status = Command::new("stty")
            .arg("-F")
            .arg(path)
            .arg(baud.to_string())
            .args([
                "raw", "-echo", "-echoe", "-echok", "-echoctl", "-echoke", "-ixon", "-ixoff",
                "-crtscts", "min", "1", "time", "0", "cs8", "-cstopb", "-parenb", "clocal",
                "cread", "-hupcl",
            ])
            .status();
        let ok = matches!(status, Ok(ref s) if s.success());
        if !ok {
            // Fallback for BusyBox/minimal stty builds that lack GNU echoctl/echoke flags.
            let fallback = Command::new("stty")
                .arg("-F")
                .arg(path)
                .arg(baud.to_string())
                .args([
                    "raw", "-echo", "-ixon", "-ixoff", "-crtscts", "min", "1", "time", "0", "cs8",
                    "-cstopb", "-parenb", "clocal", "cread", "-hupcl",
                ])
                .status();
            match fallback {
                Ok(s) if s.success() => {}
                Ok(s) => eprintln!(
                    "zigbee-ncp-host: warning: stty exited with {s} on {}",
                    path.display()
                ),
                Err(err) => eprintln!(
                    "zigbee-ncp-host: warning: stty failed on {}: {err}",
                    path.display()
                ),
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (path, baud);
    }
}

fn open_spinel_transport(
    target: &str,
    baud: u32,
    wire_iid: u8,
    event_tx: SyncSender<DaemonEvent>,
) -> io::Result<Box<dyn Write + Send>> {
    let (mut reader, writer): (Box<dyn Read + Send>, Box<dyn Write + Send>) =
        if let Some(addr) = target.strip_prefix("tcp://") {
            let stream = TcpStream::connect(addr)?;
            stream.set_nodelay(true)?;
            stream.set_write_timeout(Some(ZNP_WRITE_TIMEOUT))?;
            let reader_stream = stream.try_clone()?;
            (Box::new(reader_stream), Box::new(stream))
        } else {
            let path = Path::new(target);
            configure_serial_port(path, baud);
            let file = OpenOptions::new().read(true).write(true).open(path)?;
            let reader_file = file.try_clone()?;
            (Box::new(reader_file), Box::new(file))
        };

    thread::spawn(move || {
        let mut decoder: HdlcDecoder<HDLC_RX_BUF_CAP> = HdlcDecoder::new();
        let mut buf = [0u8; SPINEL_RX_READ_BUF_LEN];
        let mut rx_count: u64 = 0;
        loop {
            match reader.read(&mut buf) {
                Ok(0) => {
                    eprintln!("zigbee-ncp-host: Spinel transport closed (EOF)");
                    let _ = event_tx.send(DaemonEvent::SpinelClosed);
                    break;
                }
                Ok(n) => {
                    for &b in &buf[..n] {
                        if let Some(Ok(frame)) = decoder.push_byte(b) {
                            if let Ok(sp) = decode_spinel_frame(frame) {
                                let raw_iid = sp.header.iid as u8;
                                if raw_iid == wire_iid || sp.header.iid == Iid::Zigbee {
                                    let mut owned = frame.to_vec();
                                    // Normalize wire IID to Iid::Zigbee (1) for ZigbeeNcp.
                                    if !owned.is_empty() && raw_iid != (Iid::Zigbee as u8) {
                                        owned[0] = (owned[0] & 0xCF) | ((Iid::Zigbee as u8) << 4);
                                    }
                                    rx_count += 1;
                                    if rx_count <= 5 {
                                        eprintln!(
                                            "zigbee-ncp-host: Spinel RX #{rx_count} wire_iid={raw_iid} cmd={:?} prop={:?} len={}",
                                            sp.cmd, sp.prop, sp.payload.len()
                                        );
                                    }
                                    if event_tx.send(DaemonEvent::SpinelFrame(owned)).is_err() {
                                        return;
                                    }
                                }
                            }
                        }
                    }
                }
                Err(err) if err.kind() == ErrorKind::Interrupted => continue,
                Err(err) => {
                    eprintln!("zigbee-ncp-host: Spinel read error: {err}");
                    let _ = event_tx.send(DaemonEvent::SpinelClosed);
                    break;
                }
            }
        }
    });

    Ok(writer)
}

fn spawn_tcp_listener(listener: TcpListener, event_tx: SyncSender<DaemonEvent>) {
    thread::spawn(move || loop {
        match listener.accept() {
            Ok((stream, peer)) => {
                if event_tx
                    .send(DaemonEvent::ClientConnected(stream, peer))
                    .is_err()
                {
                    return;
                }
            }
            Err(err) if err.kind() == ErrorKind::Interrupted => continue,
            Err(err) => {
                eprintln!("zigbee-ncp-host: TCP accept error: {err}");
                thread::sleep(Duration::from_millis(50));
            }
        }
    });
}

fn spawn_client_reader(conn_id: u64, mut reader: TcpStream, event_tx: SyncSender<DaemonEvent>) {
    thread::spawn(move || {
        let mut buf = [0u8; ZNP_RX_READ_BUF_LEN];
        loop {
            match reader.read(&mut buf) {
                Ok(0) => {
                    let _ = event_tx.send(DaemonEvent::ZnpDisconnected {
                        conn_id,
                        error: None,
                    });
                    return;
                }
                Ok(n) => {
                    if event_tx
                        .send(DaemonEvent::ZnpBytes {
                            conn_id,
                            bytes: buf[..n].to_vec(),
                        })
                        .is_err()
                    {
                        return;
                    }
                }
                Err(err) if err.kind() == ErrorKind::Interrupted => continue,
                Err(err) => {
                    let _ = event_tx.send(DaemonEvent::ZnpDisconnected {
                        conn_id,
                        error: Some(err.to_string()),
                    });
                    return;
                }
            }
        }
    });
}

fn append_spinel_hdlc(
    frame: &[u8],
    wire_iid: u8,
    remap_buf: &mut Vec<u8>,
    hdlc_batch: &mut Vec<u8>,
) -> Result<(), SpinelError> {
    let payload: &[u8] = if !frame.is_empty() && wire_iid != (Iid::Zigbee as u8) {
        remap_buf.clear();
        remap_buf.extend_from_slice(frame);
        remap_buf[0] = (remap_buf[0] & 0xCF) | ((wire_iid & 0x03) << 4);
        remap_buf.as_slice()
    } else {
        frame
    };

    let start = hdlc_batch.len();
    let max_encoded = payload.len() * 2 + 16;
    hdlc_batch.resize(start + max_encoded, 0);
    match encode_hdlc(payload, &mut hdlc_batch[start..]) {
        Ok(written) => {
            hdlc_batch.truncate(start + written);
            Ok(())
        }
        Err(err) => {
            hdlc_batch.truncate(start);
            Err(err)
        }
    }
}

fn log_znp_tx_frame(frame: &[u8], verbose: bool) {
    if frame.len() >= 5 && frame[0] == 0xFE {
        let cmd0 = frame[2];
        let cmd1 = frame[3];
        if cmd0 == 0x60 && cmd1 == 0x00 && frame.len() >= 8 {
            eprintln!(
                "zigbee-ncp-host: UNHANDLED ZNP RPC_ERROR err={:#04x} req_cmd0={:#04x} req_cmd1={:#04x}",
                frame[4], frame[5], frame[6]
            );
        } else if cmd0 == 0x41 && cmd1 == 0x80 {
            eprintln!("zigbee-ncp-host: ZNP -> SYS_RESET_IND");
        } else if cmd0 == 0x45 && cmd1 == 0xC0 && frame.len() >= 6 {
            eprintln!(
                "zigbee-ncp-host: ZNP -> ZDO_STATE_CHANGE_IND state={:#04x}",
                frame[4]
            );
        } else if verbose {
            eprintln!(
                "zigbee-ncp-host: ZNP TX cmd0={:#04x} cmd1={:#04x} len={}",
                cmd0, cmd1, frame[1]
            );
        }
    }
}

fn main() {
    let cfg = match parse_args() {
        Ok(c) => c,
        Err(msg) => {
            eprintln!("zigbee-ncp-host: {msg}");
            print_usage();
            process::exit(2);
        }
    };

    let shutdown_requested = Arc::new(AtomicBool::new(false));
    {
        let flag = Arc::clone(&shutdown_requested);
        if let Err(err) = ctrlc::set_handler(move || {
            flag.store(true, Ordering::SeqCst);
        }) {
            eprintln!("zigbee-ncp-host: warning: failed to install signal handler: {err}");
        }
    }

    let mut nv = match FileNvStore::open(cfg.nv_file.clone()) {
        Ok(store) => store,
        Err(err) => {
            eprintln!(
                "zigbee-ncp-host: failed to open NV file {}: {err}",
                cfg.nv_file.display()
            );
            process::exit(1);
        }
    };
    let tclk_seed = load_or_create_tclk_seed(&mut nv);
    nv.flush_if_dirty();

    let (event_tx, event_rx) = mpsc::sync_channel::<DaemonEvent>(EVENT_CHANNEL_CAP);

    let mut spinel_writer =
        match open_spinel_transport(&cfg.spinel, cfg.baud, cfg.spinel_wire_iid, event_tx.clone()) {
            Ok(writer) => writer,
            Err(err) => {
                eprintln!(
                    "zigbee-ncp-host: failed to open Spinel transport {}: {err}",
                    cfg.spinel
                );
                process::exit(1);
            }
        };

    let listener = match TcpListener::bind(&cfg.listen) {
        Ok(l) => l,
        Err(err) => {
            eprintln!(
                "zigbee-ncp-host: failed to bind ZNP TCP listener on {}: {err}",
                cfg.listen
            );
            process::exit(1);
        }
    };
    spawn_tcp_listener(listener, event_tx.clone());

    let mut ncp = ZigbeeNcp::new(nv, cfg.coordinator_ieee, Some(tclk_seed));
    ncp.set_ot_stream_raw_meta(true);
    ncp.set_initial_frame_counters(cfg.init_nwk_fc, cfg.init_aps_fc);

    eprintln!(
        "zigbee-ncp-host: listening for ZNP on {} | Spinel wire_iid={} on {} | NV {} | IEEE {:#018x} | init_fc=({},{})",
        cfg.listen,
        cfg.spinel_wire_iid,
        cfg.spinel,
        cfg.nv_file.display(),
        cfg.coordinator_ieee,
        cfg.init_nwk_fc,
        cfg.init_aps_fc
    );

    let boot = Instant::now();
    let mut next_tick = boot + TICK_INTERVAL;
    let mut next_conn_id: u64 = 0;
    let mut active_client: Option<(u64, TcpStream)> = None;
    let mut znp_tx_batch: Vec<u8> = Vec::with_capacity(512);
    let mut spinel_remap_buf: Vec<u8> = Vec::with_capacity(256);
    let mut spinel_hdlc_batch: Vec<u8> = Vec::with_capacity(1024);
    let mut rx_err_limiter = RxErrorRateLimiter::new(RX_ERR_WINDOW, RX_ERR_BURST_LIMIT);

    loop {
        if shutdown_requested.load(Ordering::SeqCst) {
            let now_us = Instant::now().saturating_duration_since(boot).as_micros() as u64;
            ncp.flush_persistence(now_us);
            ncp.server_mut().nv_mut().flush_if_dirty();
            eprintln!("zigbee-ncp-host: received shutdown signal; flushed NV state, exiting");
            process::exit(0);
        }

        let wait = next_tick
            .saturating_duration_since(Instant::now())
            .min(TICK_INTERVAL);

        let first_event = match event_rx.recv_timeout(wait) {
            Ok(ev) => Some(ev),
            Err(RecvTimeoutError::Timeout) => None,
            Err(RecvTimeoutError::Disconnected) => {
                let now_us = Instant::now().saturating_duration_since(boot).as_micros() as u64;
                ncp.flush_persistence(now_us);
                ncp.server_mut().nv_mut().flush_if_dirty();
                eprintln!("zigbee-ncp-host: event channel closed; flushed NV state, exiting");
                process::exit(1);
            }
        };

        if shutdown_requested.load(Ordering::SeqCst) {
            let now_us = Instant::now().saturating_duration_since(boot).as_micros() as u64;
            ncp.flush_persistence(now_us);
            ncp.server_mut().nv_mut().flush_if_dirty();
            eprintln!("zigbee-ncp-host: received shutdown signal; flushed NV state, exiting");
            process::exit(0);
        }

        let mut handle_event = |event: DaemonEvent| {
            let now = Instant::now();
            let now_us = now.saturating_duration_since(boot).as_micros() as u64;
            match event {
                DaemonEvent::ClientConnected(stream, peer) => {
                    let _ = stream.set_nodelay(true);
                    let _ = stream.set_write_timeout(Some(ZNP_WRITE_TIMEOUT));
                    let reader = match stream.try_clone() {
                        Ok(r) => r,
                        Err(err) => {
                            eprintln!(
                                "zigbee-ncp-host: failed to clone ZNP client socket from {peer}: {err}"
                            );
                            return;
                        }
                    };
                    if let Some((_, old_stream)) = active_client.take() {
                        let _ = old_stream.shutdown(Shutdown::Both);
                        ncp.on_host_disconnect();
                    }
                    next_conn_id = next_conn_id.wrapping_add(1);
                    let conn_id = next_conn_id;
                    eprintln!("zigbee-ncp-host: ZNP client connected from {peer}");
                    active_client = Some((conn_id, stream));
                    spawn_client_reader(conn_id, reader, event_tx.clone());
                }
                DaemonEvent::ZnpBytes { conn_id, bytes } => {
                    if active_client.as_ref().is_some_and(|(id, _)| *id == conn_id) {
                        if cfg.verbose {
                            eprintln!(
                                "zigbee-ncp-host: ZNP RX ({} B): {:02x?}",
                                bytes.len(),
                                bytes.as_slice()
                            );
                        }
                        ncp.feed_znp_bytes(&bytes, now_us);
                    }
                }
                DaemonEvent::ZnpDisconnected { conn_id, error } => {
                    if active_client.as_ref().is_some_and(|(id, _)| *id == conn_id) {
                        match error {
                            Some(err) => eprintln!("zigbee-ncp-host: ZNP client read error: {err}"),
                            None => eprintln!("zigbee-ncp-host: ZNP client disconnected"),
                        }
                        active_client = None;
                        ncp.on_host_disconnect();
                    }
                }
                DaemonEvent::SpinelFrame(frame) => {
                    if let Err(err) = ncp.feed_spinel_frame(&frame, now_us) {
                        if cfg.verbose {
                            eprintln!("zigbee-ncp-host: Spinel RX error: {err}");
                        } else {
                            let category = spinel_rx_error_category(&err);
                            if let RateLimitDecision::Log { prior_suppressed } =
                                rx_err_limiter.check(category, now)
                            {
                                if prior_suppressed > 0 {
                                    eprintln!(
                                        "zigbee-ncp-host: Spinel RX error [{category}]: suppressed {prior_suppressed} repeated errors in last {}s",
                                        RX_ERR_WINDOW.as_secs()
                                    );
                                }
                                eprintln!("zigbee-ncp-host: Spinel RX error: {err}");
                            }
                        }
                    }
                }
                DaemonEvent::SpinelClosed => {
                    ncp.flush_persistence(now_us);
                    ncp.server_mut().nv_mut().flush_if_dirty();
                    eprintln!(
                        "zigbee-ncp-host: Spinel transport closed; flushed NV state, exiting"
                    );
                    process::exit(1);
                }
            }
        };

        if let Some(ev) = first_event {
            handle_event(ev);
            let mut drained = 1usize;
            while drained < MAX_EVENTS_PER_ITER {
                match event_rx.try_recv() {
                    Ok(ev) => {
                        handle_event(ev);
                        drained += 1;
                    }
                    Err(_) => break,
                }
            }
        }

        // Advance periodic NCP timers when due (20 ms cadence).
        let now = Instant::now();
        if now >= next_tick {
            let now_us = now.saturating_duration_since(boot).as_micros() as u64;
            ncp.tick(now_us);
            if !cfg.verbose {
                rx_err_limiter.flush_expired(now, |category, suppressed| {
                    eprintln!(
                        "zigbee-ncp-host: Spinel RX error [{category}]: suppressed {suppressed} repeated errors in last {}s",
                        RX_ERR_WINDOW.as_secs()
                    );
                });
            }
            next_tick = now + TICK_INTERVAL;
        }

        // Flush outbound ZNP frames to the active TCP client in a single batched write
        // before disk fsync so radio/ZNP latency is never stalled behind NV persistence.
        znp_tx_batch.clear();
        let has_client = active_client.is_some();
        let mut force_nv_flush = false;
        ncp.drain_znp_tx_with(|frame| {
            if frame.len() >= 5 && frame[0] == 0xFE {
                let cmd0 = frame[2];
                let cmd1 = frame[3];
                // Force immediate NV flush on SYS_RESET_IND (SoftReset) or
                // ZDO_STATE_CHANGE_IND(ZbCoord = 0x09) (FormNetwork).
                if (cmd0 == 0x41 && cmd1 == 0x80)
                    || (cmd0 == 0x45 && cmd1 == 0xC0 && frame.get(4) == Some(&0x09))
                {
                    force_nv_flush = true;
                }
            }
            if has_client {
                log_znp_tx_frame(frame, cfg.verbose);
                znp_tx_batch.extend_from_slice(frame);
            }
        });
        if !znp_tx_batch.is_empty() {
            if let Some((_, ref mut client)) = active_client {
                if let Err(err) = client.write_all(&znp_tx_batch) {
                    eprintln!("zigbee-ncp-host: ZNP client write error: {err}");
                    let _ = client.shutdown(Shutdown::Both);
                    active_client = None;
                    ncp.on_host_disconnect();
                }
            }
        }

        // Flush outbound Spinel frames to the RCP in a single zero-alloc HDLC batch.
        spinel_hdlc_batch.clear();
        ncp.drain_spinel_tx_with(|frame| {
            if let Err(err) = append_spinel_hdlc(
                frame,
                cfg.spinel_wire_iid,
                &mut spinel_remap_buf,
                &mut spinel_hdlc_batch,
            ) {
                eprintln!("zigbee-ncp-host: HDLC encode error: {err}");
            }
        });
        if !spinel_hdlc_batch.is_empty() {
            if let Err(err) = spinel_writer
                .write_all(&spinel_hdlc_batch)
                .and_then(|()| spinel_writer.flush())
            {
                let now_us = Instant::now().saturating_duration_since(boot).as_micros() as u64;
                eprintln!(
                    "zigbee-ncp-host: fatal Spinel TX write error: {err}; flushing NV state and exiting"
                );
                ncp.flush_persistence(now_us);
                ncp.server_mut().nv_mut().flush_if_dirty();
                process::exit(1);
            }
        }

        // Coalesced atomic NV persistence: immediate on SoftReset / FormNetwork,
        // otherwise debounced by 300 ms to avoid fsync stalls in the hot path.
        if force_nv_flush {
            ncp.server_mut().nv_mut().flush_if_dirty();
        } else {
            ncp.server_mut()
                .nv_mut()
                .flush_if_due(Instant::now(), NV_FLUSH_DEBOUNCE);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn file_nv_store_get_into_zero_copy_and_truncation() {
        let mut store = FileNvStore {
            path: PathBuf::from("unused_test_nv.bin"),
            entries: BTreeMap::new(),
            dirty: false,
            dirty_since: None,
            retry_after: None,
        };
        store.set(0x01, 0x0007, 0x0000, &[0x11, 0x22, 0x33, 0x44, 0x55]);

        let mut exact = [0u8; 5];
        assert_eq!(store.get_into(0x01, 0x0007, 0x0000, &mut exact), Some(5));
        assert_eq!(exact, [0x11, 0x22, 0x33, 0x44, 0x55]);

        let mut small = [0u8; 3];
        assert_eq!(store.get_into(0x01, 0x0007, 0x0000, &mut small), Some(5));
        assert_eq!(small, [0x11, 0x22, 0x33]);

        let mut large = [0xAAu8; 8];
        assert_eq!(store.get_into(0x01, 0x0007, 0x0000, &mut large), Some(5));
        assert_eq!(&large[..5], &[0x11, 0x22, 0x33, 0x44, 0x55]);
        assert_eq!(&large[5..], &[0xAA, 0xAA, 0xAA]);

        assert_eq!(store.get_into(0x01, 0x9999, 0x0000, &mut exact), None);
    }

    #[test]
    fn append_spinel_hdlc_skips_remap_for_zigbee_iid_and_batches_frames() {
        let f1 = [0x91u8, 0x02, 0x01, 0xAA]; // IID=1 (Zigbee), TID=1
        let f2 = [0x92u8, 0x03, 0x7E, 0x7D]; // includes HDLC special bytes

        let mut remap_buf = Vec::new();
        let mut batch = Vec::new();

        append_spinel_hdlc(&f1, Iid::Zigbee as u8, &mut remap_buf, &mut batch).unwrap();
        append_spinel_hdlc(&f2, Iid::Zigbee as u8, &mut remap_buf, &mut batch).unwrap();
        assert!(
            remap_buf.is_empty(),
            "remap_buf should not be touched when wire_iid == Iid::Zigbee"
        );

        let mut dec: HdlcDecoder<256> = HdlcDecoder::new();
        let mut decoded = Vec::new();
        for &b in &batch {
            if let Some(Ok(frame)) = dec.push_byte(b) {
                decoded.push(frame.to_vec());
            }
        }
        assert_eq!(decoded, vec![f1.to_vec(), f2.to_vec()]);
    }

    #[test]
    fn append_spinel_hdlc_remaps_non_zigbee_wire_iid() {
        let f1 = [0x95u8, 0x02, 0x01]; // IID=1, TID=5
        let mut remap_buf = Vec::new();
        let mut batch = Vec::new();

        append_spinel_hdlc(&f1, 0, &mut remap_buf, &mut batch).unwrap();

        let mut dec: HdlcDecoder<256> = HdlcDecoder::new();
        let mut decoded = Vec::new();
        for &b in &batch {
            if let Some(Ok(frame)) = dec.push_byte(b) {
                decoded.push(frame.to_vec());
            }
        }
        assert_eq!(decoded, vec![vec![0x85u8, 0x02, 0x01]]);
    }

    #[test]
    fn rx_error_rate_limiter_enforces_burst_and_window_summary() {
        let window = Duration::from_secs(60);
        let mut limiter = RxErrorRateLimiter::new(window, 5);
        let t0 = Instant::now();

        for _ in 0..5 {
            assert_eq!(
                limiter.check("nwk", t0),
                RateLimitDecision::Log {
                    prior_suppressed: 0
                }
            );
        }
        for _ in 0..3 {
            assert_eq!(
                limiter.check("nwk", t0 + Duration::from_secs(10)),
                RateLimitDecision::Suppress
            );
        }

        // Independent category still gets its own burst allowance.
        assert_eq!(
            limiter.check("frame", t0 + Duration::from_secs(10)),
            RateLimitDecision::Log {
                prior_suppressed: 0
            }
        );

        // After window expires, next event reports prior_suppressed and resets burst.
        assert_eq!(
            limiter.check("nwk", t0 + Duration::from_secs(61)),
            RateLimitDecision::Log {
                prior_suppressed: 3
            }
        );

        // Test periodic flush_expired summary emission.
        let t1 = t0 + Duration::from_secs(61);
        for _ in 0..4 {
            assert_eq!(
                limiter.check("nwk", t1),
                RateLimitDecision::Log {
                    prior_suppressed: 0
                }
            );
        }
        assert_eq!(limiter.check("nwk", t1), RateLimitDecision::Suppress);
        assert_eq!(limiter.check("nwk", t1), RateLimitDecision::Suppress);

        let mut summaries = Vec::new();
        limiter.flush_expired(t1 + Duration::from_secs(60), |cat, count| {
            summaries.push((cat, count));
        });
        assert_eq!(summaries, vec![("nwk", 2)]);
    }

    #[test]
    fn file_nv_store_flush_if_due_backs_off_on_persist_failure() {
        // Pointing at a directory causes persist() rename/create to fail deterministically.
        let unwritable_path = std::env::temp_dir();
        let t0 = Instant::now();
        let mut store = FileNvStore {
            path: unwritable_path,
            entries: BTreeMap::new(),
            dirty: true,
            dirty_since: Some(t0),
            retry_after: None,
        };

        // First attempt past debounce fails and schedules 5 s retry backoff.
        let t1 = t0 + Duration::from_millis(400);
        store.flush_if_due(t1, NV_FLUSH_DEBOUNCE);
        assert!(store.dirty);
        assert_eq!(store.retry_after, Some(t1 + NV_FLUSH_RETRY_BACKOFF));

        // Polling before retry_after does not spin or advance retry_after.
        let t2 = t1 + Duration::from_secs(4);
        store.flush_if_due(t2, NV_FLUSH_DEBOUNCE);
        assert!(store.dirty);
        assert_eq!(store.retry_after, Some(t1 + NV_FLUSH_RETRY_BACKOFF));

        // Polling at/after retry_after retries and schedules the next 5 s backoff.
        let t3 = t1 + NV_FLUSH_RETRY_BACKOFF;
        store.flush_if_due(t3, NV_FLUSH_DEBOUNCE);
        assert!(store.dirty);
        assert_eq!(store.retry_after, Some(t3 + NV_FLUSH_RETRY_BACKOFF));
    }
}

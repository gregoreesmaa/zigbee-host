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
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process;
#[cfg(unix)]
use std::process::Command;
use std::sync::mpsc::{self, Receiver};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use ieee802154_core::spinel::{decode_spinel_frame, encode_hdlc, HdlcDecoder, Iid};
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
const HDLC_RX_BUF_CAP: usize = 2048;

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
struct FileNvStore {
    path: PathBuf,
    entries: BTreeMap<(u8, u16, u16), Vec<u8>>,
    dirty: bool,
}

impl FileNvStore {
    fn open(path: PathBuf) -> io::Result<Self> {
        let mut entries = BTreeMap::new();
        if path.exists() {
            let bytes = fs::read(&path)?;
            if let Some(parsed) = decode_nv_file(&bytes) {
                entries = parsed;
            } else {
                eprintln!(
                    "zigbee-ncp-host: warning: ignoring malformed NV file {}",
                    path.display()
                );
            }
        }
        Ok(Self {
            path,
            entries,
            dirty: false,
        })
    }

    fn flush_if_dirty(&mut self) {
        if self.dirty && self.persist() {
            self.dirty = false;
        }
    }

    fn persist(&self) -> bool {
        if let Some(parent) = self.path.parent() {
            if !parent.as_os_str().is_empty() {
                let _ = fs::create_dir_all(parent);
            }
        }
        let encoded = encode_nv_file(&self.entries);
        let tmp_path = self.path.with_extension("bin.tmp");
        match File::create(&tmp_path).and_then(|mut f| {
            f.write_all(&encoded)?;
            f.sync_all()
        }) {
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

impl NvStore for FileNvStore {
    fn get(&self, sys_id: u8, item_id: u16, sub_id: u16) -> Option<Vec<u8>> {
        self.entries.get(&(sys_id, item_id, sub_id)).cloned()
    }

    fn set(&mut self, sys_id: u8, item_id: u16, sub_id: u16, value: &[u8]) {
        let key = (sys_id, item_id, sub_id);
        if self.entries.get(&key).map(Vec::as_slice) == Some(value) {
            return;
        }
        self.entries.insert(key, value.to_vec());
        self.dirty = true;
    }

    fn delete(&mut self, sys_id: u8, item_id: u16, sub_id: u16) -> bool {
        let removed = self.entries.remove(&(sys_id, item_id, sub_id)).is_some();
        if removed {
            self.dirty = true;
        }
        removed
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
        let len = u32::from_le_bytes([
            body[pos + 5],
            body[pos + 6],
            body[pos + 7],
            body[pos + 8],
        ]) as usize;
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
    if let Some(existing) = nv.get(NV_SYS_ID_INTERNAL, NV_ITEM_TCLK_SEED, NV_SUB_TCLK_SEED) {
        if existing.len() == 32 {
            let mut seed = [0u8; 32];
            seed.copy_from_slice(&existing);
            return seed;
        }
    }

    let mut seed = [0u8; 32];
    let got_urandom = File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut seed))
        .is_ok();
    if !got_urandom {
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
                "-crtscts",
            ])
            .status();
        let ok = matches!(status, Ok(ref s) if s.success());
        if !ok {
            // Fallback for BusyBox/minimal stty builds that lack GNU echoctl/echoke flags.
            let fallback = Command::new("stty")
                .arg("-F")
                .arg(path)
                .arg(baud.to_string())
                .args(["raw", "-echo", "-ixon", "-ixoff", "-crtscts"])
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

type SpinelTransport = (Box<dyn Write + Send>, Receiver<Vec<u8>>);

fn open_spinel_transport(
    target: &str,
    baud: u32,
    wire_iid: u8,
) -> io::Result<SpinelTransport> {
    let (mut reader, writer): (Box<dyn Read + Send>, Box<dyn Write + Send>) =
        if let Some(addr) = target.strip_prefix("tcp://") {
            let stream = TcpStream::connect(addr)?;
            stream.set_nodelay(true)?;
            let reader_stream = stream.try_clone()?;
            (Box::new(reader_stream), Box::new(stream))
        } else {
            let path = Path::new(target);
            configure_serial_port(path, baud);
            let file = OpenOptions::new().read(true).write(true).open(path)?;
            let reader_file = file.try_clone()?;
            (Box::new(reader_file), Box::new(file))
        };

    let (tx, rx) = mpsc::channel::<Vec<u8>>();
    thread::spawn(move || {
        let mut decoder: HdlcDecoder<HDLC_RX_BUF_CAP> = HdlcDecoder::new();
        let mut buf = [0u8; 512];
        let mut rx_count: u64 = 0;
        loop {
            match reader.read(&mut buf) {
                Ok(0) => {
                    eprintln!("zigbee-ncp-host: Spinel transport closed (EOF)");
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
                                    if tx.send(owned).is_err() {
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
                    break;
                }
            }
        }
    });

    Ok((writer, rx))
}

fn send_spinel_hdlc(writer: &mut dyn Write, frame: &[u8], wire_iid: u8) -> io::Result<()> {
    let mut remapped = frame.to_vec();
    if !remapped.is_empty() && wire_iid != (Iid::Zigbee as u8) {
        remapped[0] = (remapped[0] & 0xCF) | ((wire_iid & 0x03) << 4);
    }
    let mut hdlc_buf = vec![0u8; remapped.len() * 2 + 16];
    let len = encode_hdlc(&remapped, &mut hdlc_buf)
        .map_err(|e| io::Error::new(ErrorKind::InvalidData, format!("HDLC encode error: {e}")))?;
    writer.write_all(&hdlc_buf[..len])?;
    writer.flush()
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

    let (mut spinel_writer, spinel_rx) =
        match open_spinel_transport(&cfg.spinel, cfg.baud, cfg.spinel_wire_iid) {
        Ok(pair) => pair,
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
    if let Err(err) = listener.set_nonblocking(true) {
        eprintln!("zigbee-ncp-host: failed to set listener non-blocking: {err}");
        process::exit(1);
    }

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
    let mut active_client: Option<TcpStream> = None;
    let mut znp_rx_buf = [0u8; 1024];

    loop {
        let now_us = boot.elapsed().as_micros() as u64;

        // 1. Accept any incoming ZNP TCP client (replacing stale connection if needed).
        match listener.accept() {
            Ok((stream, peer)) => {
                let _ = stream.set_nodelay(true);
                let _ = stream.set_nonblocking(true);
                if active_client.is_some() {
                    ncp.on_host_disconnect();
                }
                eprintln!("zigbee-ncp-host: ZNP client connected from {peer}");
                active_client = Some(stream);
            }
            Err(err) if err.kind() == ErrorKind::WouldBlock => {}
            Err(err) => {
                eprintln!("zigbee-ncp-host: TCP accept error: {err}");
            }
        }

        // 2. Drain incoming ZNP serial bytes from active TCP client.
        if let Some(ref mut client) = active_client {
            let mut disconnected = false;
            loop {
                match client.read(&mut znp_rx_buf) {
                    Ok(0) => {
                        eprintln!("zigbee-ncp-host: ZNP client disconnected");
                        disconnected = true;
                        break;
                    }
                    Ok(n) => {
                        if cfg.verbose {
                            eprintln!("zigbee-ncp-host: ZNP RX ({n} B): {:02x?}", &znp_rx_buf[..n]);
                        }
                        ncp.feed_znp_bytes(&znp_rx_buf[..n], now_us);
                    }
                    Err(err) if err.kind() == ErrorKind::WouldBlock => break,
                    Err(err) if err.kind() == ErrorKind::Interrupted => continue,
                    Err(err) => {
                        eprintln!("zigbee-ncp-host: ZNP client read error: {err}");
                        disconnected = true;
                        break;
                    }
                }
            }
            if disconnected {
                active_client = None;
                ncp.on_host_disconnect();
            }
        }

        // 3. Drain incoming Spinel IID 1 frames from the RCP reader thread.
        while let Ok(frame) = spinel_rx.try_recv() {
            if let Err(err) = ncp.feed_spinel_frame(&frame, now_us) {
                eprintln!("zigbee-ncp-host: Spinel RX error: {err}");
            }
        }

        // 4. Advance periodic NCP timers (Link Status, StormShaper, NV snapshot flush).
        ncp.tick(now_us);

        // 4b. Coalesced atomic NV persistence once per main-loop iteration before TX flush.
        ncp.server_mut().nv_mut().flush_if_dirty();

        // 5. Flush outbound ZNP frames to the active TCP client.
        let znp_out = ncp.drain_znp_tx();
        if !znp_out.is_empty() {
            if let Some(ref mut client) = active_client {
                let mut write_failed = false;
                for frame in znp_out {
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
                        } else if cfg.verbose {
                            eprintln!(
                                "zigbee-ncp-host: ZNP TX cmd0={:#04x} cmd1={:#04x} len={}",
                                cmd0, cmd1, frame[1]
                            );
                        }
                    }
                    if let Err(err) = client.write_all(&frame) {
                        eprintln!("zigbee-ncp-host: ZNP client write error: {err}");
                        write_failed = true;
                        break;
                    }
                }
                if !write_failed {
                    let _ = client.flush();
                } else {
                    active_client = None;
                    ncp.on_host_disconnect();
                }
            }
        }

        // 6. Flush outbound Spinel frames to the RCP with HDLC-Lite framing.
        for frame in ncp.drain_spinel_tx() {
            if let Err(err) = send_spinel_hdlc(&mut *spinel_writer, &frame, cfg.spinel_wire_iid) {
                eprintln!("zigbee-ncp-host: Spinel TX write error: {err}");
            }
        }

        thread::sleep(TICK_INTERVAL);
    }
}

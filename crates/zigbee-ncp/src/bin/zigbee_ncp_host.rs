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

const NV_FILE_MAGIC: [u8; 8] = *b"ZNPNV1\0\0";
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
}

fn print_usage() {
    eprintln!(
        "Usage: zigbee-ncp-host --spinel <serial-path|tcp://host:port> [options]\n\
         \n\
         Options:\n\
           --spinel <target>   Spinel IID 1 serial device or tcp://host:port (required)\n\
           --baud <rate>       Serial baud rate (default: {DEFAULT_BAUD})\n\
           --listen <addr>     ZNP TCP listen address (default: {DEFAULT_LISTEN_ADDR})\n\
           --nv-file <path>    NV persistence file (default: {DEFAULT_NV_FILE})\n\
           --ieee <hex>        Coordinator 64-bit IEEE address in hex (default: {DEFAULT_COORDINATOR_IEEE:#018x})\n\
           -h, --help          Show this help message"
    );
}

fn parse_args() -> Result<CliConfig, String> {
    let mut spinel: Option<String> = None;
    let mut baud: u32 = DEFAULT_BAUD;
    let mut listen = DEFAULT_LISTEN_ADDR.to_string();
    let mut nv_file = PathBuf::from(DEFAULT_NV_FILE);
    let mut coordinator_ieee = DEFAULT_COORDINATOR_IEEE;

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
    })
}

/// File-backed [`NvStore`] with atomic write-and-rename persistence.
struct FileNvStore {
    path: PathBuf,
    entries: BTreeMap<(u8, u16, u16), Vec<u8>>,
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
        Ok(Self { path, entries })
    }

    fn persist(&self) {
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
                }
            }
            Err(err) => {
                eprintln!(
                    "zigbee-ncp-host: failed to write NV file {}: {err}",
                    tmp_path.display()
                );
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
        self.persist();
    }

    fn delete(&mut self, sys_id: u8, item_id: u16, sub_id: u16) -> bool {
        let removed = self.entries.remove(&(sys_id, item_id, sub_id)).is_some();
        if removed {
            self.persist();
        }
        removed
    }

    fn len(&self, sys_id: u8, item_id: u16, sub_id: u16) -> Option<usize> {
        self.entries.get(&(sys_id, item_id, sub_id)).map(Vec::len)
    }
}

fn encode_nv_file(entries: &BTreeMap<(u8, u16, u16), Vec<u8>>) -> Vec<u8> {
    let mut out = Vec::with_capacity(12 + entries.len() * 24);
    out.extend_from_slice(&NV_FILE_MAGIC);
    out.extend_from_slice(&(entries.len() as u32).to_le_bytes());
    for (&(sys_id, item_id, sub_id), val) in entries {
        out.push(sys_id);
        out.extend_from_slice(&item_id.to_le_bytes());
        out.extend_from_slice(&sub_id.to_le_bytes());
        out.extend_from_slice(&(val.len() as u32).to_le_bytes());
        out.extend_from_slice(val);
    }
    out
}

fn decode_nv_file(bytes: &[u8]) -> Option<BTreeMap<(u8, u16, u16), Vec<u8>>> {
    if bytes.len() < 12 || bytes[0..8] != NV_FILE_MAGIC {
        return None;
    }
    let count = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]) as usize;
    let mut pos = 12usize;
    let mut map = BTreeMap::new();
    for _ in 0..count {
        if bytes.len().saturating_sub(pos) < 9 {
            return None;
        }
        let sys_id = bytes[pos];
        let item_id = u16::from_le_bytes([bytes[pos + 1], bytes[pos + 2]]);
        let sub_id = u16::from_le_bytes([bytes[pos + 3], bytes[pos + 4]]);
        let len = u32::from_le_bytes([
            bytes[pos + 5],
            bytes[pos + 6],
            bytes[pos + 7],
            bytes[pos + 8],
        ]) as usize;
        pos += 9;
        if bytes.len().saturating_sub(pos) < len {
            return None;
        }
        let val = bytes[pos..pos + len].to_vec();
        pos += len;
        map.insert((sys_id, item_id, sub_id), val);
    }
    Some(map)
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
        if let Err(err) = status {
            eprintln!(
                "zigbee-ncp-host: warning: stty failed on {}: {err}",
                path.display()
            );
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (path, baud);
    }
}

type SpinelTransport = (Box<dyn Write + Send>, Receiver<Vec<u8>>);

fn open_spinel_transport(target: &str, baud: u32) -> io::Result<SpinelTransport> {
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
                                if sp.header.iid == Iid::Zigbee && tx.send(frame.to_vec()).is_err()
                                {
                                    return;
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

fn send_spinel_hdlc(writer: &mut dyn Write, frame: &[u8]) -> io::Result<()> {
    let mut hdlc_buf = vec![0u8; frame.len() * 2 + 16];
    let len = encode_hdlc(frame, &mut hdlc_buf)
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

    let (mut spinel_writer, spinel_rx) = match open_spinel_transport(&cfg.spinel, cfg.baud) {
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

    eprintln!(
        "zigbee-ncp-host: listening for ZNP on {} | Spinel IID 1 on {} | NV {}",
        cfg.listen,
        cfg.spinel,
        cfg.nv_file.display()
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

        // 5. Flush outbound ZNP frames to the active TCP client.
        let znp_out = ncp.drain_znp_tx();
        if !znp_out.is_empty() {
            if let Some(ref mut client) = active_client {
                let mut write_failed = false;
                for frame in znp_out {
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

        // 6. Flush outbound Spinel IID 1 frames to the RCP with HDLC-Lite framing.
        for frame in ncp.drain_spinel_tx() {
            if let Err(err) = send_spinel_hdlc(&mut *spinel_writer, &frame) {
                eprintln!("zigbee-ncp-host: Spinel TX write error: {err}");
            }
        }

        thread::sleep(TICK_INTERVAL);
    }
}

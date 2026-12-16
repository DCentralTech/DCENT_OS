//! External C43 peripheral for a fresh, isolated Linux verifier guest. It holds
//! register state across daemon exec and records the caller's PID for each
//! transition. Pool acceptance is measured by a separate Stratum oracle.
use dcentrald_common::s9se_fpga as reg;
use std::collections::{BTreeMap, VecDeque};
use std::io::{Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::time::{Duration, Instant};

include!("../../dcentrald/src/c43_bm1393_native_register_fixture.rs");

fn peer_pid(socket: &UnixStream) -> std::io::Result<i32> {
    let mut peer: libc::ucred = unsafe { std::mem::zeroed() };
    let mut size = std::mem::size_of_val(&peer) as libc::socklen_t;
    // SAFETY: Linux fills the bounded ucred structure for this connected socket.
    let rc = unsafe { libc::getsockopt(socket.as_raw_fd(), libc::SOL_SOCKET, libc::SO_PEERCRED,
                                       (&mut peer as *mut libc::ucred).cast(), &mut size) };
    if rc != 0 { return Err(std::io::Error::last_os_error()); }
    if size as usize != std::mem::size_of_val(&peer) || peer.uid != 0 || peer.pid <= 0 {
        return Err(std::io::Error::other("verifier guest requires a root peer"));
    }
    Ok(peer.pid)
}

struct Rig {
    wire: NativeRegisters,
    watchdog: Option<(u32, Instant)>,
    xadc: [f32; 3],
    zero_tach: bool,
    missing_sensor: bool,
    fan_fault_after_accept: bool,
    wrong_c501: bool,
    deny_watchdog_open: bool,
    deny_watchdog_close: bool,
}

impl Rig {
    fn transaction(&mut self, pid: i32, operation: u32, address: u32, value: u32) -> Result<u32, String> {
        match operation {
            1 if address == 0 => {
                let version = if self.wrong_c501 { 0 } else { u32::from(reg::HARDWARE_VERSION_VALUE) };
                println!("peer={pid} c43_version={version}");
                Ok(version)
            }
            1 if address == reg::FAN_SPEED.byte_offset && self.fan_fault_after_accept
                && !self.zero_tach && Path::new("/run/dcentos/b1-c43-fan-fault").is_file() => {
                if self.wire.work.is_empty() { return Err("active fan fault requested before work".into()); }
                self.zero_tach = true;
                println!("peer={pid} active_tach_lost");
                Ok(0)
            }
            1 if address == reg::FAN_SPEED.byte_offset && self.zero_tach => Ok(0),
            // Bound one normal batch. A full FIFO deasserts available space.
            1 if address == reg::BUFFER_SPACE.byte_offset && self.wire.work.len() >= (if self.missing_sensor { 16 } else { 24 }) => Ok(0),
            1 => self.wire.read(address),
            2 => {
                if address == reg::IIC_COMMAND.byte_offset && value >> 20 & 15 == 10 && value & reg::IIC_READ_BIT == 0 {
                    return Err("EEPROM write reached external observer".into());
                }
                let before = self.wire.enabled;
                let heartbeat = self.wire.heartbeats;
                let work_before = self.wire.work.len();
                let chain = ((value >> 16) & 7) as usize;
                if address == reg::IIC_COMMAND.byte_offset && value & reg::IIC_READ_BIT == 0
                    && self.wire.pic_frame.len() == 4 && self.wire.pic_frame[3] == 0x10
                {
                    println!("peer={pid} rail_code={} chain={chain}", value as u8);
                }
                if address == reg::BC_WRITE_COMMAND.byte_offset && value >> 31 == 1 {
                    let command = self.wire.registers.get(&reg::BC_COMMAND_BUFFER0.byte_offset)
                        .copied().unwrap_or(0).to_be_bytes();
                    if command[0] == 0x51 && command[1] == 9 && command[3] == 8 {
                        let data = self.wire.registers.get(&reg::BC_COMMAND_BUFFER1.byte_offset)
                            .ok_or("missing PLL data")?;
                        println!("peer={pid} pll={data:08x} chain={chain}");
                    }
                }
                self.wire.write(address, value)?;
                // The held fixture names factory site 31 at chip address 120.
                // Only remove its manufacturer response on chain 1. The native
                // transport and coordinator still decide whether that board retires.
                if self.missing_sensor && chain == 1 && address == reg::BC_WRITE_COMMAND.byte_offset
                    && value >> 31 == 1
                {
                    let first = self.wire.registers[&reg::BC_COMMAND_BUFFER0.byte_offset].to_be_bytes();
                    let data = self.wire.registers[&reg::BC_COMMAND_BUFFER1.byte_offset].to_be_bytes();
                    if first == [0x41, 9, 120, 0x1c] && data[1] & 1 == 0 && data[2] == 0xfe {
                        let observed = self.wire.sensors.get_mut(&(1, 120))
                            .ok_or("missing modeled sensor transaction")?;
                        if *observed != 0xfe1a { return Err("unexpected manufacturer response".into()); }
                        *observed = 0xfeff;
                        println!("peer={pid} sensor_absent chain=1 chip=120 register=fe");
                    }
                }
                if self.wire.heartbeats != heartbeat {
                    println!("peer={pid} heartbeat={} chain={chain}", self.wire.heartbeats[chain]);
                }
                if self.wire.enabled != before {
                    println!("peer={pid} pic_on={:?} watchdog_armed={}", self.wire.enabled, self.watchdog.is_some());
                    if self.wire.enabled.iter().any(|&on| on) && self.watchdog.is_none() {
                        return Err("source enabled before modeled watchdog was armed".into());
                    }
                }
                if [reg::RESET_HASHBOARD, reg::FAN_CONTROL, reg::TIME_OUT_CONTROL].iter().any(|r| r.byte_offset == address) {
                    println!("peer={pid} register={address:02x} value={value:08x}");
                }
                if self.wire.work.len() != work_before {
                    let frame = self.wire.work.last().unwrap();
                    println!("peer={pid} work={} work_id={} factory_reads={:?} chain={}", self.wire.work.len(),
                             frame[1], self.wire.factory_reads, (frame[0] >> 16) & 15);
                }
                Ok(0)
            }
            3 if address == 1 && self.xadc[1] == 0.0 => {
                println!("peer={pid} bad_vccint_sample");
                Ok(0.0_f32.to_bits())
            }
            3 => self.xadc.get(address as usize).map(|v| v.to_bits()).ok_or("unknown XADC channel".into()),
            7 if address == 0 && value == 0 => {
                if self.deny_watchdog_open {
                    println!("peer={pid} watchdog_open_refused");
                    return Err("modeled watchdog open refused".into());
                }
                Ok(0)
            }
            4 if address == 0 && value != 0 => {
                self.watchdog = Some((value, Instant::now()));
                println!("peer={pid} watchdog_timeout={value}");
                Ok(value)
            }
            5 if address == 0 && self.watchdog.is_some() => {
                let (seconds, last) = self.watchdog.as_mut().unwrap();
                if last.elapsed() > Duration::from_secs(u64::from(*seconds)) {
                    return Err("watchdog expired before feed".into());
                }
                *last = Instant::now();
                println!("peer={pid} watchdog_kick");
                Ok(0)
            }
            6 if address == 0 && self.watchdog.is_some() && self.wire.enabled == [false; 3] => {
                if self.deny_watchdog_close {
                    println!("peer={pid} watchdog_close_refused");
                    return Err("modeled watchdog magic close refused".into());
                }
                self.watchdog = None;
                println!("peer={pid} watchdog_closed_with_source_off");
                Ok(0)
            }
            _ => Err("invalid C43 guest operation".into()),
        }
    }
}

fn model(fault: &str) -> Result<Rig, String> {
    let native_fault = match fault {
        "healthy" | "missing-sensor" | "fan-after-accept" | "bad-vccint" | "zero-tach" | "wrong-c501"
            | "watchdog-open" | "watchdog-close" => NativeFault::None,
        "factory-crc" => NativeFault::FactoryCrc,
        "pic-ack" => NativeFault::PicAck,
        "missing-chip" => NativeFault::MissingChip,
        "mixed-chip" => NativeFault::MixedChip,
        "sensor-ack" => NativeFault::SensorAck,
        _ => return Err("unknown model fault".into()),
    };
    Ok(Rig {
        wire: NativeRegisters::new(vec![0, 1, 2], native_fault), watchdog: None,
        xadc: [34.0, if fault == "bad-vccint" { 0.0 } else { 1.0 }, 1.8],
        zero_tach: fault == "zero-tach", missing_sensor: fault == "missing-sensor", fan_fault_after_accept: fault == "fan-after-accept",
        wrong_c501: fault == "wrong-c501",
        deny_watchdog_open: fault == "watchdog-open", deny_watchdog_close: fault == "watchdog-close",
    })
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let fault = std::env::args().nth(1).unwrap_or_else(|| "healthy".into());
    let mut rig = model(&fault)?;
    let path = Path::new("/run/dcentos/b1-c43-model.sock");
    let parent = std::fs::symlink_metadata(path.parent().unwrap())?;
    if !parent.is_dir() || parent.uid() != 0 || parent.mode() & 0o022 != 0 {
        return Err("requires protected verifier guest runtime directory".into());
    }
    let listener = UnixListener::bind(path)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    println!("model_started fault={fault}");
    for stream in listener.incoming() {
        let mut stream = stream?;
        stream.set_read_timeout(Some(Duration::from_secs(2)))?;
        stream.set_write_timeout(Some(Duration::from_secs(2)))?;
        let pid = peer_pid(&stream)?;
        let mut request = [0u8; 12];
        stream.read_exact(&mut request)?;
        let word = |i: usize| u32::from_le_bytes(request[i..i + 4].try_into().unwrap());
        let (status, data): (u32, u32) = match rig.transaction(pid, word(0), word(4), word(8)) {
            Ok(data) => (0, data),
            Err(reason) => { eprintln!("peer={pid} rejected={reason}"); (1, 0) }
        };
        stream.write_all(&status.to_le_bytes())?;
        stream.write_all(&data.to_le_bytes())?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_manufacturer_is_scoped_to_one_factory_site() {
        let mut rig = model("missing-sensor").unwrap();
        // In-memory starting state for sensor commands after model enumeration.
        rig.wire.enabled = [true; 3];
        rig.wire.registers.insert(reg::RESET_HASHBOARD.byte_offset, 0);
        for (chain, chip, device, expected) in [(0, 120, 0x98, 0x1a), (1, 120, 0x98, 0xff),
            (1, 120, 0x9a, 0xff), (1, 120, 0x9c, 0xff), (1, 156, 0x98, 0x1a), (2, 120, 0x98, 0x1a)] {
            let query = dcentrald_common::s9se_temp::pack_read_temp_vil(chip, device, 0xfe, 0, false);
            let mut padded = [0; 12];
            padded[..query.len()].copy_from_slice(&query);
            for (i, bytes) in padded.chunks_exact(4).enumerate() {
                let offset = reg::BC_COMMAND_BUFFER0.byte_offset + 4 * i as u32;
                rig.transaction(9, 2, offset, u32::from_be_bytes(bytes.try_into().unwrap())).unwrap();
            }
            let send = reg::pack_bc_write_command(0, chain).unwrap();
            rig.transaction(9, 2, reg::BC_WRITE_COMMAND.byte_offset, send).unwrap();
            assert_eq!(rig.wire.sensors[&(chain, chip)], 0xfe00 | expected);
        }
        assert!(rig.wire.work.is_empty());
    }
}

// SPDX-License-Identifier: GPL-3.0-or-later
//
// `TermiosBus` — the Linux-native uart3 transport for the A3197S chain engine
// (plan `NANO3S-UART3-BRINGUP.md` §2.2 `serial_linux.rs`, PR-5).
//
// The K230's `serial@91403000` (DW-APB UART, `reg-io-width=<4>`,
// `reg-shift=<2>`, 50 MHz `apb-clk` fixed-clock in our DTB) becomes
// **ttyS3 by DTB alias** (`aliases { serial3 = ... }`) on our image; TNA's RT
// app and nano-mujina both call the same instance `/dev/uart3` (plan §1.1/1.2
// — the three-source proof). This module owns the Linux side of that line:
//
//   * EXCLUSIVE open: `open(path, O_RDWR|O_NOCTTY|O_EXCL|O_NONBLOCK)` +
//     `ioctl(TIOCEXCL)` — nothing else may hold the chain UART while the
//     engine runs (the plan's exclusive-ownership rule, §1.4).
//   * raw termios (`cfmakeraw`), explicit 8N1, no flow control, VMIN=0/VTIME=0.
//   * `set_baud` via the standard `B*` constants, with a **BOTHER/`termios2`
//     custom-divisor fallback** for rates outside the standard table. At the
//     mining baud the DW-APB divisor math runs off the DTB-declared 50 MHz
//     APB clock: `B3000000` yields 50e6/16/1 = 3.125 MHz — ~4.2 % fast, the
//     largest error term in the link; the CPM `uart3_clk` divider (+0x2c[11:9])
//     is the tuning knob, a BENCH measurement item (plan §1.1), not something
//     this code can fix from the line discipline.
//   * half-duplex turnaround: `tcdrain` after every write (wait for TX empty
//     before treating the line as readable), `TCIFLUSH` before a re-speed.
//   * `read` is `poll(2)` + one non-blocking read, so the engine's injected
//     clock owns all pacing (the sim-hal contract).
//
// # Admission
//
// `open_exclusive` requires `engine::admission::BenchChainAuthority` — a
// sealed capability with NO public constructor. Until a separately reviewed
// bench-authorization boundary lands, no code outside this crate (and no
// integration test) can open a real device node. The PTY tests exercise the
// full termios path in-process instead (the nano-mujina M-14 pattern the plan
// adopts for the host tier).
//
// Compile-gated `#[cfg(target_os = "linux")]` so the crate stays host-testable
// everywhere (plan §2.2); on the K230 it is the only transport that exists.

use crate::bus::{BusError, HalfDuplexBus};
use crate::engine::BenchChainAuthority;
use std::os::fd::RawFd;

/// The chain UART device node on our 3S image: uart3 as ttyS3 BY ALIAS (the
/// plan §1.1 hardening — never probe-order naming). Evidence: our DTB
/// `serial@91403000` + the TNA/nano-mujina cross-proof of `/dev/uart3`.
pub const CHAIN_UART_DEVICE: &str = "/dev/ttyS3";

/// Host-side UART reference clock per our DTB (`apb-clk` fixed-clock,
/// phandle 0x27, 50 MHz). NOTE this is the HOST line clock — the CHIP-side
/// divisor law pinned from TNA runs off 24 MHz (`tna_evidence::UART_REF_CLOCK_HZ`).
pub const HOST_APB_CLOCK_HZ: u32 = 50_000_000;

/// `struct termios2` size on every Linux target we build (64-bit RISC-V/ARM/x86
/// all use the asm-generic layout: 4x u32 flags + u8 line + cc[19] + 2x u32
/// speeds = 44 bytes). Used to build the TCGETS2/TCSETS2 request words, which
/// libc does not export.
const TERMIO2_SIZE: u32 = 44;

/// `TCGETS2` = `_IOR('T', 0x2A, struct termios2)` (asm-generic ioctl encoding:
/// dir 2 == READ at bit 30). Verified against
/// `/usr/include/asm-generic/ioctls.h`.
const TCGETS2: libc::c_ulong =
    ((2u64 << 30) | ((TERMIO2_SIZE as u64) << 16) | (0x54 << 8) | 0x2A) as libc::c_ulong;

/// `TCSETS2` = `_IOW('T', 0x2B, struct termios2)` (dir 1 == WRITE at bit 30).
const TCSETS2: libc::c_ulong =
    ((1u64 << 30) | ((TERMIO2_SIZE as u64) << 16) | (0x54 << 8) | 0x2B) as libc::c_ulong;

/// `CBAUD` speed mask (asm-generic `termbits.h` 0x0000100F).
const CBAUD: libc::tcflag_t = 0x100F;

/// `CRTSCTS` hardware-flow bit — declared locally because libc does not
/// export it uniformly across gnu/musl.
const CRTSCTS: libc::tcflag_t = 0x8000_0000;

fn last_os_error(context: &str) -> BusError {
    BusError::Io(format!("{context}: {}", std::io::Error::last_os_error()))
}

/// The exclusive-ownership termios transport over a real device node.
#[derive(Debug)]
pub struct TermiosBus {
    fd: RawFd,
    baud: u32,
}

impl TermiosBus {
    /// Open `path` exclusively (O_EXCL + TIOCEXCL), configure raw 8N1 at
    /// `baud`, and record the authority. The `auth` parameter is the sealed
    /// admission gate — see the module docs.
    pub fn open_exclusive(
        path: &str,
        auth: &BenchChainAuthority,
        baud: u32,
    ) -> Result<Self, BusError> {
        let _ = auth; // presence IS the authority; the type has no data
        let cpath = std::ffi::CString::new(path)
            .map_err(|_| BusError::Io(format!("{path:?}: NUL in path")))?;
        let fd = unsafe {
            libc::open(
                cpath.as_ptr(),
                libc::O_RDWR | libc::O_NOCTTY | libc::O_NONBLOCK | libc::O_EXCL,
            )
        };
        if fd < 0 {
            return Err(last_os_error(&format!("open {path} (exclusive)")));
        }
        // Real exclusivity: refuse every other opener while we hold the port.
        if unsafe { libc::ioctl(fd, libc::TIOCEXCL as libc::c_ulong) } < 0 {
            let e = last_os_error("TIOCEXCL");
            unsafe { libc::close(fd) };
            return Err(e);
        }
        let mut bus = Self { fd, baud: 0 };
        if let Err(e) = bus.apply_raw_8n1(baud) {
            unsafe { libc::close(fd) };
            return Err(e);
        }
        bus.baud = baud;
        Ok(bus)
    }

    /// Raw mode, 8N1, no flow control, non-blocking reads, at `baud`.
    fn apply_raw_8n1(&mut self, baud: u32) -> Result<(), BusError> {
        let mut t: libc::termios = unsafe { std::mem::zeroed() };
        if unsafe { libc::tcgetattr(self.fd, &mut t) } < 0 {
            return Err(last_os_error("tcgetattr"));
        }
        unsafe { libc::cfmakeraw(&mut t) };
        // Explicit 8N1 + no flow (cfmakeraw does not touch the line coding).
        t.c_cflag &= !(libc::PARENB | libc::CSTOPB | libc::CSIZE | CRTSCTS);
        t.c_cflag |= libc::CS8 | libc::CREAD | libc::CLOCAL;
        t.c_cc[libc::VMIN as usize] = 0;
        t.c_cc[libc::VTIME as usize] = 0;
        let speed = standard_speed(baud).ok_or_else(|| {
            BusError::Io(format!(
                "initial baud {baud} has no standard B* constant (BOTHER is a \
                 set_baud fallback only)"
            ))
        })?;
        unsafe {
            libc::cfsetispeed(&mut t, speed);
            libc::cfsetospeed(&mut t, speed);
            if libc::tcsetattr(self.fd, libc::TCSANOW, &t) < 0 {
                return Err(last_os_error("tcsetattr(raw 8N1)"));
            }
        }
        Ok(())
    }

    /// Bytes still queued in the driver's TX buffer (TIOCOUTQ) — the
    /// half-duplex "is the line quiet" probe.
    pub fn tx_queue_bytes(&self) -> Result<i32, BusError> {
        let mut outq: libc::c_int = 0;
        if unsafe { libc::ioctl(self.fd, libc::TIOCOUTQ as libc::c_ulong, &mut outq) } < 0 {
            return Err(last_os_error("TIOCOUTQ"));
        }
        Ok(outq)
    }

    /// The baud the bus believes it runs at.
    pub fn baud(&self) -> u32 {
        self.baud
    }

    /// Drain TX (tcdrain), drop any stale RX (TCIFLUSH), then re-speed the
    /// line. Standard `B*` constants first; BOTHER/`termios2` custom divisor
    /// as the fallback for off-table rates (the 3-Mbaud-exactness knob the
    /// plan documents against the 50 MHz/3.125 MHz analysis).
    fn reconfigure_baud(&mut self, baud: u32) -> Result<(), BusError> {
        if baud == 0 {
            return Err(BusError::Io("baud must be nonzero".to_string()));
        }
        unsafe {
            if libc::tcdrain(self.fd) < 0 {
                return Err(last_os_error("tcdrain(before re-speed)"));
            }
            if libc::tcflush(self.fd, libc::TCIFLUSH) < 0 {
                return Err(last_os_error("tcflush(before re-speed)"));
            }
        }
        if let Some(speed) = standard_speed(baud) {
            let mut t: libc::termios = unsafe { std::mem::zeroed() };
            if unsafe { libc::tcgetattr(self.fd, &mut t) } < 0 {
                return Err(last_os_error("tcgetattr(re-speed)"));
            }
            unsafe {
                libc::cfsetispeed(&mut t, speed);
                libc::cfsetospeed(&mut t, speed);
                if libc::tcsetattr(self.fd, libc::TCSANOW, &t) < 0 {
                    return Err(last_os_error("tcsetattr(re-speed)"));
                }
            }
            self.baud = baud;
            return Ok(());
        }
        // BOTHER fallback: carry the exact rate in c_ispeed/c_ospeed.
        let mut t2: libc::termios2 = unsafe { std::mem::zeroed() };
        if unsafe { libc::ioctl(self.fd, TCGETS2, &mut t2) } < 0 {
            return Err(last_os_error("TCGETS2"));
        }
        t2.c_cflag = (t2.c_cflag & !CBAUD) | libc::BOTHER;
        t2.c_ispeed = baud;
        t2.c_ospeed = baud;
        if unsafe { libc::ioctl(self.fd, TCSETS2, &t2) } < 0 {
            return Err(last_os_error("TCSETS2(BOTHER)"));
        }
        self.baud = baud;
        Ok(())
    }
}

impl Drop for TermiosBus {
    fn drop(&mut self) {
        // Clear exclusivity first: TIOCEXCL sticks to the tty beyond close
        // while any other fd (e.g. a pty master) keeps the instance alive,
        // which would leave the node permanently EBUSY for the next opener.
        unsafe {
            libc::ioctl(self.fd, libc::TIOCNXCL as libc::c_ulong);
            libc::close(self.fd);
        }
    }
}

impl HalfDuplexBus for TermiosBus {
    fn set_baud(&mut self, baud: u32) -> Result<(), BusError> {
        self.reconfigure_baud(baud)
    }

    fn write_frame(&mut self, bytes: &[u8]) -> Result<(), BusError> {
        let mut off = 0usize;
        while off < bytes.len() {
            let n =
                unsafe { libc::write(self.fd, bytes[off..].as_ptr().cast(), bytes.len() - off) };
            if n < 0 {
                // EAGAIN on a nonblocking tty TX buffer: pace and retry once
                // via a short poll-for-writability.
                if std::io::Error::last_os_error().raw_os_error() == Some(libc::EAGAIN) {
                    let mut pfd = libc::pollfd {
                        fd: self.fd,
                        events: libc::POLLOUT,
                        revents: 0,
                    };
                    let _ = unsafe { libc::poll(&mut pfd, 1, 100) };
                    continue;
                }
                return Err(last_os_error("write"));
            }
            off += n as usize;
        }
        // Half-duplex turnaround: block until every byte left the driver.
        if unsafe { libc::tcdrain(self.fd) } < 0 {
            return Err(last_os_error("tcdrain"));
        }
        Ok(())
    }

    fn read(&mut self, buf: &mut [u8], timeout_us: u64) -> Result<usize, BusError> {
        if buf.is_empty() {
            return Ok(0);
        }
        let ms = ((timeout_us + 999) / 1000).min(i32::MAX as u64) as i32;
        let mut pfd = libc::pollfd {
            fd: self.fd,
            events: libc::POLLIN,
            revents: 0,
        };
        let ready = unsafe { libc::poll(&mut pfd, 1, ms) };
        if ready < 0 {
            return Err(last_os_error("poll"));
        }
        if ready == 0 {
            return Ok(0); // timed out with nothing — the engine paces on
        }
        let n = unsafe { libc::read(self.fd, buf.as_mut_ptr().cast(), buf.len()) };
        if n < 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EAGAIN) {
                return Ok(0);
            }
            return Err(BusError::Io(format!("read: {err}")));
        }
        Ok(n as usize)
    }
}

/// The standard `B*` constant table (Linux termios). `None` = off-table rate
/// (BOTHER territory).
fn standard_speed(baud: u32) -> Option<libc::speed_t> {
    use libc::*;
    Some(match baud {
        0 => return None,
        9_600 => B9600,
        19_200 => B19200,
        38_400 => B38400,
        57_600 => B57600,
        115_200 => B115200,
        230_400 => B230400,
        460_800 => B460800,
        500_000 => B500000,
        576_000 => B576000,
        921_600 => B921600,
        1_000_000 => B1000000,
        1_152_000 => B1152000,
        1_500_000 => B1500000,
        2_000_000 => B2000000,
        2_500_000 => B2500000,
        3_000_000 => B3000000,
        3_500_000 => B3500000,
        4_000_000 => B4000000,
        _ => return None,
    })
}

// ── PTY-tier tests (host Linux; the nano-mujina M-14 pattern the plan §2.6
//    adopts for exercising the termios path without hardware) ────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::admission::BenchChainAuthority;
    use crate::tna_evidence as tna;

    /// Read up to `buf.len()` bytes from the pty MASTER side (what the slave
    /// wrote shows up here) with a bounded wait.
    fn master_read(master: RawFd, buf: &mut [u8]) -> usize {
        let mut pfd = libc::pollfd {
            fd: master,
            events: libc::POLLIN,
            revents: 0,
        };
        let ready = unsafe { libc::poll(&mut pfd, 1, 2_000) };
        assert!(ready > 0, "master sees the slave's bytes");
        let n = unsafe { libc::read(master, buf.as_mut_ptr().cast(), buf.len()) };
        assert!(n >= 0, "master read");
        n as usize
    }

    /// An open pty pair + the slave's device path.
    struct Pty {
        master: RawFd,
        slave: RawFd,
        path: String,
    }

    impl Pty {
        fn new() -> Self {
            let mut master: libc::c_int = 0;
            let mut slave: libc::c_int = 0;
            let rc = unsafe {
                libc::openpty(
                    &mut master,
                    &mut slave,
                    std::ptr::null_mut(),
                    std::ptr::null(),
                    std::ptr::null(),
                )
            };
            assert_eq!(rc, 0, "openpty");
            let mut name = [0u8; 64];
            let n = unsafe { libc::ptsname_r(master, name.as_mut_ptr().cast(), name.len()) };
            assert_eq!(n, 0, "ptsname_r");
            let end = name.iter().position(|&b| b == 0).expect("NUL");
            Self {
                master,
                slave,
                path: String::from_utf8_lossy(&name[..end]).into_owned(),
            }
        }
    }

    impl Drop for Pty {
        fn drop(&mut self) {
            unsafe {
                libc::close(self.master);
                libc::close(self.slave);
            }
        }
    }

    fn auth() -> BenchChainAuthority {
        BenchChainAuthority::for_unit_tests()
    }

    #[test]
    fn device_and_clock_facts_are_pinned() {
        assert_eq!(CHAIN_UART_DEVICE, "/dev/ttyS3");
        assert_eq!(HOST_APB_CLOCK_HZ, 50_000_000);
        // The two reference clocks stay distinct: chip-side 24 MHz law vs
        // host-side 50 MHz APB.
        assert_eq!(tna::UART_REF_CLOCK_HZ, 24_000_000);
        // The ioctl request words match the asm-generic encoding the kernel
        // header defines (verified against /usr/include/asm-generic/ioctls.h).
        assert_eq!(TCGETS2 as u64, 0x802C_542A);
        assert_eq!(TCSETS2 as u64, 0x402C_542B);
        assert_eq!(TERMIO2_SIZE, 44);
    }

    #[test]
    fn standard_speed_table_covers_the_pinned_bauds() {
        assert_eq!(standard_speed(tna::ENUMERATION_BAUD), Some(libc::B115200));
        assert_eq!(standard_speed(tna::MINING_BAUD), Some(libc::B3000000));
        assert_eq!(standard_speed(0), None);
        assert_eq!(standard_speed(2_750_000), None, "off-table -> BOTHER");
    }

    #[test]
    fn pty_open_is_exclusive_and_second_open_refuses() {
        let pty = Pty::new();
        let bus =
            TermiosBus::open_exclusive(&pty.path, &auth(), tna::ENUMERATION_BAUD).expect("open");
        assert_eq!(bus.baud(), tna::ENUMERATION_BAUD);
        // TIOCEXCL: any other opener gets EBUSY.
        let cpath = std::ffi::CString::new(pty.path.clone()).unwrap();
        let second = unsafe { libc::open(cpath.as_ptr(), libc::O_RDWR | libc::O_NOCTTY) };
        assert!(second < 0, "second open must fail under TIOCEXCL");
        assert_eq!(
            std::io::Error::last_os_error().raw_os_error(),
            Some(libc::EBUSY)
        );
        drop(bus);
        // And exclusivity dies with the handle.
        let third = unsafe { libc::open(cpath.as_ptr(), libc::O_RDWR | libc::O_NOCTTY) };
        assert!(third >= 0, "exclusivity released on drop");
        unsafe { libc::close(third) };
    }

    #[test]
    fn pty_loopback_write_drains_and_reads_back() {
        let pty = Pty::new();
        let mut bus =
            TermiosBus::open_exclusive(&pty.path, &auth(), tna::ENUMERATION_BAUD).expect("open");
        let frame = crate::tna_evidence::build_read_request(0, crate::tna_evidence::REG_CHIP_ID, 1)
            .unwrap();
        bus.write_frame(&frame).expect("write+drain");
        assert_eq!(bus.tx_queue_bytes().unwrap(), 0, "drained");
        // What the (slave-side) bus wrote appears on the pty MASTER.
        let mut seen = Vec::new();
        let mut buf = [0u8; 64];
        while seen.len() < frame.len() {
            let n = master_read(pty.master, &mut buf);
            assert!(n > 0, "pty delivers the written frame");
            seen.extend_from_slice(&buf[..n]);
        }
        assert_eq!(seen, frame);
    }

    #[test]
    fn pty_baud_switch_standard_then_bother_survives() {
        let pty = Pty::new();
        let mut bus =
            TermiosBus::open_exclusive(&pty.path, &auth(), tna::ENUMERATION_BAUD).expect("open");
        // Standard re-speed (the mining baud).
        bus.set_baud(tna::MINING_BAUD).expect("B3000000");
        assert_eq!(bus.baud(), tna::MINING_BAUD);
        // Off-table rate goes through the BOTHER/termios2 custom-divisor path.
        bus.set_baud(2_750_000).expect("BOTHER fallback");
        assert_eq!(bus.baud(), 2_750_000);
        // The line still carries bytes after both re-speeds (slave write ->
        // master read).
        let probe = [0x5Au8, 0x01, 0x02];
        bus.write_frame(&probe).expect("write after re-speeds");
        let mut buf = [0u8; 8];
        let n = master_read(pty.master, &mut buf);
        assert_eq!(&buf[..n.min(probe.len())], &probe[..n.min(probe.len())]);
        assert!(n >= probe.len());
        // Zero baud is refused.
        assert!(bus.set_baud(0).is_err());
    }

    #[test]
    fn read_times_out_cleanly_with_zero_bytes() {
        let pty = Pty::new();
        let mut bus =
            TermiosBus::open_exclusive(&pty.path, &auth(), tna::ENUMERATION_BAUD).expect("open");
        let mut buf = [0u8; 4];
        let start = std::time::Instant::now();
        let n = bus.read(&mut buf, 50_000).expect("poll+read");
        assert_eq!(n, 0, "nothing to read on a quiet pty");
        assert!(
            start.elapsed() >= std::time::Duration::from_millis(45),
            "the poll honored the timeout"
        );
    }
}

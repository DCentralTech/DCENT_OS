// SPDX-License-Identifier: GPL-3.0-only
//! CV1835 serial resource acquisition. The supervisor must retain a real fence
//! against privileged opens, existing descriptors and relay reload for the
//! entire ownership interval. TIOCEXCL alone provides none of those guarantees.
//! Kernel settings are observations of the descriptor, never physical baud proof.

use crate::serial::cv_tty_readback::CvChain;
use dcentrald_common::s19k_braiins_tmp_deploy::s19k_sha256_hex;
use std::fs::{self, File, Metadata, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt};
use std::path::Path;

// r16-stock-evidence/FIXTURES_MANIFEST.json, fdt_cv1835_miner_emmc.dtb.
pub const DTB_SHA: &str = "5b62a37db90b81a6d6cfac00d9ae515e5024b54d82330cb5b264b54f020659d2";

/// Implement only in the installer/supervisor integration after it has fenced
/// pre-existing and restarting privileged owners. The check also verifies
/// that electrical power remains disarmed. A service must maintain its own
/// persistent failed-cut quarantine independently of a tty handle.
pub trait SupervisorCustody: Send + Sync {
    fn check_pre_power_fence(&self) -> io::Result<()>;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CvBaud {
    Enumeration115200,
    Stock937500,
    Requested3125000,
}

impl CvBaud {
    pub const fn rate(self) -> u32 {
        match self {
            Self::Enumeration115200 => 115_200,
            Self::Stock937500 => 937_500,
            Self::Requested3125000 => 3_125_000,
        }
    }
}

fn require(ok: bool, detail: &'static str) -> io::Result<()> {
    if ok {
        Ok(())
    } else {
        Err(io::Error::new(io::ErrorKind::InvalidData, detail))
    }
}

pub fn no_relay(sys: &Path) -> io::Result<()> {
    require(
        fs::metadata(sys.join("module"))?.is_dir(),
        "sysfs module directory missing",
    )?;
    match fs::symlink_metadata(sys.join("module/uart_trans")) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
        Ok(_) => Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "stock uart_trans present",
        )),
    }
}

#[derive(PartialEq, Eq, Debug, Clone, Copy)]
struct Device {
    fs_device: u64,
    inode: u64,
    rdev: u64,
}

impl Device {
    fn from_metadata(m: Metadata) -> io::Result<Self> {
        require(m.file_type().is_char_device(), "expected character device")?;
        Ok(Self {
            fs_device: m.dev(),
            inode: m.ino(),
            rdev: m.rdev(),
        })
    }
}

pub fn check_dtb(sys: &Path) -> io::Result<()> {
    let mut dtb = Vec::with_capacity(17_895);
    File::open(sys.join("firmware/fdt"))?
        .take(17_896)
        .read_to_end(&mut dtb)?;
    require(
        dtb.len() == 17_895 && s19k_sha256_hex(&dtb) == DTB_SHA,
        "running FDT differs from the held resource contract",
    )
}

pub fn verify_resource(sys: &Path, slot: CvChain, rdev: u64) -> io::Result<()> {
    let (tty, alias_node, start) = slot.expected();
    let base = sys.join("firmware/devicetree/base");
    let expected_node = fs::canonicalize(base.join(&alias_node[1..]))?;
    let alias = fs::read(base.join("aliases").join(format!("serial{}", &tty[4..])))?;
    require(
        alias == [alias_node.as_bytes(), &[0]].concat(),
        "swapped DT serial alias",
    )?;
    let dev_id = format!("{}:{}", libc::major(rdev), libc::minor(rdev));
    let class = fs::canonicalize(sys.join("class/tty").join(tty))?;
    let char_device = fs::canonicalize(sys.join("dev/char").join(&dev_id))?;
    let devices = fs::canonicalize(sys.join("devices"))?;
    require(
        class == char_device
            && class.starts_with(&devices)
            && class.file_name() == Some(tty.as_ref()),
        "tty class/rdev mismatch",
    )?;
    require(
        fs::read_to_string(class.join("dev"))?.trim() == dev_id,
        "sysfs dev number mismatch",
    )?;

    // The kernel may insert intermediate serial-controller devices. Require
    // the nearest actual OF binding, never search past a mismatched binding.
    let mut found = false;
    for ancestor in class.ancestors().take_while(|p| p.starts_with(&devices)) {
        match fs::canonicalize(ancestor.join("of_node")) {
            Ok(node) => {
                require(node == expected_node, "tty bound to a different OF node")?;
                found = true;
                break;
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                // A dangling nearest binding is different from an absent
                // binding. Never inherit a grandparent across it.
                match fs::symlink_metadata(ancestor.join("of_node")) {
                    Err(missing) if missing.kind() == io::ErrorKind::NotFound => {}
                    Err(other) => return Err(other),
                    Ok(_) => {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "dangling OF binding",
                        ))
                    }
                }
            }
            Err(e) => return Err(e),
        }
    }
    require(found, "tty lacks kernel OF binding")?;
    // Exact 2 address cells and 2 size cells in the pinned root DTB.
    let reg = [start.to_be_bytes(), 0x1000u64.to_be_bytes()].concat();
    require(
        fs::read(expected_node.join("reg"))? == reg,
        "UART resource range mismatch",
    )?;
    for (file, expected) in [
        ("compatible", &b"snps,dw-apb-uart\0"[..]),
        ("status", b"okay\0"),
        ("reg-shift", &2u32.to_be_bytes()),
        ("reg-io-width", &4u32.to_be_bytes()),
        ("clock-frequency", &200_000_000u32.to_be_bytes()),
    ] {
        require(
            fs::read(expected_node.join(file))? == expected,
            "UART DT property mismatch",
        )?;
    }
    Ok(())
}

pub struct OpenTty {
    file: File,
    dev: Device,
    slot: CvChain,
}

fn syscall(ret: libc::c_int) -> io::Result<()> {
    if ret < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn exclusive_state(file: &File) -> io::Result<bool> {
    let mut active: libc::c_int = 0;
    // SAFETY: TIOCGEXCL writes exactly one int on this owned descriptor.
    syscall(unsafe { libc::ioctl(file.as_raw_fd(), libc::TIOCGEXCL, &mut active) })?;
    match active {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid kernel tty exclusive flag",
        )),
    }
}

impl OpenTty {
    pub fn open(slot: CvChain, custodian: &impl SupervisorCustody) -> io::Result<Self> {
        let sys = Path::new("/sys");
        let path = Path::new("/dev").join(slot.expected().0);
        custodian.check_pre_power_fence()?;
        no_relay(sys)?;
        let dev = Device::from_metadata(fs::symlink_metadata(&path)?)?;
        verify_resource(sys, slot, dev.rdev)?;
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NOCTTY | libc::O_NONBLOCK | libc::O_CLOEXEC)
            .open(&path)?;
        require(
            Device::from_metadata(file.metadata()?)? == dev,
            "opened FD differs from device node",
        )?;
        verify_resource(sys, slot, dev.rdev)?;
        // SAFETY: this close-owned File is live; neither command takes a pointer.
        syscall(unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) })?;
        // Privileged opens can succeed on an already-exclusive tty. Refuse
        // somebody else's existing flag rather than taking it as our own.
        require(!exclusive_state(&file)?, "tty already marked exclusive")?;
        custodian.check_pre_power_fence()?;
        no_relay(sys)?;
        // SAFETY: the FD remains owned and TIOCEXCL has no pointer argument.
        syscall(unsafe { libc::ioctl(file.as_raw_fd(), libc::TIOCEXCL) })?;
        let port = Self { file, dev, slot };
        port.revalidate(custodian)?;
        Ok(port)
    }

    pub fn revalidate(&self, custodian: &impl SupervisorCustody) -> io::Result<()> {
        custodian.check_pre_power_fence()?;
        let sys = Path::new("/sys");
        no_relay(sys)?;
        let node = Path::new("/dev").join(self.slot.expected().0);
        require(
            Device::from_metadata(self.file.metadata()?)? == self.dev
                && Device::from_metadata(fs::symlink_metadata(node)?)? == self.dev,
            "descriptor or device node changed",
        )?;
        verify_resource(sys, self.slot, self.dev.rdev)?;
        require(exclusive_state(&self.file)?, "kernel tty exclusivity lost")
    }

    pub fn slot(&self) -> CvChain {
        self.slot
    }

    pub fn configure_baud(
        &self,
        baud: CvBaud,
        custodian: &impl SupervisorCustody,
    ) -> io::Result<libc::termios2> {
        transition(
            &self.file,
            baud,
            || self.revalidate(custodian),
            read_settings,
            set_settings,
        )
    }

    pub fn write_all_checked(
        &mut self,
        custodian: &impl SupervisorCustody,
        data: &[u8],
    ) -> io::Result<()> {
        self.revalidate(custodian)?;
        self.file.write_all(data)?;
        self.revalidate(custodian)
    }

    pub fn read_checked(
        &mut self,
        custodian: &impl SupervisorCustody,
        buf: &mut [u8],
    ) -> io::Result<usize> {
        self.revalidate(custodian)?;
        match self.file.read(buf) {
            Ok(n) => Ok(n),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => Ok(0),
            Err(e) => Err(e),
        }
    }
}

fn read_settings(file: &File) -> io::Result<libc::termios2> {
    let mut settings = std::mem::MaybeUninit::<libc::termios2>::uninit();
    // SAFETY: successful TCGETS2 initializes the complete native UAPI structure.
    syscall(unsafe { libc::ioctl(file.as_raw_fd(), libc::TCGETS2, settings.as_mut_ptr()) })?;
    Ok(unsafe { settings.assume_init() })
}

fn set_settings(file: &File, settings: &libc::termios2) -> io::Result<()> {
    // SAFETY: settings lives for the synchronous TCSETS2 ioctl on the owned FD.
    syscall(unsafe { libc::ioctl(file.as_raw_fd(), libc::TCSETS2, settings) })
}

fn transition<F>(
    same_fd: &File,
    baud: CvBaud,
    mut custody: F,
    mut get: impl FnMut(&File) -> io::Result<libc::termios2>,
    mut set: impl FnMut(&File, &libc::termios2) -> io::Result<()>,
) -> io::Result<libc::termios2>
where
    F: FnMut() -> io::Result<()>,
{
    custody()?;
    let mut requested = get(same_fd)?;
    requested.c_iflag = 0;
    requested.c_oflag = 0;
    requested.c_lflag = 0;
    requested.c_cflag &= !(libc::CBAUD
        | (libc::CBAUD << libc::IBSHIFT)
        | libc::CSIZE
        | libc::PARENB
        | libc::PARODD
        | libc::CSTOPB
        | libc::CRTSCTS);
    requested.c_cflag |=
        libc::CS8 | libc::CREAD | libc::CLOCAL | libc::BOTHER | (libc::BOTHER << libc::IBSHIFT);
    requested.c_ispeed = baud.rate();
    requested.c_ospeed = baud.rate();
    requested.c_cc[libc::VMIN] = 1;
    requested.c_cc[libc::VTIME] = 0;
    custody()?;
    set(same_fd, &requested)?;
    let got = get(same_fd)?;
    custody()?;
    require(
        got.c_cflag == requested.c_cflag
            && got.c_ispeed == requested.c_ispeed
            && got.c_ospeed == requested.c_ospeed
            && got.c_iflag == requested.c_iflag
            && got.c_oflag == requested.c_oflag
            && got.c_lflag == requested.c_lflag
            && got.c_cc == requested.c_cc
            && got.c_line == requested.c_line,
        "CV termios2 readback differs from request",
    )?;
    Ok(got)
}

pub struct CvTtys<C: SupervisorCustody> {
    // Drop descriptors before releasing the external supervisor fence.
    ports: Vec<OpenTty>,
    custodian: C,
}

impl<C: SupervisorCustody + 'static> CvTtys<C> {
    pub fn slots(&self) -> Vec<CvChain> {
        self.ports.iter().map(|p| p.slot).collect()
    }

    pub fn port_mut(&mut self, slot: CvChain) -> Option<&mut OpenTty> {
        self.ports.iter_mut().find(|p| p.slot == slot)
    }

    pub fn custodian(&self) -> &C {
        &self.custodian
    }

    pub async fn acquire(slots: Vec<CvChain>, custodian: C) -> io::Result<Self> {
        tokio::task::spawn_blocking(move || {
            check_dtb(Path::new("/sys"))?;
            let ports = acquire_slots(&slots, |slot| OpenTty::open(slot, &custodian))?;
            Ok(Self { ports, custodian })
        })
        .await?
    }

    /// Consumes the owner. An ambiguous setter, failed readback or changed
    /// binding drops every acquired FD and cannot be retried on this owner.
    pub async fn configure(
        self,
        slot: CvChain,
        baud: CvBaud,
    ) -> io::Result<(Self, libc::termios2)> {
        tokio::task::spawn_blocking(move || {
            let port = self
                .ports
                .iter()
                .find(|p| p.slot == slot)
                .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "unacquired CV slot"))?;
            let observed = transition(
                &port.file,
                baud,
                || port.revalidate(&self.custodian),
                read_settings,
                set_settings,
            )?;
            Ok((self, observed))
        })
        .await?
    }
}

fn acquire_slots<T>(
    slots: &[CvChain],
    mut open: impl FnMut(CvChain) -> io::Result<T>,
) -> io::Result<Vec<T>> {
    require(!slots.is_empty() && slots.len() <= 4, "invalid slot count")?;
    for (i, slot) in slots.iter().enumerate() {
        require(!slots[..i].contains(slot), "duplicate CV chain")?;
    }
    slots.iter().copied().map(&mut open).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;
    use std::os::unix::fs::symlink;
    use std::path::PathBuf;

    struct Scratch(PathBuf);
    impl Scratch {
        fn new() -> Self {
            static ID: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
            let mut module_hash = 0xcbf2_9ce4_8422_2325u64;
            for b in module_path!().as_bytes() {
                module_hash ^= u64::from(*b);
                module_hash = module_hash.wrapping_mul(0x0000_0100_0000_01b3);
            }
            loop {
                let n = ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                let p = std::env::temp_dir().join(format!(
                    "cv1835-tty-{}-{module_hash:016x}-{n}",
                    std::process::id()
                ));
                match fs::create_dir(&p) {
                    Ok(()) => return Self(p),
                    Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                    Err(e) => panic!("failed to create scratch dir {}: {e}", p.display()),
                }
            }
        }
    }
    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn descriptor_resource_and_alias_must_join() {
        let root = Scratch::new();
        let sys = &root.0;
        let base = sys.join("firmware/devicetree/base");
        let port = sys.join("devices/platform/4150000.serial");
        let node = base.join("serial@04150000");
        let tty = port.join("tty/ttyS1");
        for dir in [
            &base.join("aliases"),
            &node,
            &tty,
            &sys.join("dev/char"),
            &sys.join("class/tty"),
        ] {
            fs::create_dir_all(dir).unwrap();
        }
        let held = include_bytes!("../../../../../br2_external_dcentos/board/cvitek/r16-stock-evidence/fixtures/fdt_cv1835_miner_emmc.dtb");
        fs::write(sys.join("firmware/fdt"), held).unwrap();
        check_dtb(sys).unwrap();
        fs::write(base.join("aliases/serial1"), b"/serial@04150000\0").unwrap();
        fs::write(
            node.join("reg"),
            [0x4150000u64.to_be_bytes(), 0x1000u64.to_be_bytes()].concat(),
        )
        .unwrap();
        for (file, bytes) in [
            ("compatible", &b"snps,dw-apb-uart\0"[..]),
            ("status", b"okay\0"),
            ("reg-shift", &2u32.to_be_bytes()),
            ("reg-io-width", &4u32.to_be_bytes()),
            ("clock-frequency", &200_000_000u32.to_be_bytes()),
        ] {
            fs::write(node.join(file), bytes).unwrap();
        }
        fs::write(tty.join("dev"), b"4:65\n").unwrap();
        symlink(&node, port.join("of_node")).unwrap();
        symlink(&tty, sys.join("dev/char/4:65")).unwrap();
        symlink(&tty, sys.join("class/tty/ttyS1")).unwrap();
        let rdev = libc::makedev(4, 65);
        verify_resource(sys, CvChain::Chain0, rdev).unwrap();
        // The retained ancestor has a valid node, but the nearer broken
        // binding must still refuse before any ioctl.
        symlink(base.join("missing"), tty.join("of_node")).unwrap();
        assert!(verify_resource(sys, CvChain::Chain0, rdev).is_err());
        fs::remove_file(tty.join("of_node")).unwrap();
        assert!(verify_resource(sys, CvChain::Chain0, libc::makedev(4, 66)).is_err());
        assert!(
            Device::from_metadata(File::open(tty.join("dev")).unwrap().metadata().unwrap())
                .is_err()
        );
        fs::write(base.join("aliases/serial1"), b"/serial@04160000\0").unwrap();
        assert!(verify_resource(sys, CvChain::Chain0, rdev).is_err());
        fs::write(base.join("aliases/serial1"), b"/serial@04150000\0").unwrap();
        fs::remove_file(port.join("of_node")).unwrap();
        symlink(&base, port.join("of_node")).unwrap();
        assert!(verify_resource(sys, CvChain::Chain0, rdev).is_err());
        fs::write(sys.join("firmware/fdt"), b"other FDT").unwrap();
        assert!(check_dtb(sys).is_err());
        assert!(no_relay(sys).is_err());
        fs::create_dir(sys.join("module")).unwrap();
        no_relay(sys).unwrap();
        fs::create_dir_all(sys.join("module/uart_trans")).unwrap();
        assert!(no_relay(sys).is_err());
    }

    #[test]
    fn duplicate_before_open_and_partial_acquisition_closes() {
        let scratch = Scratch::new();
        let path = scratch.0.join("fixture");
        let mut calls = 0;
        let mut dup_open = |_| {
            calls += 1;
            File::create(&path)
        };
        assert!(acquire_slots(&[CvChain::Chain0, CvChain::Chain0], &mut dup_open).is_err());
        assert_eq!(calls, 0);
        struct MockPort<'a>(&'a Cell<u8>);
        impl Drop for MockPort<'_> {
            fn drop(&mut self) {
                self.0.set(self.0.get() + 1);
            }
        }
        let closed = Cell::new(0);
        let outcome = acquire_slots(&[CvChain::Chain0, CvChain::Chain1], |slot| {
            if slot == CvChain::Chain1 {
                return Err(io::Error::other("second slot already owned"));
            }
            Ok(MockPort(&closed))
        });
        assert!(outcome.is_err());
        assert_eq!(closed.get(), 1);
    }

    #[test]
    fn transition_uses_one_fd_and_checks_both_selectors_and_speeds() {
        let scratch = Scratch::new();
        let fd = File::create(scratch.0.join("ordinary")).unwrap();
        for case in [
            "good",
            "setter",
            "input-selector",
            "output-selector",
            "input-speed",
            "output-speed",
            "custody-before",
            "custody-after",
        ] {
            // SAFETY: termios2 contains only integer fields and a byte array.
            let settings = Cell::new(unsafe { std::mem::zeroed::<libc::termios2>() });
            let writes = Cell::new(0);
            let checks = Cell::new(0);
            let result = transition(
                &fd,
                CvBaud::Requested3125000,
                || {
                    checks.set(checks.get() + 1);
                    require(
                        !((case == "custody-before" && checks.get() == 2)
                            || (case == "custody-after" && checks.get() == 3)),
                        "custody lost",
                    )
                },
                |file| {
                    assert_eq!(file.as_raw_fd(), fd.as_raw_fd());
                    let mut got = settings.get();
                    if writes.get() > 0 {
                        match case {
                            "input-selector" => got.c_cflag &= !(libc::BOTHER << libc::IBSHIFT),
                            "output-selector" => got.c_cflag &= !libc::BOTHER,
                            "input-speed" => got.c_ispeed = 115_200,
                            "output-speed" => got.c_ospeed = 115_200,
                            _ => {}
                        }
                    }
                    Ok(got)
                },
                |file, value| {
                    assert_eq!(file.as_raw_fd(), fd.as_raw_fd());
                    writes.set(writes.get() + 1);
                    require(case != "setter", "setter failed")?;
                    settings.set(*value);
                    Ok(())
                },
            );
            assert_eq!(result.is_ok(), case == "good", "{case}");
            assert_eq!(writes.get(), u32::from(case != "custody-before"), "{case}");
            if let Ok(got) = result {
                assert_eq!((got.c_ispeed, got.c_ospeed), (3_125_000, 3_125_000));
                assert_eq!(got.c_cflag & libc::CBAUD, libc::BOTHER);
                assert_eq!((got.c_cflag >> libc::IBSHIFT) & libc::CBAUD, libc::BOTHER);
            }
        }
        assert_eq!(CvBaud::Enumeration115200.rate(), 115_200);
    }
}

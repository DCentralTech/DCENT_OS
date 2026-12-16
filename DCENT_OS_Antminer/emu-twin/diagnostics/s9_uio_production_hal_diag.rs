//! Private, Root-admitted emulator diagnostic. Not a canonical Cargo example.
//!
//! Opens only the three name-derived S9 groups through unchanged default HAL,
//! and reads only the public common VERSION accessor. O_RDWR/PROT_WRITE belong
//! to the production open API; no register write, FIFO/IRQ operation or hardware
//! admission is authored here. Kernel/model effects of open/mmap are not excluded.
#![forbid(unsafe_code)]

#[cfg(any(
    feature = "sim-hal",
    feature = "lab",
    feature = "recovery-tool",
    feature = "axi-ioctl-debug"
))]
compile_error!("This diagnostic requires unchanged default HAL features only");
#[cfg(not(all(
    target_os = "linux",
    target_arch = "arm",
    target_env = "musl",
    target_pointer_width = "32",
    target_endian = "little"
)))]
compile_error!("This private diagnostic is for the Root-qualified ARMv7 musl guest");

use dcentrald_hal::fpga_chain::FpgaChain;
use dcentrald_hal::uio::UIO_MAP_SIZE;
use nix::errno::Errno;
use nix::sys::stat::{fstat, major, minor, SFlag};
use serde::Serialize;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
const SYS_UIO: &str = "/sys/class/uio";
const REPORT_CAP: usize = 4 * 1024 * 1024;
const PROC_CAP: usize = 1024 * 1024;

fn require(ok: bool, why: &str) -> Result<()> {
    if ok {
        Ok(())
    } else {
        Err(io::Error::other(why).into())
    }
}

fn bounded_bytes(path: impl AsRef<Path>, cap: usize) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    File::open(path)?.take((cap + 1) as u64).read_to_end(&mut bytes)?;
    require(bytes.len() <= cap, "bounded complete metadata read")?;
    Ok(bytes)
}

fn text(path: impl AsRef<Path>, cap: usize) -> Result<String> {
    Ok(String::from_utf8(bounded_bytes(path, cap)?)?)
}

fn scalar(path: impl AsRef<Path>) -> Result<String> {
    let raw = text(path, 4096)?;
    require(raw.ends_with('\n'), "complete sysfs scalar")?;
    let value = &raw[..raw.len() - 1];
    require(
        !value.is_empty()
            && value.is_ascii()
            && !value.bytes().any(|byte| matches!(byte, 0 | b'\n' | b'\r')),
        "single nonempty ASCII sysfs scalar",
    )?;
    Ok(value.to_owned())
}

fn link(path: impl AsRef<Path>) -> Result<String> {
    let value = fs::read_link(path)?
        .into_os_string()
        .into_string()
        .map_err(|_| io::Error::other("non-UTF8 fixed metadata link"))?;
    require(value.len() <= 4096, "bounded metadata link")?;
    Ok(value)
}

fn decimal(value: &str) -> Result<u64> {
    require(
        !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit()),
        "unsigned decimal scalar",
    )?;
    Ok(value.parse()?)
}

fn hexadecimal(value: &str) -> Result<u64> {
    let digits = value
        .strip_prefix("0x")
        .ok_or_else(|| io::Error::other("sysfs hexadecimal prefix"))?;
    require(
        !digits.is_empty() && digits.bytes().all(|byte| byte.is_ascii_hexdigit()),
        "sysfs hexadecimal digits",
    )?;
    Ok(u64::from_str_radix(digits, 16)?)
}

#[derive(Clone, Serialize)]
struct Descriptor {
    number: u8,
    name: String,
    dev_major: u64,
    dev_minor: u64,
    map0_addr: u64,
    map0_size: u64,
    map0_offset: u64,
    driver_link: String,
}

#[derive(Clone, Serialize)]
struct Group {
    chain_id: u8,
    uio_base: u8,
    numbers: [u8; 4],
    names: [String; 4],
}

fn registry() -> Result<(String, u64)> {
    let raw = text("/proc/devices", 65536)?;
    let mut character = false;
    let mut rows = 0;
    let mut uio_majors = BTreeSet::new();
    for line in raw.lines() {
        match line.trim() {
            "Character devices:" => character = true,
            "Block devices:" => character = false,
            "" => continue,
            _ if character => {
                let parts: Vec<_> = line.split_whitespace().collect();
                require(parts.len() == 2, "complete character registration row")?;
                let number = decimal(parts[0])?;
                rows += 1;
                require(rows <= 256, "bounded character registration rows")?;
                // Repeated majors and names are retained in raw; they are legal.
                if parts[1] == "uio" {
                    uio_majors.insert(number);
                }
            }
            _ => {}
        }
    }
    require(uio_majors.len() == 1, "one observed uio major registration")?;
    let uio_major = *uio_majors
        .iter()
        .next()
        .ok_or_else(|| io::Error::other("missing uio registration"))?;
    Ok((raw, uio_major))
}

fn census(uio_major: u64) -> Result<Vec<Descriptor>> {
    let mut numbers = BTreeSet::new();
    for entry in fs::read_dir(SYS_UIO)? {
        let entry = entry?;
        let filename = entry.file_name();
        let name = filename
            .to_str()
            .ok_or_else(|| io::Error::other("non-UTF8 UIO directory name"))?;
        let digits = name
            .strip_prefix("uio")
            .ok_or_else(|| io::Error::other("unexpected class/uio entry"))?;
        let number: u8 = decimal(digits)?.try_into()?;
        require(name == format!("uio{number}"), "canonical UIO directory number")?;
        require(numbers.insert(number) && numbers.len() <= 32, "unique bounded UIO census")?;
    }
    require(!numbers.is_empty(), "nonempty live UIO census")?;
    let mut descriptors = Vec::new();
    for number in numbers {
        let root = PathBuf::from(SYS_UIO).join(format!("uio{number}"));
        let name = scalar(root.join("name"))?;
        let dev = scalar(root.join("dev"))?;
        let parts: Vec<_> = dev.split(':').collect();
        require(parts.len() == 2, "sysfs major:minor")?;
        let dev_major = decimal(parts[0])?;
        let dev_minor = decimal(parts[1])?;
        require(dev_major == uio_major, "each sysfs UIO has registered major")?;
        let map = root.join("maps/map0");
        let descriptor = Descriptor {
            number,
            name,
            dev_major,
            dev_minor,
            map0_addr: hexadecimal(&scalar(map.join("addr"))?)?,
            map0_size: hexadecimal(&scalar(map.join("size"))?)?,
            map0_offset: hexadecimal(&scalar(map.join("offset"))?)?,
            driver_link: link(root.join("device/driver"))?,
        };
        descriptors.push(descriptor);
    }
    Ok(descriptors)
}

fn groups(descriptors: &[Descriptor]) -> Result<Vec<Group>> {
    let mut result = Vec::new();
    let mut used = BTreeSet::new();
    // These chain identities are the selected S9 contract, never UIO positions.
    for chain_id in [6_u8, 7, 8] {
        let wanted = [
            vec![format!("chain{chain_id}-common")],
            vec![format!("chain{chain_id}-cmd"), format!("chain{chain_id}-cmd-rx")],
            vec![format!("chain{chain_id}-work-rx")],
            vec![format!("chain{chain_id}-work-tx")],
        ];
        let mut selected = Vec::new();
        for alternatives in wanted {
            let matches: Vec<_> = descriptors
                .iter()
                .filter(|descriptor| alternatives.contains(&descriptor.name))
                .collect();
            require(matches.len() == 1, "exact unique name for each chain role")?;
            selected.push(matches[0]);
        }
        let base = selected[0].number;
        require(base.checked_add(3).is_some(), "four UIO numbers fit the production u8 API")?;
        let first_addr = selected[0].map0_addr;
        for (index, descriptor) in selected.iter().enumerate() {
            require(
                descriptor.number == base + index as u8 && used.insert(descriptor.number),
                "live names define nonoverlapping consecutive UIO groups",
            )?;
            require(
                descriptor.map0_size == UIO_MAP_SIZE as u64
                    && descriptor.map0_offset == 0
                    && descriptor.map0_addr
                        == first_addr
                            .checked_add(index as u64 * UIO_MAP_SIZE as u64)
                            .ok_or_else(|| io::Error::other("map address overflow"))?,
                "name-derived map0 geometry matches unchanged production window",
            )?;
            require(
                Path::new(&descriptor.driver_link).file_name().and_then(|name| name.to_str())
                    == Some("uio_pdrv_genirq"),
                "selected platform UIO driver metadata",
            )?;
        }
        result.push(Group {
            chain_id,
            uio_base: base,
            numbers: std::array::from_fn(|index| selected[index].number),
            names: std::array::from_fn(|index| selected[index].name.clone()),
        });
    }
    require(used.len() == 12, "exact twelve name-selected chain descriptors")?;
    Ok(result)
}

fn node_identity(descriptor: &Descriptor) -> Result<Value> {
    let path = format!("/dev/uio{}", descriptor.number);
    let metadata = fs::symlink_metadata(&path)?;
    require(
        metadata.file_type().is_char_device()
            && metadata.uid() == 0
            && metadata.gid() == 0
            && metadata.mode() & 0o7777 == 0o600
            && metadata.nlink() == 1,
        "fresh private character node ownership/mode/type",
    )?;
    require(
        major(metadata.rdev()) == descriptor.dev_major
            && minor(metadata.rdev()) == descriptor.dev_minor,
        "actual character node rdev matches live sysfs dev",
    )?;
    Ok(json!({"path":path,"dev":metadata.dev(),"ino":metadata.ino(),
        "rdev":metadata.rdev(),"major":major(metadata.rdev()),"minor":minor(metadata.rdev()),
        "mode":metadata.mode(),"uid":metadata.uid(),"gid":metadata.gid(),"nlink":metadata.nlink()}))
}

fn live_fd(fd: i32, descriptor: &Descriptor) -> Result<Value> {
    require(fd >= 0, "default production hardware fd exists")?;
    let metadata = fstat(fd)?;
    let node = fs::symlink_metadata(format!("/dev/uio{}", descriptor.number))?;
    require(
        SFlag::from_bits_truncate(metadata.st_mode).contains(SFlag::S_IFCHR)
            && major(metadata.st_rdev) == descriptor.dev_major
            && minor(metadata.st_rdev) == descriptor.dev_minor
            && metadata.st_dev as u64 == node.dev()
            && metadata.st_ino as u64 == node.ino()
            && metadata.st_mode as u32 == node.mode()
            && metadata.st_uid == node.uid()
            && metadata.st_gid == node.gid()
            && metadata.st_nlink as u64 == node.nlink(),
        "actual fstat character identity matches selected sysfs dev",
    )?;
    let target = link(format!("/proc/self/fd/{fd}"))?;
    require(target == format!("/dev/uio{}", descriptor.number), "actual owned fd link")?;
    let fdinfo = text(format!("/proc/self/fdinfo/{fd}"), 4096)?;
    let mut fields = BTreeMap::new();
    for line in fdinfo.lines() {
        let (key, value) = line
            .split_once(':')
            .ok_or_else(|| io::Error::other("complete fdinfo field"))?;
        require(fields.insert(key.trim(), value.trim()).is_none(), "unique fdinfo keys")?;
    }
    let flags = fields.get("flags").ok_or_else(|| io::Error::other("fdinfo flags"))?;
    require(!flags.is_empty() && flags.bytes().all(|byte| (b'0'..=b'7').contains(&byte)), "octal fdinfo flags")?;
    require(
        u64::from_str_radix(flags, 8)? & libc::O_ACCMODE as u64 == libc::O_RDWR as u64,
        "actual production O_RDWR fd",
    )?;
    drop(fields);
    Ok(json!({"number":descriptor.number,"fd":fd,"target":target,"fdinfo":fdinfo,
        "fstat":{"dev":metadata.st_dev as u64,"ino":metadata.st_ino as u64,
        "rdev":metadata.st_rdev as u64,"major":major(metadata.st_rdev),"minor":minor(metadata.st_rdev),
        "mode":metadata.st_mode as u32,"uid":metadata.st_uid,"gid":metadata.st_gid,
        "nlink":metadata.st_nlink as u64}}))
}

#[derive(Clone, Eq, PartialEq, Serialize)]
struct Mapping {
    low: u64,
    high: u64,
    permissions: String,
    offset: u64,
    device: String,
    inode: u64,
    path: String,
}

fn selected_mappings(raw: &str, selected: &BTreeSet<String>) -> Result<Vec<Mapping>> {
    require(raw.ends_with('\n'), "complete self maps text")?;
    let mut result = Vec::new();
    for (count, line) in raw.lines().enumerate() {
        require(count < 8192, "bounded self maps rows")?;
        let fields: Vec<_> = line.split_whitespace().collect();
        require(fields.len() >= 5, "complete self maps row")?;
        let path = fields[5..].join(" ");
        if !selected.contains(&path) {
            continue;
        }
        let addresses: Vec<_> = fields[0].split('-').collect();
        require(addresses.len() == 2, "map address range")?;
        let mapping = Mapping {
            low: u64::from_str_radix(addresses[0], 16)?,
            high: u64::from_str_radix(addresses[1], 16)?,
            permissions: fields[1].to_owned(),
            offset: u64::from_str_radix(fields[2], 16)?,
            device: fields[3].to_owned(),
            inode: decimal(fields[4])?,
            path,
        };
        require(
            mapping.high.checked_sub(mapping.low) == Some(UIO_MAP_SIZE as u64)
                && mapping.offset == 0
                && mapping.permissions == "rw-s",
            "actual production shared R/W map0 extent",
        )?;
        result.push(mapping);
    }
    result.sort_by_key(|mapping| mapping.low);
    Ok(result)
}

fn fd_roster() -> Result<Vec<Value>> {
    // Close this directory iterator before opening any fdinfo metadata. Its own
    // transient fd can appear in the roster and then legitimately be absent.
    let mut numbers = Vec::new();
    for entry in fs::read_dir("/proc/self/fd")? {
        let name = entry?.file_name();
        let value = name.to_str().ok_or_else(|| io::Error::other("fd filename"))?;
        numbers.push(decimal(value)?);
        require(numbers.len() <= 256, "bounded self fd roster")?;
    }
    numbers.sort_unstable();
    let mut result = Vec::new();
    for number in numbers {
        match fs::read_link(format!("/proc/self/fd/{number}")) {
            Ok(target) => result.push(json!({"fd":number,"target":target.to_string_lossy()})),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                result.push(json!({"fd":number,"target":null,"state":"absent_after_roster_iterator_closed"}));
            }
            Err(error) => return Err(error.into()),
        }
    }
    Ok(result)
}

fn run() -> Result<Value> {
    require(std::env::args_os().count() == 1, "no path, device, register or feature overrides")?;
    let (registrations, uio_major) = registry()?;
    let descriptors = census(uio_major)?;
    let groups = groups(&descriptors)?;
    let mut selected = BTreeSet::new();
    let mut nodes_before = Vec::new();
    for group in &groups {
        for number in group.numbers {
            let descriptor = descriptors.iter().find(|value| value.number == number)
                .ok_or_else(|| io::Error::other("selected descriptor"))?;
            nodes_before.push(node_identity(descriptor)?);
            selected.insert(format!("/dev/uio{number}"));
        }
    }
    let maps_before = text("/proc/self/maps", PROC_CAP)?;
    require(selected_mappings(&maps_before, &selected)?.is_empty(), "no preexisting selected mappings in this process")?;
    let fds_before = fd_roster()?;
    let mut chains = Vec::new();
    let mut versions = Vec::new();
    for group in &groups {
        // Unchanged production open: four O_RDWR/map0 opens and its implicit
        // common VERSION read. No enable/reset/IRQ/FIFO/PIC/PSU/fan calls.
        let chain = FpgaChain::open(group.chain_id, group.uio_base)?;
        let version = chain.read_version();
        versions.push(json!({"chain_id":group.chain_id,"version_u32":version,
            "version_hex":format!("0x{version:08x}"),"compatibility_predicate_applied":false}));
        chains.push(chain);
    }
    let mut raw_fds = BTreeSet::new();
    let mut live = Vec::new();
    for (chain, group) in chains.iter().zip(&groups) {
        for (index, device) in [&chain.common, &chain.cmd, &chain.work_rx, &chain.work_tx].iter().enumerate() {
            let fd = device.raw_fd();
            require(raw_fds.insert(fd), "twelve distinct owned production fds")?;
            let descriptor = descriptors.iter().find(|value| value.number == group.numbers[index])
                .ok_or_else(|| io::Error::other("live descriptor"))?;
            live.push(live_fd(fd, descriptor)?);
        }
    }
    require(raw_fds.len() == 12, "twelve live production fds")?;
    let maps_live = text("/proc/self/maps", PROC_CAP)?;
    let mapped_live = selected_mappings(&maps_live, &selected)?;
    require(mapped_live.len() == 12, "twelve live production mappings")?;
    require(mapped_live.iter().map(|mapping| mapping.path.clone()).collect::<BTreeSet<_>>() == selected,
        "one mapping for every name-derived selected node")?;
    let fds_live = fd_roster()?;
    drop(chains);
    // fstat all prior raw numbers before opening any new metadata files, so a
    // collector fd cannot reuse a number and be confused with the HAL fd.
    let mut fd_retirement = Vec::new();
    for fd in raw_fds {
        let closed = matches!(fstat(fd), Err(Errno::EBADF));
        fd_retirement.push(json!({"fd":fd,"fstat_EBADF_after_drop":closed}));
        require(closed, "production File descriptors close after explicit chain drop")?;
    }
    let maps_after_drop = text("/proc/self/maps", PROC_CAP)?;
    let mapped_after_drop = selected_mappings(&maps_after_drop, &selected)?;
    require(mapped_after_drop == mapped_live, "unchanged production Drop retains the same VMAs")?;
    let fds_after_drop = fd_roster()?;
    require(!fds_after_drop.iter().any(|value| value.get("target").and_then(Value::as_str)
        .is_some_and(|target| selected.contains(target))), "no selected UIO fd link after drop")?;
    let mut nodes_after = Vec::new();
    for group in &groups {
        for number in group.numbers {
            let descriptor = descriptors.iter().find(|value| value.number == number)
                .ok_or_else(|| io::Error::other("post-drop descriptor"))?;
            nodes_after.push(node_identity(descriptor)?);
        }
    }
    require(nodes_before == nodes_after, "private node identities unchanged by diagnostic")?;
    Ok(json!({"schema":"dcent-S9-production-HAL-UIO-map-observation/v1","completed":true,
        "pid":std::process::id(),"proc_devices":registrations,"uio_major":uio_major,
        "census":descriptors,"groups":groups,"node_identities_before":nodes_before,
        "node_identities_after":nodes_after,"public_VERSION_reads":versions,
        "self_maps_before":maps_before,"self_maps_live":maps_live,
        "self_maps_after_drop":maps_after_drop,"selected_maps_live":mapped_live,
        "selected_maps_after_drop":mapped_after_drop,"fds_before":fds_before,
        "owned_fds_live":live,"fds_live":fds_live,"fd_retirement":fd_retirement,
        "fds_after_drop":fds_after_drop,"fd_closure_observed":true,
        "post_drop_VMA_retention_observed":true,"process_exit_VMA_teardown_observed_here":false,
        "parent_PID1_wait_and_process_retirement_required":true,
        "authored_register_writes":false,"FIFO_IRQ_PIC_PSU_fan_watchdog_dispatcher_main_called":false,
        "physical_bitstream_or_ASIC_compatibility_qualified":false,
        "scope":"Unchanged default HAL open/map0/read-only VERSION and FD-close/VMA-retention observations in a separately admitted private emulator guest. O_RDWR/PROT_WRITE are intrinsic; no claim excludes kernel/model effects of open/mmap. Final address-space retirement belongs to parent PID1 actual process wait/absence proof."}))
}

fn main() -> ExitCode {
    let (value, success) = match run() {
        Ok(report) => (report, true),
        Err(error) => (json!({"schema":"dcent-S9-production-HAL-UIO-map-observation/v1",
            "completed":false,"error_display":error.to_string(),"error_debug":format!("{error:?}"),
            "partial_open_mappings_may_remain_until_process_exit":true,
            "parent_PID1_wait_and_process_retirement_required":true}), false),
    };
    let mut bytes = match serde_json::to_vec(&value) {
        Ok(bytes) if bytes.len() < REPORT_CAP => bytes,
        _ => {
            let _ = io::stderr().write_all(b"UIO_DIAGNOSTIC_REPORT_SERIALIZATION_OR_CAP_FAILURE\n");
            return ExitCode::FAILURE;
        }
    };
    bytes.push(b'\n');
    let mut output = io::stdout().lock();
    if output.write_all(&bytes).and_then(|_| output.flush()).is_err() {
        return ExitCode::FAILURE;
    }
    if success { ExitCode::SUCCESS } else { ExitCode::FAILURE }
}

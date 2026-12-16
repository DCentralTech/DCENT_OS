//! Read-only Zynq XADC discovery, independent of IIO allocation order.
//!
//! Resource constants match the held S9, AM2 and C43 DTBs and Linux6.12.113;
//! see S9SE_MAINTAINED_DEVICE_AUDIT.md / XADC_PROVIDER_DISCOVERY.md. Device-tree
//! properties and sysfs are kernel assertions, not physical or fabric proof.

use crate::{HalError, Result};
use std::fs::{self, File, OpenOptions};
use std::io::Read;
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

const MAX_PROPERTY_BYTES: usize = 4096;
const MAX_TREE_NODES: usize = 1024;
const MAX_IIO_ENTRIES: usize = 256;
pub(super) const ATTRIBUTES: [&str; 7] = [
    "in_temp0_raw",
    "in_temp0_offset",
    "in_temp0_scale",
    "in_voltage0_vccint_raw",
    "in_voltage0_vccint_scale",
    "in_voltage1_vccaux_raw",
    "in_voltage1_vccaux_scale",
];

fn error(detail: impl Into<String>) -> HalError {
    HalError::Xadc(detail.into())
}

fn require(ok: bool, detail: &str) -> Result<()> {
    if ok {
        Ok(())
    } else {
        Err(error(detail))
    }
}

fn read(path: &Path, limit: usize) -> Result<Vec<u8>> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(path)
        .map_err(|e| error(format!("XADC {}: {e}", path.display())))?;
    require(
        file.metadata().map_err(|e| error(e.to_string()))?.is_file(),
        "XADC attribute is not a regular sysfs property",
    )?;
    let mut bytes = Vec::new();
    file.take((limit + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|e| error(e.to_string()))?;
    require(bytes.len() <= limit, "XADC property exceeds bound")?;
    Ok(bytes)
}

fn cells(path: &Path) -> Result<Vec<u32>> {
    let bytes = read(path, MAX_PROPERTY_BYTES)?;
    require(
        !bytes.is_empty() && bytes.len() % 4 == 0,
        "XADC malformed OF cells",
    )?;
    Ok(bytes
        .chunks_exact(4)
        .map(|c| u32::from_be_bytes([c[0], c[1], c[2], c[3]]))
        .collect())
}

fn strings(path: &Path) -> Result<Vec<String>> {
    let bytes = read(path, MAX_PROPERTY_BYTES)?;
    require(bytes.last() == Some(&0), "XADC malformed OF strings")?;
    bytes[..bytes.len() - 1]
        .split(|b| *b == 0)
        .map(|part| {
            require(
                !part.is_empty() && part.is_ascii(),
                "XADC malformed OF string",
            )?;
            String::from_utf8(part.to_vec()).map_err(|e| error(e.to_string()))
        })
        .collect()
}

fn canonical_under(path: &Path, root: &Path) -> Result<PathBuf> {
    let path = path
        .canonicalize()
        .map_err(|e| error(format!("XADC {}: {e}", path.display())))?;
    require(
        path.starts_with(root) && path != root,
        "XADC provider escapes kernel namespace",
    )?;
    Ok(path)
}

fn optional_of(path: &Path, root: &Path) -> Result<Option<PathBuf>> {
    match fs::symlink_metadata(path) {
        Ok(_) => canonical_under(path, root).map(Some),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(error(e.to_string())),
    }
}

fn find_phandle(root: &Path, number: u32) -> Result<PathBuf> {
    require(number != 0 && number != u32::MAX, "XADC invalid OF phandle")?;
    let mut pending = vec![root.to_path_buf()];
    let mut visited = 0;
    let mut found = None;
    while let Some(node) = pending.pop() {
        visited += 1;
        require(visited <= MAX_TREE_NODES, "XADC OF tree exceeds node bound")?;
        for name in ["phandle", "linux,phandle"] {
            let property = node.join(name);
            match fs::symlink_metadata(&property) {
                Ok(_) => {
                    let value = cells(&property)?;
                    require(value.len() == 1, "XADC malformed OF phandle")?;
                    if value[0] == number {
                        require(
                            found.as_ref().is_none_or(|old| old == &node),
                            "XADC duplicate OF phandle",
                        )?;
                        found = Some(node.clone());
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(error(e.to_string())),
            }
        }
        for child in fs::read_dir(&node).map_err(|e| error(e.to_string()))? {
            let child = child.map_err(|e| error(e.to_string()))?;
            if child
                .file_type()
                .map_err(|e| error(e.to_string()))?
                .is_dir()
            {
                require(
                    pending.len() + visited < MAX_TREE_NODES,
                    "XADC OF tree exceeds node bound",
                )?;
                pending.push(child.path());
            }
        }
    }
    found.ok_or_else(|| error("XADC unresolved OF provider"))
}

fn validate_of(node: &Path, root: &Path) -> Result<()> {
    require(
        strings(&node.join("compatible"))? == ["xlnx,zynq-xadc-1.00.a"],
        "XADC incompatible provider",
    )?;
    require(
        cells(&node.join("reg"))? == [0xf8007100, 0x20],
        "XADC wrong OF register resource",
    )?;
    let bus = node.parent().ok_or_else(|| error("XADC missing OF bus"))?;
    require(
        cells(&bus.join("#address-cells"))? == [1]
            && cells(&bus.join("#size-cells"))? == [1]
            && read(&bus.join("ranges"), MAX_PROPERTY_BYTES)?.is_empty(),
        "XADC non-identity OF bus",
    )?;
    let clocks = cells(&node.join("clocks"))?;
    require(
        clocks.len() == 2 && clocks[1] == 12,
        "XADC wrong PCAP clock binding",
    )?;
    let clock = find_phandle(root, clocks[0])?;
    let slcr = clock
        .parent()
        .ok_or_else(|| error("XADC missing SLCR parent"))?;
    require(
        slcr.parent() == Some(bus)
            && cells(&slcr.join("reg"))? == [0xf8000000, 0x1000]
            && strings(&slcr.join("compatible"))?
                .iter()
                .any(|name| name == "xlnx,zynq-slcr")
            && cells(&slcr.join("#address-cells"))? == [1]
            && cells(&slcr.join("#size-cells"))? == [1]
            && read(&slcr.join("ranges"), MAX_PROPERTY_BYTES)?.is_empty(),
        "XADC wrong SLCR clock parent",
    )?;
    require(
        strings(&clock.join("compatible"))? == ["xlnx,ps7-clkc"]
            && cells(&clock.join("#clock-cells"))? == [1]
            && cells(&clock.join("reg"))? == [0x100, 0x100],
        "XADC wrong clock provider",
    )?;
    let names = strings(&clock.join("clock-output-names"))?;
    require(
        names.get(12).is_some_and(|name| name == "pcap"),
        "XADC wrong PCAP clock identity",
    )?;
    let irq = cells(&node.join("interrupt-parent"))?;
    require(
        irq.len() == 1 && cells(&node.join("interrupts"))? == [0, 7, 4],
        "XADC wrong OF interrupt binding",
    )?;
    let gic = find_phandle(root, irq[0])?;
    require(
        strings(&gic.join("compatible"))?
            .iter()
            .any(|name| name == "arm,cortex-a9-gic")
            && cells(&gic.join("#interrupt-cells"))? == [3]
            && read(&gic.join("interrupt-controller"), 0)?.is_empty()
            && cells(&gic.join("reg"))? == [0xf8f01000, 0x1000, 0xf8f00100, 0x100],
        "XADC wrong OF interrupt provider",
    )
}

#[derive(Debug)]
pub(super) struct Provider {
    _directory: File,
    anchor: PathBuf,
}

impl Provider {
    pub(super) fn discover() -> Result<Self> {
        Self::discover_in(
            Path::new("/sys/bus/iio/devices"),
            Path::new("/sys/devices"),
            Path::new("/sys/firmware/devicetree/base"),
        )
    }

    fn discover_in(iio: &Path, devices: &Path, tree: &Path) -> Result<Self> {
        let devices = devices.canonicalize().map_err(|e| error(e.to_string()))?;
        let tree = tree.canonicalize().map_err(|e| error(e.to_string()))?;
        let mut selected = None;
        for (count, entry) in fs::read_dir(iio)
            .map_err(|e| error(e.to_string()))?
            .enumerate()
        {
            require(count < MAX_IIO_ENTRIES, "XADC IIO namespace exceeds bound")?;
            let entry = entry.map_err(|e| error(e.to_string()))?;
            let name = entry.file_name();
            let Some(number) = name.to_str().and_then(|n| n.strip_prefix("iio:device")) else {
                continue;
            };
            if number.is_empty() || !number.bytes().all(|b| b.is_ascii_digit()) {
                continue;
            }
            let path = canonical_under(&entry.path(), &devices)?;
            // IIO core exposes `name` only for drivers that set indio_dev->name.
            // A nameless unrelated provider is not an XADC candidate. Keep
            // errors other than a missing file visible instead of masking them.
            match fs::symlink_metadata(path.join("name")) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => return Err(error(e.to_string())),
                Ok(_) => {}
            }
            if read(&path.join("name"), 128)? != b"xadc\n" {
                continue;
            }
            require(selected.is_none(), "XADC provider is ambiguous")?;
            selected = Some(path);
        }
        let path = selected.ok_or_else(|| error("no uniquely named XADC provider"))?;
        let directory = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&path)
            .map_err(|e| error(e.to_string()))?;
        let anchor = PathBuf::from(format!("/proc/self/fd/{}", directory.as_raw_fd()));
        require(
            read(&anchor.join("name"), 128)? == b"xadc\n",
            "XADC provider changed during discovery",
        )?;
        let parent = path
            .parent()
            .ok_or_else(|| error("XADC provider has no platform parent"))?;
        let parent_of = optional_of(&parent.join("of_node"), &tree)?
            .ok_or_else(|| error("XADC platform OF binding is missing"))?;
        if let Some(direct) = optional_of(&anchor.join("of_node"), &tree)? {
            require(
                direct == parent_of,
                "XADC IIO and platform OF bindings disagree",
            )?;
        }
        validate_of(&parent_of, &tree)?;
        for name in ATTRIBUTES {
            require(
                fs::symlink_metadata(anchor.join(name))
                    .map_err(|e| error(e.to_string()))?
                    .is_file(),
                "XADC required sensor attribute is missing or not regular",
            )?;
        }
        Ok(Self {
            _directory: directory,
            anchor,
        })
    }

    pub(super) fn attribute(&self, name: &str) -> Result<String> {
        require(ATTRIBUTES.contains(&name), "XADC unknown sensor attribute")?;
        String::from_utf8(read(&self.anchor.join(name), 128)?)
            .map_err(|e| error(format!("XADC invalid sensor text: {e}")))
    }
}

#[cfg(test)]
#[path = "xadc_provider_tests.rs"]
mod tests;

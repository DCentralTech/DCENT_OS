//! Passive, bounded stock240 kernel evidence for the exact S23e U2H declaration.
//!
//! The exact declaration selects a passive diagnostic. Hardware and image
//! admission rely on separate evidence.

use std::io;

pub(crate) const BOARD_TARGET: &str = "am2-s23e-u2h";
pub(crate) const PLATFORM: &str = "zynq";
pub(crate) const KERNEL_RELEASE: &str = "4.6.0-xilinx-g03c746f7\n";
pub(crate) const MAX_SOURCE_BYTES: usize = 65_536;
// The exact stock kernel and mem=240M profile were observed together with SD
// readback.
pub(crate) const LINUX_RAM_END: u64 = 0x0f00_0000;
pub(crate) const DDR_END: u64 = 0x1000_0000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum KernelSource {
    Release,
    CommandLine,
    IoMemory,
    MemoryInfo,
}

impl KernelSource {
    pub(crate) const fn path(self) -> &'static str {
        match self {
            Self::Release => "/proc/sys/kernel/osrelease",
            Self::CommandLine => "/proc/cmdline",
            Self::IoMemory => "/proc/iomem",
            Self::MemoryInfo => "/proc/meminfo",
        }
    }

    const fn index(self) -> usize {
        match self {
            Self::Release => 0,
            Self::CommandLine => 1,
            Self::IoMemory => 2,
            Self::MemoryInfo => 3,
        }
    }
}

/// A read-only source of exactly four kernel documents. No arbitrary path API.
pub(crate) trait ReadOnlyKernelSources {
    fn read(&mut self, source: KernelSource) -> io::Result<Vec<u8>>;
}

/// Existing captured declaration, not a new physical or registry identity.
#[derive(Debug, Clone, Copy)]
pub(crate) struct DeclaredIdentity<'a> {
    pub(crate) board_target: &'a str,
    pub(crate) platform_marker: &'a str,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum MemoryEvidenceError {
    WrongBoard,
    WrongPlatform,
    Read {
        source: KernelSource,
        kind: io::ErrorKind,
    },
    TooLarge {
        source: KernelSource,
    },
    NonAscii {
        source: KernelSource,
    },
    WrongKernel,
    InvalidCommandLine,
    MissingOrConflictingMemoryCap,
    UnprofiledMemoryOverride,
    InvalidIoMemory,
    OverlappingSystemRam,
    UnknownSystemRam,
    InvalidCmaTotal,
    Unstable {
        source: KernelSource,
    },
}

impl std::fmt::Display for MemoryEvidenceError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Raw proc contents are retained by the evidence object, never put into
        // an error/log automatically (a full command line may contain secrets).
        write!(f, "S23e passive memory evidence refused: {self:?}")
    }
}

impl std::error::Error for MemoryEvidenceError {}

/// Retained passive observations. It has no conversion to a hardware receipt.
#[must_use = "retain the whole passive observation; it grants no hardware authority"]
pub(crate) struct S23eKernelMemoryEvidence {
    raw: [Vec<u8>; 4],
}

impl std::fmt::Debug for S23eKernelMemoryEvidence {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("S23eKernelMemoryEvidence")
            .field("board_target", &BOARD_TARGET)
            .field(
                "source_bytes",
                &self.raw.each_ref().map(|bytes| bytes.len()),
            )
            .field("permits_hardware_publication", &false)
            .finish()
    }
}

impl S23eKernelMemoryEvidence {
    pub(crate) fn board_target(&self) -> &'static str {
        BOARD_TARGET
    }
    pub(crate) fn raw(&self, source: KernelSource) -> &[u8] {
        &self.raw[source.index()]
    }
    pub(crate) fn system_ram_half_open(&self) -> (u64, u64) {
        (0, LINUX_RAM_END)
    }
    pub(crate) fn candidate_ddr_half_open(&self) -> (u64, u64) {
        (LINUX_RAM_END, DDR_END)
    }
    pub(crate) fn permits_hardware_publication(&self) -> bool {
        false
    }
}

fn read_bounded(
    sources: &mut impl ReadOnlyKernelSources,
    source: KernelSource,
) -> Result<Vec<u8>, MemoryEvidenceError> {
    let value = sources
        .read(source)
        .map_err(|error| MemoryEvidenceError::Read {
            source,
            kind: error.kind(),
        })?;
    if value.len() > MAX_SOURCE_BYTES {
        return Err(MemoryEvidenceError::TooLarge { source });
    }
    if !value.is_ascii() {
        return Err(MemoryEvidenceError::NonAscii { source });
    }
    Ok(value)
}

fn ascii(bytes: &[u8]) -> &str {
    // All call sites consume only read_bounded's checked ASCII.
    std::str::from_utf8(bytes).expect("bounded source already checked ASCII")
}

fn validate_command_line(command: &str) -> Result<(), MemoryEvidenceError> {
    let line = command
        .strip_suffix('\n')
        .ok_or(MemoryEvidenceError::InvalidCommandLine)?;
    if line.is_empty() || line.bytes().any(|byte| matches!(byte, b'\r' | b'\n' | 0)) {
        return Err(MemoryEvidenceError::InvalidCommandLine);
    }
    // The held normal/profile commands are unquoted kernel arguments. Do not
    // reinterpret init-only arguments or invent a generic kernel quote parser.
    if line.contains(['\'', '"']) || line.split_ascii_whitespace().any(|token| token == "--") {
        return Err(MemoryEvidenceError::InvalidCommandLine);
    }
    let mut caps = line
        .split_ascii_whitespace()
        .filter(|token| token.starts_with("mem="));
    if caps.next() != Some("mem=240M") || caps.next().is_some() {
        return Err(MemoryEvidenceError::MissingOrConflictingMemoryCap);
    }
    if line
        .split_ascii_whitespace()
        .any(|token| token.starts_with("memmap=") || token.starts_with("cma="))
    {
        return Err(MemoryEvidenceError::UnprofiledMemoryOverride);
    }
    Ok(())
}

fn validate_io_memory(text: &str) -> Result<(), MemoryEvidenceError> {
    let mut ram = Vec::new();
    for line in text.lines() {
        if !line.contains("System RAM") {
            continue;
        }
        let (span, label) = line
            .split_once(':')
            .ok_or(MemoryEvidenceError::InvalidIoMemory)?;
        if label.trim() != "System RAM" {
            return Err(MemoryEvidenceError::InvalidIoMemory);
        }
        let (start, end) = span
            .trim()
            .split_once('-')
            .ok_or(MemoryEvidenceError::InvalidIoMemory)?;
        let parse = |value: &str| {
            if value.is_empty() || value.len() > 8 || !value.bytes().all(|b| b.is_ascii_hexdigit())
            {
                return Err(MemoryEvidenceError::InvalidIoMemory);
            }
            u64::from_str_radix(value, 16).map_err(|_| MemoryEvidenceError::InvalidIoMemory)
        };
        let start = parse(start)?;
        let end = parse(end)?;
        if end < start || (start == 0 && end == 0) {
            return Err(MemoryEvidenceError::InvalidIoMemory);
        }
        let exclusive_end = end + 1; // u64 safely holds the inclusive u32 end + 1.
        if start < DDR_END && exclusive_end > LINUX_RAM_END {
            return Err(MemoryEvidenceError::OverlappingSystemRam);
        }
        ram.push((start, exclusive_end));
    }
    if ram != [(0, LINUX_RAM_END)] {
        return Err(MemoryEvidenceError::UnknownSystemRam);
    }
    Ok(())
}

fn validate_memory_info(text: &str) -> Result<(), MemoryEvidenceError> {
    let mut entries = text
        .lines()
        .filter_map(|line| line.strip_prefix("CmaTotal:"));
    let entry = entries.next().ok_or(MemoryEvidenceError::InvalidCmaTotal)?;
    if entries.next().is_some()
        || entry.split_ascii_whitespace().collect::<Vec<_>>() != ["16384", "kB"]
    {
        return Err(MemoryEvidenceError::InvalidCmaTotal);
    }
    Ok(())
}

/// Observe an exact declaration without constructing or staging an owner.
pub(crate) fn observe(
    identity: DeclaredIdentity<'_>,
    sources: &mut impl ReadOnlyKernelSources,
) -> Result<S23eKernelMemoryEvidence, MemoryEvidenceError> {
    if identity.board_target != BOARD_TARGET {
        return Err(MemoryEvidenceError::WrongBoard);
    }
    if identity.platform_marker != PLATFORM {
        return Err(MemoryEvidenceError::WrongPlatform);
    }
    let raw = [
        read_bounded(sources, KernelSource::Release)?,
        read_bounded(sources, KernelSource::CommandLine)?,
        read_bounded(sources, KernelSource::IoMemory)?,
        read_bounded(sources, KernelSource::MemoryInfo)?,
    ];
    if ascii(&raw[0]) != KERNEL_RELEASE {
        return Err(MemoryEvidenceError::WrongKernel);
    }
    validate_command_line(ascii(&raw[1]))?;
    validate_io_memory(ascii(&raw[2]))?;
    validate_memory_info(ascii(&raw[3]))?;
    // CmaFree varies legitimately. Recheck only boot identity and RAM geometry;
    // neither the first nor the second observation is a physical fabric fence.
    for source in [
        KernelSource::Release,
        KernelSource::CommandLine,
        KernelSource::IoMemory,
    ] {
        if read_bounded(sources, source)? != raw[source.index()] {
            return Err(MemoryEvidenceError::Unstable { source });
        }
    }
    Ok(S23eKernelMemoryEvidence { raw })
}

/// Fixed-path Linux adapter. Qualification uses only captured sources/owned
/// ordinary fixture files and never instantiates this adapter on the host.
#[cfg(target_os = "linux")]
pub(crate) struct LinuxKernelProcfs;

#[cfg(target_os = "linux")]
fn open_regular_readonly(path: &std::path::Path) -> io::Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    if !file.metadata()?.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "regular proc/fixture file required",
        ));
    }
    Ok(file)
}

#[cfg(target_os = "linux")]
fn read_bounded_file(file: std::fs::File) -> io::Result<Vec<u8>> {
    use std::io::Read;
    let mut bytes = Vec::new();
    file.take((MAX_SOURCE_BYTES + 1) as u64)
        .read_to_end(&mut bytes)?;
    if bytes.len() > MAX_SOURCE_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "bounded proc file required",
        ));
    }
    Ok(bytes)
}

#[cfg(target_os = "linux")]
fn validate_procfs_magic(magic: u64) -> io::Result<()> {
    if magic != libc::PROC_SUPER_MAGIC as u64 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "held procfs descriptor required",
        ));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn require_procfs_descriptor(file: &std::fs::File) -> io::Result<()> {
    use std::os::fd::AsRawFd;
    let mut information = std::mem::MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: the descriptor remains borrowed and open for this synchronous
    // fstatfs. The destination is correctly sized/aligned for this target's
    // libc ABI. Only f_type is read, after successful kernel initialization.
    if unsafe { libc::fstatfs(file.as_raw_fd(), information.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: successful fstatfs initialized the f_type field.
    let magic = unsafe { (*information.as_ptr()).f_type } as u64;
    validate_procfs_magic(magic)
}

#[cfg(target_os = "linux")]
fn read_procfs_bounded(path: &std::path::Path) -> io::Result<Vec<u8>> {
    let file = open_regular_readonly(path)?;
    require_procfs_descriptor(&file)?;
    // Read from that same held descriptor, never reopen the verified pathname.
    read_bounded_file(file)
}

// Fixture reader deliberately cannot stand in for the fixed procfs adapter.
#[cfg(all(test, target_os = "linux"))]
fn read_ordinary_bounded(path: &std::path::Path) -> io::Result<Vec<u8>> {
    read_bounded_file(open_regular_readonly(path)?)
}

#[cfg(target_os = "linux")]
impl ReadOnlyKernelSources for LinuxKernelProcfs {
    fn read(&mut self, source: KernelSource) -> io::Result<Vec<u8>> {
        read_procfs_bounded(std::path::Path::new(source.path()))
    }
}

#[cfg(test)]
#[path = "s23e_u2h_memory_evidence_tests.rs"]
mod tests;

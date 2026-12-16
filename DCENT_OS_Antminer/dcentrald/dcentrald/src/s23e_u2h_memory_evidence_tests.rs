use super::*;
use std::collections::VecDeque;

fn identity() -> DeclaredIdentity<'static> {
    DeclaredIdentity {
        board_target: BOARD_TARGET,
        platform_marker: PLATFORM,
    }
}

struct Captured {
    documents: [Vec<u8>; 4],
    calls: Vec<KernelSource>,
    failures: VecDeque<(usize, io::ErrorKind)>,
    replacement: Option<(usize, Vec<u8>)>,
}

impl Captured {
    fn actual() -> Self {
        Self {
            documents: [
                include_bytes!("fixtures/s23e-u2h-memory/osrelease.txt").to_vec(),
                include_bytes!("fixtures/s23e-u2h-memory/cmdline.txt").to_vec(),
                include_bytes!("fixtures/s23e-u2h-memory/iomem.txt").to_vec(),
                include_bytes!("fixtures/s23e-u2h-memory/meminfo.txt").to_vec(),
            ],
            calls: Vec::new(),
            failures: VecDeque::new(),
            replacement: None,
        }
    }
    fn set(&mut self, source: KernelSource, text: &str) {
        self.documents[source.index()] = text.as_bytes().to_vec();
    }
}

impl ReadOnlyKernelSources for Captured {
    fn read(&mut self, source: KernelSource) -> io::Result<Vec<u8>> {
        let call = self.calls.len();
        self.calls.push(source);
        if self.failures.front().map(|entry| entry.0) == Some(call) {
            return Err(io::Error::from(self.failures.pop_front().unwrap().1));
        }
        if let Some((index, bytes)) = &self.replacement {
            if *index == call {
                return Ok(bytes.clone());
            }
        }
        Ok(self.documents[source.index()].clone())
    }
}

#[test]
fn actual_coupled_model_fields_pass_and_retain_whole_raw_documents() {
    let mut captured = Captured::actual();
    let proof = observe(identity(), &mut captured).unwrap();
    assert_eq!(proof.board_target(), "am2-s23e-u2h");
    assert_eq!(proof.system_ram_half_open(), (0, 0x0f00_0000));
    assert_eq!(proof.candidate_ddr_half_open(), (0x0f00_0000, 0x1000_0000));
    assert!(!proof.permits_hardware_publication());
    for source in [
        KernelSource::Release,
        KernelSource::CommandLine,
        KernelSource::IoMemory,
        KernelSource::MemoryInfo,
    ] {
        assert_eq!(proof.raw(source), captured.documents[source.index()]);
    }
    captured.documents[1].fill(b'x');
    assert_eq!(
        proof.raw(KernelSource::CommandLine),
        include_bytes!("fixtures/s23e-u2h-memory/cmdline.txt")
    );
}

#[test]
fn exact_board_before_any_kernel_read_excludes_siblings_and_aliases() {
    for target in [
        "",
        "amlogic-s23",
        "amlogic-u3s23h",
        "am2-s19",
        "am2-s23e-u2h ",
        "AM2-S23E-U2H",
        "s23",
        "am2-s23e-u2h-other",
    ] {
        let mut captured = Captured::actual();
        assert_eq!(
            observe(
                DeclaredIdentity {
                    board_target: target,
                    platform_marker: PLATFORM
                },
                &mut captured
            )
            .unwrap_err(),
            MemoryEvidenceError::WrongBoard
        );
        assert!(captured.calls.is_empty());
    }
}

#[test]
fn exact_platform_before_any_kernel_read() {
    for marker in ["", "am2", "zynq-bm3-am2", "amlogic", "zynq\n"] {
        let mut captured = Captured::actual();
        assert_eq!(
            observe(
                DeclaredIdentity {
                    board_target: BOARD_TARGET,
                    platform_marker: marker
                },
                &mut captured
            )
            .unwrap_err(),
            MemoryEvidenceError::WrongPlatform
        );
        assert!(captured.calls.is_empty());
    }
}

#[test]
fn wrong_or_missing_exact_kernel_refuses() {
    for value in ["", "4.6.0\n", "4.6.0-xilinx-g03c746f7", "6.1.0\n"] {
        let mut captured = Captured::actual();
        captured.set(KernelSource::Release, value);
        assert_eq!(
            observe(identity(), &mut captured).unwrap_err(),
            MemoryEvidenceError::WrongKernel
        );
    }
}

#[test]
fn actual_uncapped_ram_refuses_despite_claimed_stock_cap() {
    let mut captured = Captured::actual();
    captured.documents[2] = include_bytes!("fixtures/s23e-u2h-memory/uncapped-iomem.txt").to_vec();
    assert_eq!(
        observe(identity(), &mut captured).unwrap_err(),
        MemoryEvidenceError::OverlappingSystemRam
    );
}

#[test]
fn normal_root_and_init_are_not_replaced_with_model_literals() {
    let mut captured = Captured::actual();
    let command = "console=ttyPS0,115200 mem=240M root=/dev/mmcblk0p2 ro init=/sbin/init quiet\n";
    captured.set(KernelSource::CommandLine, command);
    let proof = observe(identity(), &mut captured).unwrap();
    assert_eq!(proof.raw(KernelSource::CommandLine), command.as_bytes());
}

#[test]
fn missing_duplicate_and_conflicting_caps_refuse() {
    for value in [
        "console=ttyPS0\n",
        "mem=256M\n",
        "mem=240m\n",
        "mem=240M mem=256M\n",
        "mem=240M mem=240M\n",
        "mem=240M mem=\n",
    ] {
        let mut captured = Captured::actual();
        captured.set(KernelSource::CommandLine, value);
        assert_eq!(
            observe(identity(), &mut captured).unwrap_err(),
            MemoryEvidenceError::MissingOrConflictingMemoryCap,
            "{value:?}"
        );
    }
}

#[test]
fn unprofiled_memory_overrides_refuse() {
    for value in ["mem=240M cma=16M\n", "mem=240M memmap=16M@240M\n"] {
        let mut captured = Captured::actual();
        captured.set(KernelSource::CommandLine, value);
        assert_eq!(
            observe(identity(), &mut captured).unwrap_err(),
            MemoryEvidenceError::UnprofiledMemoryOverride
        );
    }
}

#[test]
fn malformed_quoted_or_init_only_command_is_unknown() {
    for value in [
        "mem=240M",
        "\n",
        "mem=240M\n\n",
        "mem=240M\0\n",
        "mem=240M\r\n",
        "-- mem=240M\n",
        "foo=\"a mem=240M b\"\n",
    ] {
        let mut captured = Captured::actual();
        captured.set(KernelSource::CommandLine, value);
        assert_eq!(
            observe(identity(), &mut captured).unwrap_err(),
            MemoryEvidenceError::InvalidCommandLine,
            "{value:?}"
        );
    }
}

#[test]
fn inclusive_end_one_byte_overlap_is_not_rounded_down() {
    let mut captured = Captured::actual();
    captured.set(KernelSource::IoMemory, "00000000-0f000000 : System RAM\n");
    assert_eq!(
        observe(identity(), &mut captured).unwrap_err(),
        MemoryEvidenceError::OverlappingSystemRam
    );
}

#[test]
fn child_reserved_label_cannot_erase_system_ram_overlap() {
    let mut captured = Captured::actual();
    captured.set(
        KernelSource::IoMemory,
        "00000000-0fffffff : System RAM\n  0f000000-0fffffff : reserved\n",
    );
    assert_eq!(
        observe(identity(), &mut captured).unwrap_err(),
        MemoryEvidenceError::OverlappingSystemRam
    );
}

#[test]
fn unknown_empty_duplicate_and_other_ram_end_refuse() {
    for value in [
        "",
        "0f000000-0fffffff : reserved\n",
        "00000000-06ffffff : System RAM\n",
        "00000000-0effffff : System RAM\n00000000-0effffff : System RAM\n",
        "00000000-0effffff : System RAM\n20000000-2000ffff : System RAM\n",
    ] {
        let mut captured = Captured::actual();
        captured.set(KernelSource::IoMemory, value);
        assert_eq!(
            observe(identity(), &mut captured).unwrap_err(),
            MemoryEvidenceError::UnknownSystemRam,
            "{value:?}"
        );
    }
}

#[test]
fn redacted_reversed_and_malformed_ram_refuse() {
    for value in [
        "00000000-00000000 : System RAM\n",
        "00000010-00000000 : System RAM\n",
        "xyz : System RAM\n",
        "0-ef : System RAM extra\n",
        "0-ef System RAM\n",
    ] {
        let mut captured = Captured::actual();
        captured.set(KernelSource::IoMemory, value);
        assert_eq!(
            observe(identity(), &mut captured).unwrap_err(),
            MemoryEvidenceError::InvalidIoMemory,
            "{value:?}"
        );
    }
}

#[test]
fn inclusive_u32_max_cannot_overflow_into_valid_ram() {
    let mut captured = Captured::actual();
    captured.set(KernelSource::IoMemory, "00000000-ffffffff : System RAM\n");
    assert_eq!(
        observe(identity(), &mut captured).unwrap_err(),
        MemoryEvidenceError::OverlappingSystemRam
    );
}

#[test]
fn cma_total_is_required_unique_and_exact() {
    for value in [
        "",
        "CmaTotal: 8192 kB\n",
        "CmaTotal: 16384 KB\n",
        "CmaTotal: 16384 kB\nCmaTotal: 16384 kB\n",
    ] {
        let mut captured = Captured::actual();
        captured.set(KernelSource::MemoryInfo, value);
        assert_eq!(
            observe(identity(), &mut captured).unwrap_err(),
            MemoryEvidenceError::InvalidCmaTotal
        );
    }
}

#[test]
fn cma_free_and_memtotal_do_not_select_ddr_base_or_grant_ownership() {
    let mut captured = Captured::actual();
    captured.set(
        KernelSource::MemoryInfo,
        "MemTotal: 123 kB\nCmaTotal: 16384 kB\nCmaFree: 0 kB\n",
    );
    let evidence = observe(identity(), &mut captured).unwrap();
    assert_eq!(
        evidence.candidate_ddr_half_open(),
        (0x0f00_0000, 0x1000_0000)
    );
    assert!(!evidence.permits_hardware_publication());
}

#[test]
fn each_source_is_bounded_before_parse() {
    for source in [
        KernelSource::Release,
        KernelSource::CommandLine,
        KernelSource::IoMemory,
        KernelSource::MemoryInfo,
    ] {
        let mut captured = Captured::actual();
        captured.documents[source.index()] = vec![b'x'; MAX_SOURCE_BYTES + 1];
        assert_eq!(
            observe(identity(), &mut captured).unwrap_err(),
            MemoryEvidenceError::TooLarge { source }
        );
    }
}

#[test]
fn non_ascii_proc_evidence_does_not_get_lossy_decoded() {
    for source in [
        KernelSource::Release,
        KernelSource::CommandLine,
        KernelSource::IoMemory,
        KernelSource::MemoryInfo,
    ] {
        let mut captured = Captured::actual();
        captured.documents[source.index()].push(0xff);
        assert_eq!(
            observe(identity(), &mut captured).unwrap_err(),
            MemoryEvidenceError::NonAscii { source }
        );
    }
}

#[test]
fn read_error_never_falls_back_to_old_or_sibling_data() {
    for (call, source) in [
        (0, KernelSource::Release),
        (1, KernelSource::CommandLine),
        (2, KernelSource::IoMemory),
        (3, KernelSource::MemoryInfo),
        (6, KernelSource::IoMemory),
    ] {
        let mut captured = Captured::actual();
        captured
            .failures
            .push_back((call, io::ErrorKind::PermissionDenied));
        assert_eq!(
            observe(identity(), &mut captured).unwrap_err(),
            MemoryEvidenceError::Read {
                source,
                kind: io::ErrorKind::PermissionDenied
            }
        );
        assert_eq!(captured.calls.len(), call + 1);
    }
}

#[test]
fn changed_second_identity_or_ram_read_refuses() {
    for (call, source) in [
        (4, KernelSource::Release),
        (5, KernelSource::CommandLine),
        (6, KernelSource::IoMemory),
    ] {
        let mut captured = Captured::actual();
        captured.replacement = Some((call, b"changed\n".to_vec()));
        assert_eq!(
            observe(identity(), &mut captured).unwrap_err(),
            MemoryEvidenceError::Unstable { source }
        );
    }
}

#[test]
fn successful_read_sequence_does_not_repeat_varying_cmafree() {
    let mut captured = Captured::actual();
    let _proof = observe(identity(), &mut captured).unwrap();
    assert_eq!(
        captured.calls,
        [
            KernelSource::Release,
            KernelSource::CommandLine,
            KernelSource::IoMemory,
            KernelSource::MemoryInfo,
            KernelSource::Release,
            KernelSource::CommandLine,
            KernelSource::IoMemory
        ]
    );
}

#[test]
fn debug_reports_counts_without_dumping_whole_command_line() {
    let mut captured = Captured::actual();
    let proof = observe(identity(), &mut captured).unwrap();
    let debug = format!("{proof:?}");
    assert!(debug.contains("source_bytes"));
    assert!(!debug.contains("mem=240M"));
}

#[cfg(target_os = "linux")]
fn owned_directory() -> std::path::PathBuf {
    use std::os::unix::fs::DirBuilderExt;
    use std::sync::atomic::{AtomicUsize, Ordering};
    static COUNTER: AtomicUsize = AtomicUsize::new(0);
    let directory = std::env::temp_dir().join(format!(
        "dcent-s23e-procfs-{}-{}",
        std::process::id(),
        COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&directory)
        .unwrap();
    directory
}

#[cfg(target_os = "linux")]
#[test]
fn fixed_reader_bounds_owned_ordinary_files() {
    let directory = owned_directory();
    let path = directory.join("proc-specimen");
    std::fs::write(&path, vec![b'x'; MAX_SOURCE_BYTES]).unwrap();
    assert_eq!(
        read_ordinary_bounded(&path).unwrap().len(),
        MAX_SOURCE_BYTES
    );
    std::fs::write(&path, vec![b'x'; MAX_SOURCE_BYTES + 1]).unwrap();
    assert_eq!(
        read_ordinary_bounded(&path).unwrap_err().kind(),
        io::ErrorKind::InvalidData
    );
    std::fs::remove_file(path).unwrap();
    std::fs::remove_dir(directory).unwrap();
}

#[cfg(target_os = "linux")]
#[test]
fn fixed_reader_refuses_owned_symlink_without_changing_backing() {
    let directory = owned_directory();
    let path = directory.join("target");
    let link = directory.join("link");
    std::fs::write(&path, b"untouched").unwrap();
    std::os::unix::fs::symlink(&path, &link).unwrap();
    assert!(read_ordinary_bounded(&link).is_err());
    assert_eq!(std::fs::read(&path).unwrap(), b"untouched");
    std::fs::remove_file(link).unwrap();
    std::fs::remove_file(path).unwrap();
    std::fs::remove_dir(directory).unwrap();
}

#[cfg(target_os = "linux")]
#[test]
fn fixed_reader_refuses_owned_directory() {
    let directory = owned_directory();
    assert_eq!(
        read_ordinary_bounded(&directory).unwrap_err().kind(),
        io::ErrorKind::InvalidInput
    );
    std::fs::remove_dir(directory).unwrap();
}

#[cfg(target_os = "linux")]
#[test]
fn procfs_magic_is_exact_and_does_not_accept_other_filesystems() {
    validate_procfs_magic(libc::PROC_SUPER_MAGIC as u64).unwrap();
    for magic in [0, 0xef53, 0x01021994, 0x9fa1, u64::MAX] {
        assert_eq!(
            validate_procfs_magic(magic).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }
}

#[cfg(target_os = "linux")]
#[test]
fn production_reader_refuses_valid_looking_owned_file_on_nonprocfs() {
    let directory = owned_directory();
    let path = directory.join("cmdline");
    std::fs::write(
        &path,
        include_bytes!("fixtures/s23e-u2h-memory/cmdline.txt"),
    )
    .unwrap();
    assert_eq!(
        read_ordinary_bounded(&path).unwrap(),
        include_bytes!("fixtures/s23e-u2h-memory/cmdline.txt")
    );
    assert_eq!(
        read_procfs_bounded(&path).unwrap_err().kind(),
        io::ErrorKind::InvalidData
    );
    assert_eq!(
        std::fs::read(&path).unwrap(),
        include_bytes!("fixtures/s23e-u2h-memory/cmdline.txt")
    );
    std::fs::remove_file(path).unwrap();
    std::fs::remove_dir(directory).unwrap();
}

// SPDX-License-Identifier: GPL-3.0-only
//! Pure injected host controls. No real TCGETS2, tty, PTY or hardware is used.
use super::*;
use std::cell::Cell;
use std::rc::Rc;
use std::sync::atomic::AtomicUsize;
use std::time::Duration;
static NEXT: AtomicUsize = AtomicUsize::new(0);
fn file() -> File {
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
    // Existing HAL's std::env::temp_dir pattern, with create-new ownership and
    // restrictive modes. No external fixture env or new dev dependency.
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let root = std::env::temp_dir().join(format!(
        "dcentrald_hal_cv_tty_{}_{}_{}",
        std::process::id(),
        nonce,
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&root)
        .unwrap();
    let path = root.join("ordinary");
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)
        .unwrap();
    // Keep the owned ordinary descriptor, leave no named fixture behind.
    std::fs::remove_file(path).unwrap();
    std::fs::remove_dir(root).unwrap();
    file
}

fn identity() -> DescriptorIdentity {
    DescriptorIdentity {
        kind: DescriptorKind::Character,
        device: 11,
        inode: 22,
        rdev: 33,
    }
}
fn declaration(chain: CvChain) -> ResourceDeclaration {
    let (tty, node, start) = chain.expected();
    ResourceDeclaration {
        chain,
        tty: tty.into(),
        node: node.into(),
        start,
        length: 0x1000,
        reg_shift: 2,
        io_width: 4,
        compatible: "snps,dw-apb-uart".into(),
        evidence_reference: "synthetic-only-not-observed".into(),
    }
}
fn contract() -> AdoptionContract {
    AdoptionContract {
        resource: declaration(CvChain::Chain0),
        descriptor: identity(),
        competing_owner: CompetingOwnerDeclaration::Unassessed,
    }
}
fn owner() -> CvTtyReadbackOwner {
    CvTtyReadbackOwner::adopt(file(), contract()).ok().unwrap()
}
fn settings() -> BaudSettings {
    BaudSettings {
        input_flags: 0x10203040,
        output_flags: 0x50607080,
        control_flags: 0x100d | 0x880,
        local_flags: 0x90123456,
        line: 7,
        characters: [23; 19],
        input_speed: 3_125_000,
        output_speed: 3_125_000,
    }
}
struct TestClock {
    base: Instant,
    ms: Rc<Cell<u64>>,
    cancelled: Rc<Cell<bool>>,
    calls: usize,
    jump_at: Option<usize>,
}
impl TestClock {
    fn new() -> Self {
        Self {
            base: Instant::now(),
            ms: Rc::new(Cell::new(0)),
            cancelled: Rc::new(Cell::new(false)),
            calls: 0,
            jump_at: None,
        }
    }
    fn deadline(&self) -> Instant {
        self.base + Duration::from_millis(1000)
    }
}
impl Clock for TestClock {
    fn now(&mut self) -> Instant {
        self.calls += 1;
        if self.jump_at == Some(self.calls) {
            self.ms.set(1000);
        }
        self.base + Duration::from_millis(self.ms.get())
    }
    fn cancelled(&self) -> bool {
        self.cancelled.get()
    }
}
struct Fake {
    events: Vec<&'static str>,
    fd: Option<i32>,
    first: DescriptorIdentity,
    last: DescriptorIdentity,
    value: BaudSettings,
    identity_error: Option<usize>,
    settings_error: bool,
    after_ms: Option<(Rc<Cell<u64>>, u64)>,
    after_cancel: Option<Rc<Cell<bool>>>,
}
impl Fake {
    fn new() -> Self {
        Self {
            events: Vec::new(),
            fd: None,
            first: identity(),
            last: identity(),
            value: settings(),
            identity_error: None,
            settings_error: false,
            after_ms: None,
            after_cancel: None,
        }
    }
}
impl ReadbackBackend for Fake {
    fn identity(&mut self, file: &File) -> io::Result<DescriptorIdentity> {
        let n = self.events.iter().filter(|e| **e == "identity").count() + 1;
        self.events.push("identity");
        if let Some(fd) = self.fd {
            assert_eq!(fd, file.as_raw_fd());
        } else {
            self.fd = Some(file.as_raw_fd());
        }
        if self.identity_error == Some(n) {
            return Err(io::Error::from_raw_os_error(libc::EBADF));
        }
        Ok(if n == 1 { self.first } else { self.last })
    }
    fn settings(&mut self, file: &File) -> io::Result<BaudSettings> {
        self.events.push("TCGETS2");
        assert_eq!(self.fd, Some(file.as_raw_fd()));
        if let Some((time, next)) = &self.after_ms {
            time.set(*next);
        }
        if let Some(cancel) = &self.after_cancel {
            cancel.set(true);
        }
        if self.settings_error {
            return Err(io::Error::from_raw_os_error(libc::ENOTTY));
        }
        Ok(self.value.clone())
    }
}
fn observe(
    owner: &mut CvTtyReadbackOwner,
    backend: &mut Fake,
    clock: &mut TestClock,
) -> ReadbackAttempt {
    let deadline = clock.deadline();
    owner.observe_with(backend, clock, deadline)
}
#[test]
fn all_four_exact_resource_shapes_are_distinct() {
    let mut bases = Vec::new();
    for chain in [
        CvChain::Chain0,
        CvChain::Chain1,
        CvChain::Chain2,
        CvChain::Chain3,
    ] {
        let d = declaration(chain);
        assert!(d.validate().is_ok());
        bases.push(d.start);
    }
    assert_eq!(bases, vec![0x04150000, 0x04160000, 0x04170000, 0x041c0000]);
}
#[test]
fn console_alias_nearalias_wrong_base_width_and_compat_are_rejected() {
    let mut variants = Vec::new();
    let mut d = declaration(CvChain::Chain0);
    d.tty = "ttyS0".into();
    variants.push(d);
    let mut d = declaration(CvChain::Chain0);
    d.tty = "ttyS01".into();
    variants.push(d);
    let mut d = declaration(CvChain::Chain0);
    d.start = 0x0500d000;
    variants.push(d);
    let mut d = declaration(CvChain::Chain0);
    d.node = "/serial@04160000".into();
    variants.push(d);
    let mut d = declaration(CvChain::Chain0);
    d.length = 0x1001;
    variants.push(d);
    let mut d = declaration(CvChain::Chain0);
    d.reg_shift = 0;
    variants.push(d);
    let mut d = declaration(CvChain::Chain0);
    d.io_width = 1;
    variants.push(d);
    let mut d = declaration(CvChain::Chain0);
    d.compatible = "ns16550a".into();
    variants.push(d);
    for d in variants {
        assert_eq!(d.validate(), Err(AdoptionFailure::ResourceShapeMismatch));
    }
}
#[test]
fn evidence_reference_is_bounded_and_control_free() {
    for bad in [
        "".to_string(),
        "a".repeat(129),
        "two words".into(),
        "bad\nref".into(),
        "é".into(),
    ] {
        let mut d = declaration(CvChain::Chain0);
        d.evidence_reference = bad;
        assert_eq!(
            d.validate(),
            Err(AdoptionFailure::EvidenceReferenceMalformed)
        );
    }
}
#[test]
fn expected_regular_descriptor_is_not_promoted_to_character() {
    let mut c = contract();
    c.descriptor.kind = DescriptorKind::Other;
    assert!(matches!(
        CvTtyReadbackOwner::adopt(file(), c),
        Err(AdoptionFailure::ExpectedDescriptorNotCharacter)
    ));
}
#[test]
fn exact_order_same_fd_all_fields_retained_and_not_reconfigured() {
    let mut o = owner();
    let mut f = Fake::new();
    let mut c = TestClock::new();
    let a = observe(&mut o, &mut f, &mut c);
    assert!(a.failure.is_none());
    assert_eq!(a.settings, Some(f.value.clone()));
    assert_eq!(f.events, vec!["identity", "TCGETS2", "identity"]);
    assert_eq!(o.state(), OwnerState::Observed);
    assert_eq!(a.output_selector, Some(OutputSelector::Standard(0x100d)));
    assert_eq!(a.settings.unwrap().output_speed, 3_125_000); // report contradictory fields, do not invent effective rate.
    assert_eq!(
        a.contract.competing_owner,
        CompetingOwnerDeclaration::Unassessed
    );
    assert_eq!(a.contract, o.contract().clone());
    assert!(a.completed_at.is_some());
}
#[test]
fn competing_owner_declarations_do_not_block_readback_or_prove_exclusivity() {
    for competing in [
        CompetingOwnerDeclaration::Unassessed,
        CompetingOwnerDeclaration::StockRelayPresent,
        CompetingOwnerDeclaration::OtherOwnerPresent,
        CompetingOwnerDeclaration::ExternallyFenced,
    ] {
        let mut contract = contract();
        contract.competing_owner = competing;
        let mut o = CvTtyReadbackOwner::adopt(file(), contract).ok().unwrap();
        let mut f = Fake::new();
        let mut c = TestClock::new();
        let a = observe(&mut o, &mut f, &mut c);
        assert!(a.failure.is_none());
        assert_eq!(a.contract.competing_owner, competing);
    }
}
#[test]
fn bother_classification_preserves_independent_input_bits() {
    let mut o = owner();
    let mut f = Fake::new();
    let mut c = TestClock::new();
    f.value.control_flags = 0x1000 | (0x1002 << 16) | 0x880;
    f.value.input_speed = 115_200;
    let a = observe(&mut o, &mut f, &mut c);
    assert!(a.failure.is_none());
    assert_eq!(a.output_selector, Some(OutputSelector::Bother));
    assert_eq!(a.settings, Some(f.value));
}
#[test]
fn initial_identity_mismatch_prevents_termios_read_and_keeps_fd_owned() {
    let mut o = owner();
    let fd = o.file.as_raw_fd();
    let mut f = Fake::new();
    f.first.rdev += 1;
    let mut c = TestClock::new();
    let a = observe(&mut o, &mut f, &mut c);
    assert_eq!(
        a.failure,
        Some(ReadbackFailure::IdentityMismatch(Stage::BeforeIdentity))
    );
    assert!(a.settings.is_none());
    assert_eq!(f.events, vec!["identity"]);
    assert_eq!(o.into_file().as_raw_fd(), fd);
}
#[test]
fn final_identity_mismatch_retains_settings_but_no_completion() {
    let mut o = owner();
    let mut f = Fake::new();
    f.last.inode += 1;
    let mut c = TestClock::new();
    let a = observe(&mut o, &mut f, &mut c);
    assert_eq!(
        a.failure,
        Some(ReadbackFailure::IdentityMismatch(
            Stage::BeforeFinalIdentity
        ))
    );
    assert!(a.settings.is_some());
    assert!(a.completed_at.is_none());
    assert_eq!(o.state(), OwnerState::LastAttemptFailed);
}
#[test]
fn first_and_final_identity_errors_preserve_stage_errno_and_history() {
    for which in [1, 2] {
        let mut o = owner();
        let mut f = Fake::new();
        f.identity_error = Some(which);
        let mut c = TestClock::new();
        let a = observe(&mut o, &mut f, &mut c);
        assert!(matches!(
            a.failure,
            Some(ReadbackFailure::Io {
                errno: Some(libc::EBADF),
                ..
            })
        ));
        assert_eq!(a.settings.is_some(), which == 2);
        assert!(a.completed_at.is_none());
    }
}
#[test]
fn termios_error_preserves_errno_without_uninitialized_settings() {
    let mut o = owner();
    let mut f = Fake::new();
    f.settings_error = true;
    let mut c = TestClock::new();
    let a = observe(&mut o, &mut f, &mut c);
    assert!(matches!(
        a.failure,
        Some(ReadbackFailure::Io {
            stage: Stage::BeforeReadback,
            errno: Some(libc::ENOTTY),
            ..
        })
    ));
    assert_eq!(f.events, vec!["identity", "TCGETS2"]);
    assert!(a.settings.is_none());
    assert!(a.read_returned_at.is_some());
}
#[test]
fn cancelled_or_expired_before_readback_performs_no_callbacks() {
    for cancel in [true, false] {
        let mut o = owner();
        let mut f = Fake::new();
        let mut c = TestClock::new();
        if cancel {
            c.cancelled.set(true);
        } else {
            c.ms.set(1000);
        }
        let a = observe(&mut o, &mut f, &mut c);
        assert!(a.failure.is_some());
        assert!(f.events.is_empty());
        assert!(a.completed_at.is_none());
    }
}
#[test]
fn late_or_cancelled_ioctl_retains_actual_settings_and_original_deadline() {
    for cancel in [true, false] {
        let mut o = owner();
        let mut f = Fake::new();
        let mut c = TestClock::new();
        let deadline = c.deadline();
        if cancel {
            f.after_cancel = Some(c.cancelled.clone());
        } else {
            f.after_ms = Some((c.ms.clone(), 1000));
        }
        let a = observe(&mut o, &mut f, &mut c);
        assert!(a.failure.is_some());
        assert_eq!(a.settings, Some(f.value));
        assert_eq!(a.deadline, deadline);
        assert!(a.completed_at.is_none());
        assert_eq!(f.events, vec!["identity", "TCGETS2"]);
    }
}
#[test]
fn exact_completion_deadline_is_rejected_not_backdated() {
    let mut o = owner();
    let mut f = Fake::new();
    let mut c = TestClock::new();
    c.jump_at = Some(8);
    let a = observe(&mut o, &mut f, &mut c);
    assert_eq!(
        a.failure,
        Some(ReadbackFailure::Deadline(Stage::Completion))
    );
    assert!(a.settings.is_some());
    assert!(a.completed_at.is_none());
}
#[test]
fn repeated_readback_is_fresh_and_failure_does_not_return_stale_settings() {
    let mut o = owner();
    let mut f = Fake::new();
    let mut c = TestClock::new();
    let a = observe(&mut o, &mut f, &mut c);
    assert_eq!(a.sequence, 1);
    let mut next = Fake::new();
    next.settings_error = true;
    let b = observe(&mut o, &mut next, &mut c);
    assert_eq!(b.sequence, 2);
    assert!(b.settings.is_none());
    assert_eq!(o.state(), OwnerState::LastAttemptFailed);
    let mut last = Fake::new();
    last.value.output_speed = 115_200;
    let d = observe(&mut o, &mut last, &mut c);
    assert_eq!(d.sequence, 3);
    assert_eq!(d.settings.unwrap().output_speed, 115_200);
    assert_eq!(o.state(), OwnerState::Observed);
}
#[test]
fn exhausted_sequence_has_no_callbacks() {
    let mut o = owner();
    o.sequence = u64::MAX;
    let mut f = Fake::new();
    let mut c = TestClock::new();
    let a = observe(&mut o, &mut f, &mut c);
    assert_eq!(a.failure, Some(ReadbackFailure::SequenceExhausted));
    assert!(f.events.is_empty());
}
#[test]
fn no_runtime_returns_original_owner_without_any_linux_io() {
    let o = owner();
    let fd = o.file.as_raw_fd();
    match o.start_readback(Instant::now(), Arc::new(AtomicBool::new(false))) {
        Err((o, StartFailure::NoRuntime)) => assert_eq!(o.into_file().as_raw_fd(), fd),
        _ => panic!("must not spawn outside runtime"),
    }
}
#[test]
fn consuming_handoff_retains_exact_file_and_drop_closes_owned_pipe() {
    use std::io::Read;
    use std::os::fd::FromRawFd;
    let mut descriptors = [-1, -1];
    // SAFETY: two initialized output slots receive fresh ordinary host-pipe FDs;
    // nonblocking read avoids hanging if an ownership regression retains writer.
    assert_eq!(
        unsafe { libc::pipe2(descriptors.as_mut_ptr(), libc::O_CLOEXEC | libc::O_NONBLOCK) },
        0
    );
    // SAFETY: pipe2 just transferred these distinct owned pipe descriptors.
    let mut read = unsafe { File::from_raw_fd(descriptors[0]) };
    // SAFETY: second fresh pipe descriptor has not been wrapped or duplicated.
    let write = unsafe { File::from_raw_fd(descriptors[1]) };
    let fd = write.as_raw_fd();
    // Synthetic declaration only: no real character metadata/readback is claimed.
    let owner = CvTtyReadbackOwner::adopt(write, contract()).ok().unwrap();
    let write = owner.into_file();
    assert_eq!(write.as_raw_fd(), fd);
    drop(write);
    let mut byte = [0u8; 1];
    assert_eq!(read.read(&mut byte).unwrap(), 0);
}

#[test]
fn real_async_worker_returns_owned_ordinary_fd_after_metadata_rejection() {
    let o = owner();
    let fd = o.file.as_raw_fd();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    let (o, a) = runtime.block_on(async {
        let pending = match o.start_readback(
            Instant::now() + Duration::from_secs(2),
            Arc::new(AtomicBool::new(false)),
        ) {
            Ok(pending) => pending,
            Err(_) => panic!("runtime exists"),
        };
        pending.join().await.ok().unwrap()
    });
    assert_eq!(o.file.as_raw_fd(), fd);
    assert_eq!(a.identity_before.unwrap().kind, DescriptorKind::Other);
    assert_eq!(
        a.failure,
        Some(ReadbackFailure::IdentityMismatch(Stage::BeforeIdentity))
    );
    assert!(a.settings.is_none());
    assert!(a.read_started_at.is_none());
}

#[test]
fn known_start_frontier_late_timestamp_never_enters_readback() {
    let mut o = owner();
    let mut f = Fake::new();
    let mut c = TestClock::new();
    c.jump_at = Some(4); // active passed, but sampled read-start equals deadline.
    let a = observe(&mut o, &mut f, &mut c);
    assert_eq!(
        a.failure,
        Some(ReadbackFailure::Deadline(Stage::BeforeReadback))
    );
    assert_eq!(f.events, vec!["identity"]);
    assert!(a.read_started_at.is_none());
    assert!(a.read_returned_at.is_none());
    assert!(a.settings.is_none());
    assert!(a.completed_at.is_none());
    assert_eq!(o.state(), OwnerState::LastAttemptFailed);
}
#[test]
fn known_start_frontier_cancelled_timestamp_never_enters_readback() {
    struct Crossing(TestClock);
    impl Clock for Crossing {
        fn now(&mut self) -> Instant {
            let now = self.0.now();
            if self.0.calls == 4 {
                self.0.cancelled.set(true);
            }
            now
        }
        fn cancelled(&self) -> bool {
            self.0.cancelled.get()
        }
    }
    let mut o = owner();
    let mut f = Fake::new();
    let mut c = Crossing(TestClock::new());
    let deadline = c.0.deadline();
    let a = o.observe_with(&mut f, &mut c, deadline);
    assert_eq!(
        a.failure,
        Some(ReadbackFailure::Cancelled(Stage::BeforeReadback))
    );
    assert_eq!(f.events, vec!["identity"]);
    assert!(a.read_started_at.is_none());
    assert!(a.settings.is_none());
}

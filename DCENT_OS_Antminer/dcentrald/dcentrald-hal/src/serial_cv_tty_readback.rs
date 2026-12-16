// SPDX-License-Identifier: GPL-3.0-only
//! CV tty descriptor ownership and readback on the existing Linux tty ABI.
//! No open, setter, stock relay ioctl, drain, flush, or MMIO path exists here.
use super::baud_transition::BaudSettings;
use super::{ioctl_request, Termios2, BOTHER, CBAUD, TCGETS2};
use std::fs::File;
use std::io;
use std::os::fd::AsRawFd;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};
use std::time::Instant;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CvChain {
    Chain0,
    Chain1,
    Chain2,
    Chain3,
}
impl CvChain {
    /// Exact held CV1835 DTB5b62a37d aliases, not a generic ttyS index rule.
    pub fn expected(self) -> (&'static str, &'static str, u64) {
        match self {
            Self::Chain0 => ("ttyS1", "/serial@04150000", 0x0415_0000),
            Self::Chain1 => ("ttyS2", "/serial@04160000", 0x0416_0000),
            Self::Chain2 => ("ttyS3", "/serial@04170000", 0x0417_0000),
            Self::Chain3 => ("ttyS4", "/serial@041C0000", 0x041c_0000),
        }
    }
}

/// Caller-supplied resource declaration. Shape checking is not discovery.
/// The caller must independently join this declaration to the handed-over FD.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResourceDeclaration {
    pub chain: CvChain,
    pub tty: String,
    pub node: String,
    pub start: u64,
    pub length: u64,
    pub reg_shift: u32,
    pub io_width: u32,
    pub compatible: String,
    pub evidence_reference: String,
}
impl ResourceDeclaration {
    fn validate(&self) -> Result<(), AdoptionFailure> {
        let (tty, node, start) = self.chain.expected();
        if self.tty != tty
            || self.node != node
            || self.start != start
            || self.length != 0x1000
            || self.reg_shift != 2
            || self.io_width != 4
            || self.compatible != "snps,dw-apb-uart"
        {
            return Err(AdoptionFailure::ResourceShapeMismatch);
        }
        if self.evidence_reference.is_empty()
            || self.evidence_reference.len() > 128
            || !self
                .evidence_reference
                .bytes()
                .all(|b| (0x21..=0x7e).contains(&b))
        {
            return Err(AdoptionFailure::EvidenceReferenceMalformed);
        }
        Ok(())
    }
}

/// Recorded declaration only; even ExternallyFenced is not an in-process proof.
/// None blocks a TCGETS2-only observation on an already-owned descriptor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CompetingOwnerDeclaration {
    Unassessed,
    StockRelayPresent,
    OtherOwnerPresent,
    ExternallyFenced,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DescriptorKind {
    Character,
    Other,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DescriptorIdentity {
    pub kind: DescriptorKind,
    pub device: u64,
    pub inode: u64,
    pub rdev: u64,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdoptionContract {
    pub resource: ResourceDeclaration,
    pub descriptor: DescriptorIdentity,
    pub competing_owner: CompetingOwnerDeclaration,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdoptionFailure {
    ResourceShapeMismatch,
    EvidenceReferenceMalformed,
    ExpectedDescriptorNotCharacter,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OwnerState {
    Adopted,
    Observed,
    LastAttemptFailed,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stage {
    BeforeIdentity,
    BeforeReadback,
    BeforeFinalIdentity,
    Completion,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReadbackFailure {
    Cancelled(Stage),
    Deadline(Stage),
    IdentityMismatch(Stage),
    Io {
        stage: Stage,
        errno: Option<i32>,
        message: String,
    },
    SequenceExhausted,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OutputSelector {
    Bother,
    Standard(u32),
}
#[derive(Clone, Debug)]
pub struct ReadbackAttempt {
    pub sequence: u64,
    pub started_at: Instant,
    pub deadline: Instant,
    pub read_started_at: Option<Instant>,
    pub read_returned_at: Option<Instant>,
    pub completed_at: Option<Instant>,
    pub identity_before: Option<DescriptorIdentity>,
    pub identity_after: Option<DescriptorIdentity>,
    pub settings: Option<BaudSettings>,
    pub failure: Option<ReadbackFailure>,
    /// Only selector classification; numeric fields and physical baud differ.
    pub output_selector: Option<OutputSelector>,
    pub contract: AdoptionContract,
}

trait ReadbackBackend {
    fn identity(&mut self, file: &File) -> io::Result<DescriptorIdentity>;
    fn settings(&mut self, file: &File) -> io::Result<BaudSettings>;
}
trait Clock {
    fn now(&mut self) -> Instant;
    fn cancelled(&self) -> bool;
}
struct SystemClock {
    cancelled: Arc<AtomicBool>,
}
impl Clock for SystemClock {
    fn now(&mut self) -> Instant {
        Instant::now()
    }
    fn cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Acquire)
    }
}
struct LinuxReadback;
impl ReadbackBackend for LinuxReadback {
    fn identity(&mut self, file: &File) -> io::Result<DescriptorIdentity> {
        use std::os::unix::fs::{FileTypeExt, MetadataExt};
        let m = file.metadata()?; // fstat on the original descriptor, no path lookup/dup.
        Ok(DescriptorIdentity {
            kind: if m.file_type().is_char_device() {
                DescriptorKind::Character
            } else {
                DescriptorKind::Other
            },
            device: m.dev(),
            inode: m.ino(),
            rdev: m.rdev(),
        })
    }
    fn settings(&mut self, file: &File) -> io::Result<BaudSettings> {
        // SAFETY: the canonical existing Termios2 is the same POD used by HAL;
        // initialization precedes the sole readback ioctl on the retained FD.
        let mut settings: Termios2 = unsafe { std::mem::zeroed() };
        // SAFETY: this owned File remains alive, output is valid for TCGETS2,
        // and ioctl_request reuses the canonical musl/glibc request conversion.
        let returned = unsafe {
            libc::ioctl(
                file.as_raw_fd(),
                ioctl_request(TCGETS2),
                &mut settings as *mut Termios2,
            )
        };
        if returned < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(settings.into())
    }
}

/// Owns a supplied File; cannot establish who opened it or its resource relation.
/// Adoption performs no I/O and never opens or configures a device. Failure drops
/// the transferred File normally. Closing is not a hardware-reset guarantee.
pub struct CvTtyReadbackOwner {
    file: File,
    contract: AdoptionContract,
    state: OwnerState,
    sequence: u64,
}
impl CvTtyReadbackOwner {
    pub fn adopt(file: File, contract: AdoptionContract) -> Result<Self, AdoptionFailure> {
        contract.resource.validate()?;
        if contract.descriptor.kind != DescriptorKind::Character {
            return Err(AdoptionFailure::ExpectedDescriptorNotCharacter);
        }
        Ok(Self {
            file,
            contract,
            state: OwnerState::Adopted,
            sequence: 0,
        })
    }
    pub fn state(&self) -> OwnerState {
        self.state
    }
    pub fn contract(&self) -> &AdoptionContract {
        &self.contract
    }
    pub fn into_file(self) -> File {
        self.file
    }

    /// Queue on the current Tokio blocking pool; the worker owns this exact File
    /// through the readback. No synchronous I/O runs on the async caller thread.
    /// Caller must retain/join this operation. Once entered, TCGETS2 is not claimed
    /// interruptible: the original deadline is checked before/after its return.
    /// Dropping the join does not cancel a running ioctl or yield a receipt;
    /// task/result ownership still eventually closes the File, never returns a
    /// successful observation. No timeout is turned into physical readiness.
    pub fn start_readback(
        self,
        deadline: Instant,
        cancelled: Arc<AtomicBool>,
    ) -> Result<PendingReadback, (Self, StartFailure)> {
        let runtime = match tokio::runtime::Handle::try_current() {
            Ok(runtime) => runtime,
            Err(_) => return Err((self, StartFailure::NoRuntime)),
        };
        Ok(PendingReadback {
            join: runtime.spawn_blocking(move || {
                let mut owner = self;
                let attempt = owner.observe_with(
                    &mut LinuxReadback,
                    &mut SystemClock { cancelled },
                    deadline,
                );
                (owner, attempt)
            }),
        })
    }
    fn observe_with<B: ReadbackBackend, C: Clock>(
        &mut self,
        backend: &mut B,
        clock: &mut C,
        deadline: Instant,
    ) -> ReadbackAttempt {
        let mut attempt = ReadbackAttempt {
            sequence: self.sequence,
            started_at: clock.now(),
            deadline,
            read_started_at: None,
            read_returned_at: None,
            completed_at: None,
            identity_before: None,
            identity_after: None,
            settings: None,
            failure: None,
            output_selector: None,
            contract: self.contract.clone(),
        };
        let result = (|| -> Result<(), ReadbackFailure> {
            self.sequence = self
                .sequence
                .checked_add(1)
                .ok_or(ReadbackFailure::SequenceExhausted)?;
            attempt.sequence = self.sequence;
            active(clock, deadline, Stage::BeforeIdentity)?;
            let before = backend
                .identity(&self.file)
                .map_err(|e| io_failure(Stage::BeforeIdentity, e))?;
            attempt.identity_before = Some(before);
            if before != self.contract.descriptor {
                return Err(ReadbackFailure::IdentityMismatch(Stage::BeforeIdentity));
            }
            active(clock, deadline, Stage::BeforeReadback)?;
            let read_start = clock.now();
            if read_start >= deadline {
                return Err(ReadbackFailure::Deadline(Stage::BeforeReadback));
            }
            if clock.cancelled() {
                return Err(ReadbackFailure::Cancelled(Stage::BeforeReadback));
            }
            attempt.read_started_at = Some(read_start);
            let observed = backend.settings(&self.file);
            // Preserve returned settings/error before any deadline/cancellation check.
            attempt.read_returned_at = Some(clock.now());
            let settings = observed.map_err(|e| io_failure(Stage::BeforeReadback, e))?;
            attempt.output_selector = Some(if settings.control_flags & CBAUD == BOTHER {
                OutputSelector::Bother
            } else {
                OutputSelector::Standard(settings.control_flags & CBAUD)
            });
            attempt.settings = Some(settings);
            active(clock, deadline, Stage::BeforeFinalIdentity)?;
            let after = backend
                .identity(&self.file)
                .map_err(|e| io_failure(Stage::BeforeFinalIdentity, e))?;
            attempt.identity_after = Some(after);
            if after != self.contract.descriptor {
                return Err(ReadbackFailure::IdentityMismatch(
                    Stage::BeforeFinalIdentity,
                ));
            }
            active(clock, deadline, Stage::Completion)?;
            let complete = clock.now();
            if complete >= deadline {
                return Err(ReadbackFailure::Deadline(Stage::Completion));
            }
            attempt.completed_at = Some(complete);
            Ok(())
        })();
        if let Err(e) = result {
            attempt.failure = Some(e);
            self.state = OwnerState::LastAttemptFailed;
        } else {
            self.state = OwnerState::Observed;
        }
        attempt
    }
}
fn active<C: Clock>(clock: &mut C, deadline: Instant, stage: Stage) -> Result<(), ReadbackFailure> {
    if clock.cancelled() {
        return Err(ReadbackFailure::Cancelled(stage));
    }
    if clock.now() >= deadline {
        return Err(ReadbackFailure::Deadline(stage));
    }
    Ok(())
}
fn io_failure(stage: Stage, e: io::Error) -> ReadbackFailure {
    ReadbackFailure::Io {
        stage,
        errno: e.raw_os_error(),
        message: e.to_string(),
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StartFailure {
    NoRuntime,
}
#[must_use = "retain and join the owned blocking readback; dropping it is not cancellation"]
pub struct PendingReadback {
    join: tokio::task::JoinHandle<(CvTtyReadbackOwner, ReadbackAttempt)>,
}
impl PendingReadback {
    pub async fn join(
        self,
    ) -> Result<(CvTtyReadbackOwner, ReadbackAttempt), tokio::task::JoinError> {
        self.join.await
    }
}
#[cfg(test)]
#[path = "serial_cv_tty_readback_tests.rs"]
mod tests;

#[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
#[path = "serial_cv_tty_readback_pty_tests.rs"]
mod pty_tests;

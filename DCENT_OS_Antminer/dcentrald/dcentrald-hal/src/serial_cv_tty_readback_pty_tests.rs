// SPDX-License-Identifier: GPL-3.0-only
//! One owned HOST PTY readback control; no physical tty, setter or flush.
use super::*;
use std::fs::File;
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::fs::MetadataExt;
use std::sync::{
    atomic::{AtomicBool, AtomicUsize, Ordering},
    Arc,
};
use std::time::{Duration, Instant};
fn independent(file: &File) -> BaudSettings {
    // Independent oracle uses libc's target-selected termios2 and request,
    // not the proposal's extracted canonical ABI or constants.
    // SAFETY: libc POD output initialized before actual host PTY TCGETS2.
    let mut value: libc::termios2 = unsafe { std::mem::zeroed() };
    assert_eq!(std::mem::size_of::<libc::termios2>(), 44);
    // SAFETY: live owned host PTY descriptor and correctly sized libc output.
    assert_eq!(
        unsafe {
            libc::ioctl(
                file.as_raw_fd(),
                libc::TCGETS2,
                &mut value as *mut libc::termios2,
            )
        },
        0
    );
    BaudSettings {
        input_flags: value.c_iflag,
        output_flags: value.c_oflag,
        control_flags: value.c_cflag,
        local_flags: value.c_lflag,
        line: value.c_line,
        characters: value.c_cc,
        input_speed: value.c_ispeed,
        output_speed: value.c_ospeed,
    }
}
#[test]
fn one_actual_async_linux_readback_matches_independent_complete_pty_state() {
    let (mut master, mut slave) = (-1, -1);
    // SAFETY: output integers initialize fresh, distinct HOST pseudo-terminal
    // descriptors; no name buffer or requested termios/winsize is supplied.
    assert_eq!(
        unsafe {
            libc::openpty(
                &mut master,
                &mut slave,
                std::ptr::null_mut(),
                std::ptr::null(),
                std::ptr::null(),
            )
        },
        0
    );
    // SAFETY: successful openpty transfers both newly created host FDs here.
    let master = unsafe { File::from_raw_fd(master) };
    // SAFETY: distinct newly owned slave FD, not duplicated by this test.
    let slave = unsafe { File::from_raw_fd(slave) };
    let fd = slave.as_raw_fd();
    let m = slave.metadata().unwrap();
    let before = independent(&slave);
    let declaration = AdoptionContract {
        resource: ResourceDeclaration {
            chain: CvChain::Chain0,
            tty: "ttyS1".into(),
            node: "/serial@04150000".into(),
            start: 0x04150000,
            length: 0x1000,
            reg_shift: 2,
            io_width: 4,
            compatible: "snps,dw-apb-uart".into(),
            evidence_reference: "authored-host-PTY-not-discovered-CV-hardware".into(),
        },
        descriptor: DescriptorIdentity {
            kind: DescriptorKind::Character,
            device: m.dev(),
            inode: m.ino(),
            rdev: m.rdev(),
        },
        competing_owner: CompetingOwnerDeclaration::Unassessed,
    };
    let o = CvTtyReadbackOwner::adopt(slave, declaration.clone())
        .ok()
        .unwrap();
    let started = Arc::new(AtomicUsize::new(0));
    let stopped = Arc::new(AtomicUsize::new(0));
    let a = started.clone();
    let b = stopped.clone();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .thread_name("cv-readback-host-PTY")
        .on_thread_start(move || {
            a.fetch_add(1, Ordering::SeqCst);
        })
        .on_thread_stop(move || {
            b.fetch_add(1, Ordering::SeqCst);
        })
        .build()
        .unwrap();
    let (owner, attempt) = runtime.block_on(async {
        let pending = match o.start_readback(
            Instant::now() + Duration::from_secs(3),
            Arc::new(AtomicBool::new(false)),
        ) {
            Ok(p) => p,
            Err(_) => panic!("runtime present"),
        };
        pending.join().await.ok().unwrap()
    });
    assert!(attempt.failure.is_none());
    assert!(attempt.completed_at.is_some());
    assert_eq!(attempt.contract, declaration);
    assert_eq!(attempt.settings, Some(before.clone()));
    assert_eq!(attempt.identity_before, attempt.identity_after);
    assert_eq!(attempt.identity_before, Some(declaration.descriptor));
    assert_eq!(owner.state(), OwnerState::Observed);
    let slave = owner.into_file();
    assert_eq!(slave.as_raw_fd(), fd);
    let after = independent(&slave);
    assert_eq!(after, before);
    assert_eq!(attempt.settings, Some(after));
    drop(runtime);
    assert!(started.load(Ordering::SeqCst) > 0);
    assert_eq!(
        started.load(Ordering::SeqCst),
        stopped.load(Ordering::SeqCst)
    );
    drop(slave);
    // A held master cannot suffer a closed-numeric-FD reuse race with parallel
    // tests. POLLHUP proves no slave remains open without blocking or setting it.
    let mut poll = libc::pollfd {
        fd: master.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: one initialized pollfd for the still-owned local PTY master.
    assert_eq!(unsafe { libc::poll(&mut poll, 1, 100) }, 1);
    assert_ne!(poll.revents & libc::POLLHUP, 0);
    drop(master);
    println!("HOST_PTY_READBACK pid={} returned_sequence={} worker_started={} worker_stopped={} full_settings_equal=true source_resource_is_authored_only=true owned_slave_closed_HUP=true",
        std::process::id(),attempt.sequence,started.load(Ordering::SeqCst),stopped.load(Ordering::SeqCst));
}

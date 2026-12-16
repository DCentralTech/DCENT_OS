//! Preserve service status while PID 1 owns orphan reaping during script waits.

use std::io;
use std::process::{Child, Command, ExitStatus};
use std::sync::Mutex;
use std::time::{Duration, Instant};

// Only PID 1's main thread waits for children. Keep the unreaped Child across
// the stack unwind; the independent stop pass can reap it via waitpid(-1).
static PENDING_START: Mutex<Option<(String, Child)>> = Mutex::new(None);

pub(super) fn pending_start_name() -> Option<String> {
    let mut slot = PENDING_START.lock().expect("PID 1 child waiter");
    let (name, child) = slot.as_mut()?;
    if matches!(child.try_wait(), Ok(Some(_))) {
        *slot = None;
        return None;
    }
    Some(name.clone())
}

// Called only by PID 1 between synchronous stop commands. Reaping a zombie
// can release a writer or a supervisor waiting for its worker to disappear.
pub(super) fn reap_detached() {
    loop {
        // SAFETY: no service status waiter is active at this point.
        let pid = unsafe { libc::waitpid(-1, std::ptr::null_mut(), libc::WNOHANG) };
        if pid <= 0 { return; }
        let mut slot = PENDING_START.lock().expect("PID 1 child waiter");
        if slot.as_ref().is_some_and(|(_, child)| child.id() == pid as u32) {
            *slot = None;
        }
    }
}

pub(super) fn status(
    command: &mut Command,
    startup: bool,
    launched: impl FnOnce(),
) -> io::Result<ExitStatus> {
    if startup && super::shutdown_requested() {
        return Err(io::ErrorKind::Interrupted.into());
    }
    let mut child = command.spawn()?;
    launched();
    // SAFETY: getpid has no preconditions or side effects. Only PID 1 owns
    // every adopted process; ordinary callers must retain sibling waiters.
    if unsafe { libc::getpid() } == 1 {
        let result = wait_pid1_children(&mut child, startup);
        if startup && result.as_ref().is_err_and(|e| e.kind() == io::ErrorKind::Interrupted)
            && !matches!(child.try_wait(), Ok(Some(_)))
        {
            let script = command.get_args().next().and_then(|arg| std::path::Path::new(arg).file_name())
                .expect("startup command has a script argument").to_string_lossy().into_owned();
            *PENDING_START.lock().expect("PID 1 child waiter") = Some((script, child));
        }
        result
    } else {
        child.wait()
    }
}

fn wait_pid1_children(child: &mut Child, startup: bool) -> io::Result<ExitStatus> {
    use std::os::unix::process::ExitStatusExt;

    let awaited_pid = child.id() as libc::pid_t;
    // Match Child::wait: a caller-supplied stdin pipe cannot keep the child
    // waiting for EOF after the parent has begun its synchronous status wait.
    drop(child.stdin.take());
    loop {
        if startup && super::shutdown_requested() {
            // SAFETY: this exact child is still owned and unreaped. Ask only
            // its controlling script to stop. Admitted services retain their
            // typed stop phase before the residual process sweep.
            let settle_until = Instant::now() + Duration::from_secs(10);
            unsafe { libc::kill(awaited_pid, libc::SIGTERM) };
            if let Err(error) = settle_start(child, settle_until) {
                eprintln!("[init] Startup PID {awaited_pid} unresolved at stop pass: {error}");
            }
            return Err(io::ErrorKind::Interrupted.into());
        }
        let mut raw = 0;
        // SAFETY: production calls this path only in PID 1, the owner of all
        // adopted children. No competing child waiter runs during this pass.
        // Reaping a completed orphan lets BusyBox timeout observers release
        // inherited locks instead of mistaking that zombie for a live worker.
        // Startup has a bounded polling wait to close the race where shutdown
        // arrives just before waitpid would block. Stop paths already have
        // the absolute shutdown watchdog and must run despite the flag.
        let options = if startup { libc::WNOHANG } else { 0 };
        let reaped = unsafe { libc::waitpid(-1, &mut raw, options) };
        if reaped > 0 {
            if reaped == awaited_pid && (libc::WIFEXITED(raw) || libc::WIFSIGNALED(raw)) {
                return Ok(ExitStatus::from_raw(raw));
            }
            if !startup && (libc::WIFEXITED(raw) || libc::WIFSIGNALED(raw)) {
                let mut slot = PENDING_START.lock().expect("PID 1 child waiter");
                if slot.as_ref().is_some_and(|(_, child)| child.id() == reaped as u32) {
                    *slot = None;
                }
            }
            continue;
        }
        if reaped == 0 {
            std::thread::sleep(Duration::from_millis(25));
            continue;
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
        // Ordinary interrupts preserve exact service status. The startup
        // shutdown flag is evaluated again at the top of the loop.
    }
}

// Peek before reaping. Child::try_wait caches the exact child's terminal status
// for its owner, while PID 1 can still reap adopted workers during settlement.
fn settle_start(child: &mut Child, until: Instant) -> io::Result<()> {
    loop {
        if child.try_wait()?.is_some() {
            return Ok(());
        }
        if Instant::now() >= until {
            return Err(io::ErrorKind::TimedOut.into());
        }
        // SAFETY: waitid fills initialized storage. WNOWAIT leaves the status
        // available to either Child or the sole PID 1 orphan reaper below.
        let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
        let rc = unsafe {
            libc::waitid(
                libc::P_ALL,
                0,
                &mut info,
                libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
            )
        };
        if rc == -1 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(error);
        }
        // SAFETY: waitid returns a SIGCHLD record or zero for no ready child.
        let ready = unsafe { info.si_pid() };
        if ready == 0 {
            std::thread::sleep(Duration::from_millis(25));
        } else if ready != child.id() as libc::pid_t {
            // SAFETY: the observed terminal orphan is still ours and unreaped.
            unsafe { libc::waitpid(ready, std::ptr::null_mut(), libc::WNOHANG) };
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::DirBuilderExt;
    use std::os::unix::process::{CommandExt, ExitStatusExt};
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::{Duration, Instant};

    const FIXTURE: &str = "DCENT_INIT_CHILD_WAIT_FIXTURE";
    static INTERRUPTED: AtomicBool = AtomicBool::new(false);

    fn isolated(name: &str, test: impl FnOnce()) {
        if std::env::var(FIXTURE).ok().as_deref() == Some(name) {
            // SAFETY: this test-only subprocess owns its children and adopted
            // descendants; no wait-any call runs in the parallel test runner.
            assert_eq!(
                unsafe { libc::prctl(libc::PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) },
                0
            );
            test();
            return;
        }
        let mut fixture = Command::new(std::env::current_exe().expect("test executable"))
            .args(["--exact", name, "--nocapture", "--test-threads=1"])
            .env(FIXTURE, name)
            .process_group(0)
            .stdout(std::process::Stdio::null())
            .spawn()
            .expect("owned fixture subprocess");
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if let Some(status) = fixture.try_wait().expect("fixture wait") {
                assert!(status.success(), "isolated lifecycle fixture: {status}");
                break;
            }
            if Instant::now() >= deadline {
                // SAFETY: process_group(0) assigned this fixture's own process
                // group; the negative PID never addresses the test runner.
                unsafe { libc::kill(-(fixture.id() as libc::pid_t), libc::SIGKILL) };
                fixture.wait().expect("reap bounded fixture");
                panic!("owned lifecycle fixture deadline");
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    struct Scratch(PathBuf);

    impl Scratch {
        fn new() -> Self {
            let path =
                std::env::temp_dir().join(format!("dcent-init-reaper-{}", std::process::id()));
            fs::DirBuilder::new()
                .mode(0o700)
                .create(&path)
                .expect("private fixture directory");
            Self(path)
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.0).expect("remove owned fixture files");
        }
    }

    fn zombie(scratch: &Path) -> libc::pid_t {
        let pidfile = scratch.join("worker.pid");
        assert!(!pidfile.to_string_lossy().contains('\''));
        let status = Command::new("/bin/sh")
            .args([
                "-c",
                &format!(
                    "/bin/sh -c 'sleep 0.05; exit 41' & printf '%s\\n' \"$!\" > '{}'",
                    pidfile.display()
                ),
            ])
            .status()
            .expect("launch adopted worker");
        assert!(status.success());
        let pid: libc::pid_t = fs::read_to_string(pidfile)
            .expect("worker pid")
            .trim()
            .parse()
            .expect("numeric worker pid");
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            let stat = fs::read_to_string(format!("/proc/{pid}/stat")).expect("owned worker stat");
            let fields: Vec<_> = stat
                .rsplit_once(") ")
                .expect("proc fields")
                .1
                .split_whitespace()
                .collect();
            assert_eq!(
                fields[1].parse::<u32>().expect("worker parent"),
                std::process::id()
            );
            if fields[0] == "Z" {
                return pid;
            }
            assert!(Instant::now() < deadline, "owned zombie deadline");
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    fn cleanup_worker(pid: libc::pid_t) {
        if Path::new(&format!("/proc/{pid}")).exists() {
            let mut raw = 0;
            // SAFETY: pid belongs to this fixture and was observed terminal;
            // cleanup also runs before a failing legacy-behavior assertion.
            assert_eq!(unsafe { libc::waitpid(pid, &mut raw, 0) }, pid);
        }
    }

    #[test]
    fn adopted_descendant_is_reaped_before_service_exit() {
        isolated(
            "child_wait::tests::adopted_descendant_is_reaped_before_service_exit",
            || {
                let scratch = Scratch::new();
                for code in [0, 23] {
                    let worker = zombie(&scratch.0);
                    let mut service = Command::new("/bin/sh").args(["-c", &format!(
                    "n=0; while [ -e /proc/{worker}/stat ]; do n=$((n+1)); [ \"$n\" -lt 50 ] || exit 91; sleep 0.02; done; exit {code}"
                )]).spawn().expect("owned waiting service");
                    let result = wait_pid1_children(&mut service, false).expect("service status");
                    let reaped_during_wait = !Path::new(&format!("/proc/{worker}")).exists();
                    cleanup_worker(worker);
                    assert_eq!(
                        result.code(),
                        Some(code),
                        "unrelated exit41 must not replace exact service status"
                    );
                    assert!(
                        reaped_during_wait,
                        "service wait must reap the adopted worker"
                    );
                }
            },
        );
    }

    #[test]
    fn non_pid1_status_preserves_sibling_wait_ownership() {
        isolated(
            "child_wait::tests::non_pid1_status_preserves_sibling_wait_ownership",
            || {
                let scratch = Scratch::new();
                let worker = zombie(&scratch.0);
                let result = status(Command::new("/bin/sh").args(["-c", "exit 7"]), false, || {})
                    .expect("ordinary status");
                let still_owned = Path::new(&format!("/proc/{worker}")).exists();
                cleanup_worker(worker);
                assert_eq!(result.code(), Some(7));
                assert!(
                    still_owned,
                    "ordinary caller cannot consume a sibling's status"
                );
            },
        );
    }

    #[test]
    fn exact_service_signal_status_is_preserved() {
        isolated(
            "child_wait::tests::exact_service_signal_status_is_preserved",
            || {
                let mut service = Command::new("/bin/sh")
                    .args(["-c", "kill -TERM $$"])
                    .spawn()
                    .expect("owned signal service");
                let result = wait_pid1_children(&mut service, false).expect("signal status");
                assert_eq!(result.signal(), Some(libc::SIGTERM));
                assert_eq!(result.code(), None);
            },
        );
    }

    extern "C" fn interrupt(_: libc::c_int) {
        INTERRUPTED.store(true, Ordering::Relaxed);
    }

    #[test]
    fn interrupted_wait_retains_exact_service_status() {
        isolated(
            "child_wait::tests::interrupted_wait_retains_exact_service_status",
            || {
                // SAFETY: signal disposition is changed only in this dedicated
                // subprocess; the handler performs one signal-safe atomic store.
                unsafe {
                    let mut action: libc::sigaction = std::mem::zeroed();
                    action.sa_sigaction = interrupt as *const () as libc::sighandler_t;
                    libc::sigemptyset(&mut action.sa_mask);
                    assert_eq!(
                        libc::sigaction(libc::SIGUSR1, &action, std::ptr::null_mut()),
                        0
                    );
                }
                let sender = Command::new("/bin/sh")
                    .args([
                        "-c",
                        &format!("sleep 0.05; kill -USR1 {}", std::process::id()),
                    ])
                    .spawn()
                    .expect("owned interrupt sender");
                let mut service = Command::new("/bin/sh")
                    .args(["-c", "sleep 0.2; exit 19"])
                    .spawn()
                    .expect("owned interrupted service");
                let result =
                    wait_pid1_children(&mut service, true).expect("interrupted service status");
                cleanup_worker(sender.id() as libc::pid_t);
                assert!(INTERRUPTED.load(Ordering::Relaxed));
                assert_eq!(result.code(), Some(19));

                // A published owner that takes longer than the former three
                // seconds must get to finish before the residual sweep resumes.
                let scratch = Scratch::new();
                let mut owner = Command::new("/bin/sh")
                    .current_dir(&scratch.0)
                    .args(["-c", "trap 'sleep 3.3; exit 27' TERM; echo ready > ready; while :; do sleep 0.02; done"])
                    .spawn().expect("residual owner");
                while !scratch.0.join("ready").exists() {
                    std::thread::sleep(Duration::from_millis(5));
                }
                // SAFETY: this fixture owns the still-unreaped positive PID.
                assert_eq!(
                    unsafe { libc::kill(owner.id() as libc::pid_t, libc::SIGTERM) },
                    0
                );
                super::super::wait_for_residual_owner(
                    b"xlnx,zynq-7000\0",
                    Instant::now() + Duration::from_secs(6),
                    || owner.try_wait().expect("observe residual owner").is_none(),
                );
                assert_eq!(
                    owner.try_wait().unwrap().and_then(|exit| exit.code()),
                    Some(27)
                );
            },
        );
    }

    #[test]
    fn startup_shutdown_interrupts_a_stalled_owned_script() {
        isolated(
            "child_wait::tests::startup_shutdown_interrupts_a_stalled_owned_script",
            || {
                super::super::install_signal_handlers();
                for signal in [libc::SIGTERM, libc::SIGUSR2] {
                    let mut service = Command::new("/bin/sleep")
                        .arg("30")
                        .spawn()
                        .expect("owned stalled startup service");
                    let sender = std::thread::spawn(move || {
                        std::thread::sleep(Duration::from_millis(50));
                        // SAFETY: the receiver is this isolated subprocess.
                        assert_eq!(unsafe { libc::kill(libc::getpid(), signal) }, 0);
                    });
                    let started = Instant::now();
                    let error = wait_pid1_children(&mut service, true)
                        .expect_err("shutdown must interrupt the startup wait");
                    assert_eq!(error.kind(), io::ErrorKind::Interrupted);
                    assert!(started.elapsed() < Duration::from_secs(2));
                    assert_eq!(
                        service.wait().expect("reap startup script").signal(),
                        Some(libc::SIGTERM)
                    );
                    sender.join().expect("join signal sender");
                    assert_eq!(
                        super::super::SHUTDOWN_SIGNAL.load(Ordering::Relaxed),
                        signal
                    );
                    super::super::SHUTDOWN_REQUESTED.store(false, Ordering::Relaxed);
                    super::super::SHUTDOWN_SIGNAL.store(0, Ordering::Relaxed);
                }

                let scratch = Scratch::new();
                let worker = zombie(&scratch.0);
                let mut slow = Command::new("/bin/sh")
                    .current_dir(&scratch.0)
                    .args(["-c", &format!(
                        "trap 'while [ -e /proc/{worker}/stat ]; do sleep 0.02; done; sleep 0.15; echo settled > done; exit 42' TERM; echo ready > ready; while :; do sleep 0.02; done"
                    )])
                    .spawn().expect("slow start with an adopted worker");
                while !scratch.0.join("ready").exists() {
                    std::thread::sleep(Duration::from_millis(5));
                }
                super::super::signal_handler(libc::SIGUSR2);
                super::super::signal_handler(libc::SIGTERM);
                let result = wait_pid1_children(&mut slow, true);
                assert_eq!(result.unwrap_err().kind(), io::ErrorKind::Interrupted);
                assert_eq!(
                    super::super::SHUTDOWN_SIGNAL.load(Ordering::Relaxed),
                    libc::SIGUSR2
                );
                assert_eq!(
                    fs::read_to_string(scratch.0.join("done")).unwrap(),
                    "settled\n"
                );
                assert_eq!(
                    slow.try_wait().unwrap().and_then(|status| status.code()),
                    Some(42)
                );
                assert!(!Path::new(&format!("/proc/{worker}/stat")).exists());
            },
        );
    }

    #[test]
    fn missing_wait_ownership_is_an_error() {
        isolated(
            "child_wait::tests::missing_wait_ownership_is_an_error",
            || {
                let mut service = Command::new("/bin/true")
                    .spawn()
                    .expect("owned completed service");
                let mut raw = 0;
                // SAFETY: this fixture spawned this exact child; intentionally
                // consume its status to prove an ECHILD error is never success.
                assert_eq!(
                    unsafe { libc::waitpid(service.id() as libc::pid_t, &mut raw, 0) },
                    service.id() as libc::pid_t
                );
                assert_eq!(
                    wait_pid1_children(&mut service, false)
                        .expect_err("lost wait ownership")
                        .raw_os_error(),
                    Some(libc::ECHILD)
                );
            },
        );
    }
}

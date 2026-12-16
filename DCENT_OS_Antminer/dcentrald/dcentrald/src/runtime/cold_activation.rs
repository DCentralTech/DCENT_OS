//! First-boot idle to mining activation without ending the supervisor session.
//!
//! The caller enters this branch before hardware construction. API hardware
//! mutation stays closed for this entire process lifetime. A Linux self-exec
//! retires its listeners, tasks and process globals while retaining PID and
//! start time; the fresh daemon performs normal route and hardware admission.

use std::ffi::OsString;
use std::time::Duration;

use anyhow::Result;
use tokio_util::sync::CancellationToken;

use crate::config::DcentraldConfig;

/// Only this initial-idle owner can issue this move-only closeout. An absent
/// supervisor binding remains an error value and can never publish a receipt.
#[derive(Debug)]
pub(crate) struct ColdIdleCloseout {
    run: std::result::Result<dcentrald_common::mutation_disposition::SoftwareCloseoutRun, String>,
}

impl ColdIdleCloseout {
    pub(crate) fn into_run(
        self,
    ) -> std::result::Result<dcentrald_common::mutation_disposition::SoftwareCloseoutRun, String>
    {
        self.run
    }
}

/// Issued only after actual shutdown and successful retirement/join of both
/// initial API listeners. No public constructor or cloning is available.
#[derive(Debug)]
pub(crate) struct RetiredInitialIdleApi {
    _private: (),
}

async fn retire_initial_idle_api(
    api: (tokio::task::JoinHandle<()>, tokio::task::JoinHandle<()>),
    shutdown: &CancellationToken,
    deadline: tokio::time::Instant,
) -> Result<RetiredInitialIdleApi> {
    anyhow::ensure!(
        shutdown.is_cancelled(),
        "initial-idle closeout requires actual shutdown"
    );
    // Both top-level listeners are retired before either join can consume the
    // shared deadline. Their permanently closed hardware gate never acquires
    // a mutation owner; the consumer additionally requires process death.
    api.0.abort();
    api.1.abort();
    for task in [api.0, api.1] {
        match tokio::time::timeout_at(deadline, task).await {
            Ok(Ok(())) => {}
            Ok(Err(error)) if error.is_cancelled() => {}
            Ok(Err(error)) => return Err(error.into()),
            Err(_) => anyhow::bail!("initial-idle API retirement deadline expired"),
        }
    }
    Ok(RetiredInitialIdleApi { _private: () })
}

fn close_initial_idle(
    run: std::result::Result<dcentrald_common::mutation_disposition::SoftwareCloseoutRun, String>,
    _retired: RetiredInitialIdleApi,
) -> ColdIdleCloseout {
    ColdIdleCloseout { run }
}

/// Select the default BM1387 native engine before hardware construction.
/// Explicit engines retain their existing routing and admission conditions.
pub(crate) fn am1_bm1387_native_route(
    target: &str,
    explicit_non_hybrid_mode: bool,
    s19j_hybrid_cli: bool,
    s17_hybrid_cli: bool,
) -> bool {
    matches!(target, "am1-s9" | "am1-s9i" | "am1-s9j")
        && !explicit_non_hybrid_mode
        && !s19j_hybrid_cli
        && !s17_hybrid_cli
}

pub(crate) fn eligible(
    target: &str,
    config: &DcentraldConfig,
    config_path: &str,
    native_route: bool,
    inherited_custody: bool,
    ephemeral: bool,
) -> bool {
    matches!(
        target,
        "am2-s19j"
            | "am2-s19j-classic"
            | "am2-s17p"
            | "am2-s17plus"
            | "am2-t17"
            | "am2-t17plus"
            | "am2-t17e"
            | "am2-s17e"
            | "am2-s19pro"
            | "am2-s19"
            | "am2-t19"
            | "am2-s19a"
            | "am2-s19plus"
            | "am2-s19apro"
            | "am1-s9"
            | "am1-s9i"
            | "am1-s9j"
            | "am1-s9se"
            | "am1-s9k"
            | "am1-t9plus"
            | "am1-s15"
            | "am1-t15"
            | "am3-s21"
            | "am3-t21"
            | "am3-s21pro"
            | "am3-s21xp"
            | "am3-s19k"
            | "am3-s19kpro"
            | "am3-s19xp"
            | "am3-s19jxp"
            | "am3-s19jproa"
            | "am3-s19jproplus"
            | "am3-s19jpro-aml"
            | "am2-s19-hydro"
            | "am2-t19-hydro"
            | "am2-s19pro-hydro"
            | "am2-s19pro-plus-hydro"
            | "am2-s19xp-hydro"
            | "am2-s19exp-hydro"
            | "am2-t19pro-hydro"
            | "am2-s21-hydro"
            | "am2-s21xp-hydro"
            | "am2-s21xp-hydro-hv"
            | "am2-s21plus-hydro"
            | "am2-s21plus-hydro-hv"
            | "am2-s21e-hydro"
            | "am2-s21e-xp-hydro"
            | "cv1835-s19jpro"
            | "cv1835-s19kpro"
            | "cv1835-s19xp"
            | "cv1835-s19jxp"
            | "cv1835-t21"
            | "cv1835-s21plus-hydro"
    ) && !config.mining_start_enabled()
        && !config.mining.passthrough
        && (if matches!(target, "am2-s19j" | "am2-s19j-classic") {
            matches!(
                config_path,
                "/data/dcentrald.toml" | "/etc/dcentrald/xil_override.toml" | "/etc/dcentrald.toml"
            )
        } else if target.starts_with("cv1835-") {
            matches!(
                config_path,
                "/data/dcentrald.toml" | "/nvdata/dcentos/dcentrald.toml" | "/etc/dcentrald.toml"
            )
        } else {
            matches!(config_path, "/data/dcentrald.toml" | "/etc/dcentrald.toml")
        })
        && native_route
        && !inherited_custody
        && !ephemeral
}

fn activation_arguments(arguments: &[OsString]) -> Vec<OsString> {
    let mut result = Vec::with_capacity(arguments.len() + 2);
    let mut source = arguments.iter().skip(1);
    while let Some(argument) = source.next() {
        if argument == "--config" {
            let _ = source.next();
        } else if argument != "--accept-crash-cut-gap" && argument != "--accept-ds4432u-risk" {
            result.push(argument.clone());
        }
    }
    // REST persistence has one canonical destination, including when the
    // initial boot loaded the immutable /etc default.
    result.push("--config".into());
    result.push("/data/dcentrald.toml".into());
    result
}

#[cfg(target_os = "linux")]
fn replace_current_process(arguments: &[OsString]) -> std::io::Error {
    use std::os::unix::process::CommandExt;
    // /proc/self/exe pins the running inode even if an update replaced its
    // pathname. No shell, subprocess, supervisor restart, or exit is involved.
    std::process::Command::new("/proc/self/exe")
        .args(arguments)
        .exec()
}

#[cfg(not(target_os = "linux"))]
fn replace_current_process(_arguments: &[OsString]) -> std::io::Error {
    std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "cold activation requires Linux",
    )
}

#[derive(Debug)]
enum ActivationOutcome {
    Cancelled,
    NotReady,
    ExecRefused(std::io::Error),
}

// The synchronous config fence never crosses an await. Native owner I/O is
// prepared before this call and can be rolled back only by the same live
// attempt if cancellation/configuration wins or exec explicitly returns.
fn attempt_under_config_fence(
    arguments: &[OsString],
    shutdown: &CancellationToken,
    ready: impl FnOnce() -> bool,
    execute: impl FnOnce(&[OsString]) -> std::io::Error,
) -> ActivationOutcome {
    let _write_guard = dcentrald_api::atomic_io::config_write_lock();
    if shutdown.is_cancelled() {
        return ActivationOutcome::Cancelled;
    }
    if !ready() {
        return ActivationOutcome::NotReady;
    }
    tracing::info!("Activating saved mining configuration; retaining the daemon PID");
    ActivationOutcome::ExecRefused(execute(arguments))
}

pub(crate) async fn run(
    config: DcentraldConfig,
    board_target: &str,
    shutdown: CancellationToken,
) -> Result<ColdIdleCloseout> {
    let software_closeout_run =
        dcentrald_common::mutation_disposition::capture_software_closeout_run(board_target);
    let retired = run_initial_idle_owner(config, board_target, shutdown, None).await?;
    Ok(close_initial_idle(software_closeout_run, retired))
}

pub(crate) async fn run_initial_idle_owner(
    config: DcentraldConfig,
    board_target: &str,
    shutdown: CancellationToken,
    mut native: Option<&mut super::native_s19j_sd_idle::Admission>,
) -> Result<RetiredInitialIdleApi> {
    let wake = dcentrald_api::cold_activation::install_initial_idle_activation()
        .map_err(anyhow::Error::msg)?;
    let api = super::api::spawn_initial_idle_api(config, board_target, shutdown.clone()).await?;
    let arguments = activation_arguments(&std::env::args_os().collect::<Vec<_>>());
    let mut poll = tokio::time::interval(Duration::from_secs(1));
    poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut ready_since = None;
    tracing::info!("Initial idle: save a pool and enable mining if previously paused; waiting for owner admission");
    loop {
        tokio::select! {
            _ = shutdown.cancelled() => return retire_initial_idle_api(
                api, &shutdown,
                tokio::time::Instant::now() + Duration::from_secs(2),
            ).await,
            _ = wake.notified() => {},
            _ = poll.tick() => {},
        }
        let ready = DcentraldConfig::load("/data/dcentrald.toml")
            .map(|updated| updated.mining_start_enabled() && !updated.mining.passthrough
                    && !dcentrald_api::rest::onboarding_commissioning_pending()
                    && super::mining_risk::cold_allows(board_target))
            .unwrap_or(false);
        if !ready {
            ready_since = None;
            continue;
        }
        let since = ready_since.get_or_insert_with(tokio::time::Instant::now);
        if since.elapsed() < Duration::from_secs(1) {
            continue;
        }
        if board_target == "am1-s9" {
            if let Err(reason) = dcentrald_common::mutation_disposition::verify_s9_initial_idle_child() {
                tracing::warn!(%reason, "S9 idle activation is waiting for its supervised session");
                ready_since = Some(tokio::time::Instant::now() + Duration::from_secs(4));
                continue;
            }
        }
        if let Some(context) = native.as_deref_mut() {
            context.before_activation().await?;
        }
        // Finish the API response and serialize against every REST config
        // writer before the last bounded/no-follow validation and exec.
        let outcome = attempt_under_config_fence(
            &arguments,
            &shutdown,
            || {
                DcentraldConfig::load("/data/dcentrald.toml")
                    .map(|updated| updated.mining_start_enabled() && !updated.mining.passthrough
                    && !dcentrald_api::rest::onboarding_commissioning_pending()
                    && super::mining_risk::cold_allows(board_target))
                    .unwrap_or(false)
            },
            |args| match super::mining_risk::fence_cold_exec(board_target) {
                Ok(_grant_lock) => replace_current_process(args),
                Err(error) => std::io::Error::other(error),
            },
        );
        if let Some(context) = native.as_deref_mut() {
            context.cancel_unexecuted_activation().await?;
        }
        let error = match outcome {
            ActivationOutcome::Cancelled => {
                return retire_initial_idle_api(
                    api,
                    &shutdown,
                    tokio::time::Instant::now() + Duration::from_secs(2),
                )
                .await
            }
            ActivationOutcome::NotReady => {
                ready_since = None;
                continue;
            }
            ActivationOutcome::ExecRefused(error) => error,
        };
        // exec returns only on failure. Retain the API and closed hardware
        // gate rather than terminating the supervisor's session.
        tracing::error!(%error, "Cold activation failed; initial idle API remains available");
        ready_since = Some(tokio::time::Instant::now() + Duration::from_secs(4));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn am1_bm1387_default_route_includes_generic_s9_and_preserves_siblings() {
        for target in ["am1-s9", "am1-s9i", "am1-s9j"] {
            assert!(
                am1_bm1387_native_route(target, false, false, false),
                "{target}"
            );
        }
    }

    #[test]
    fn am1_bm1387_explicit_engines_keep_their_existing_routes() {
        for target in ["am1-s9", "am1-s9i", "am1-s9j"] {
            for bits in 1..8 {
                assert!(!am1_bm1387_native_route(
                    target,
                    bits & 1 != 0,
                    bits & 2 != 0,
                    bits & 4 != 0,
                ));
            }
        }
    }

    #[test]
    fn am1_bm1387_route_does_not_select_other_targets() {
        for target in [
            "",
            "am1-s9-extra",
            "am1-s9se",
            "am1-s9k",
            "am1-s15",
            "am2-s19jpro",
            "am3-s21",
        ] {
            assert!(
                !am1_bm1387_native_route(target, false, false, false),
                "{target}"
            );
        }
    }

    #[test]
    fn generic_s9_default_route_keeps_every_cold_activation_admission_gate() {
        // Exercise the caller contract as well as the route predicate. An
        // operator saving a pool cannot skip an unpublished S82 child.
        let owner = include_str!("cold_activation.rs")
            .split_once("pub(crate) async fn run_initial_idle_owner(").unwrap().1
            .split_once("#[cfg(test)]").unwrap().0;
        let (_, activation) = owner.split_once("if board_target == \"am1-s9\"").unwrap();
        let (retry, exec) = activation.split_once("let outcome = attempt_under_config_fence(").unwrap();
        let (_, denied) = retry.split_once("if let Err(reason) = dcentrald_common::mutation_disposition::verify_s9_initial_idle_child()").unwrap();
        assert!(denied.contains("continue;"));
        assert!(exec.contains("fence_cold_exec"));
        assert!(exec.contains("replace_current_process(args)"));
        let mut config = DcentraldConfig::management_only_default();
        config.mining.passthrough = false;
        let route = am1_bm1387_native_route("am1-s9", false, false, false);
        for path in ["/etc/dcentrald.toml", "/data/dcentrald.toml"] {
            assert!(eligible("am1-s9", &config, path, route, false, false));
            assert!(!eligible("am1-s9", &config, path, false, false, false));
            assert!(!eligible("am1-s9", &config, path, route, true, false));
            assert!(!eligible("am1-s9", &config, path, route, false, true));
        }
        assert!(!eligible(
            "am1-s9",
            &config,
            "/tmp/dcentrald.toml",
            route,
            false,
            false
        ));
        config.mining.passthrough = true;
        assert!(!eligible(
            "am1-s9",
            &config,
            "/etc/dcentrald.toml",
            route,
            false,
            false
        ));
        config.mining.passthrough = false;
        config.mining.enabled = true;
        config.pool.url = "stratum+tcp://fixture.invalid:3333".into();
        assert!(eligible(
            "am1-s9",
            &config,
            "/etc/dcentrald.toml",
            route,
            false,
            false
        ));
        config.pool.worker = "fixture.worker".into();
        assert!(!eligible(
            "am1-s9",
            &config,
            "/etc/dcentrald.toml",
            route,
            false,
            false
        ));
    }

    fn unbound_run(
    ) -> std::result::Result<dcentrald_common::mutation_disposition::SoftwareCloseoutRun, String>
    {
        Err("desk fixture has no supervised process identity".into())
    }

    #[tokio::test]
    async fn cancelled_initial_idle_observes_both_tasks_before_closeout() {
        let shutdown = CancellationToken::new();
        shutdown.cancel();
        let left = tokio::spawn(std::future::pending::<()>());
        let right = tokio::spawn(std::future::pending::<()>());
        let retired = retire_initial_idle_api(
            (left, right),
            &shutdown,
            tokio::time::Instant::now() + Duration::from_secs(1),
        )
        .await
        .unwrap();
        let closeout = close_initial_idle(unbound_run(), retired);
        // Task completion cannot manufacture a missing supervisor context.
        assert!(closeout.into_run().is_err());
    }

    #[tokio::test]
    async fn idle_success_without_shutdown_has_no_closeout_authority() {
        let tasks = (tokio::spawn(async {}), tokio::spawn(async {}));
        assert!(retire_initial_idle_api(
            tasks,
            &CancellationToken::new(),
            tokio::time::Instant::now() + Duration::from_secs(1)
        )
        .await
        .is_err());
    }

    #[tokio::test]
    async fn failed_idle_api_task_cannot_mint_closeout() {
        let shutdown = CancellationToken::new();
        shutdown.cancel();
        let failed = tokio::spawn(async { panic!("retirement fixture") });
        while !failed.is_finished() {
            tokio::task::yield_now().await;
        }
        assert!(retire_initial_idle_api(
            (failed, tokio::spawn(async {})),
            &shutdown,
            tokio::time::Instant::now() + Duration::from_secs(1)
        )
        .await
        .is_err());
    }

    #[tokio::test]
    async fn pending_idle_api_task_cannot_mint_closeout() {
        use std::sync::{
            atomic::{AtomicBool, Ordering},
            Arc,
        };
        let shutdown = CancellationToken::new();
        shutdown.cancel();
        let release = Arc::new(AtomicBool::new(false));
        let worker_release = release.clone();
        let (started, started_rx) = tokio::sync::oneshot::channel();
        let stuck = tokio::task::spawn_blocking(move || {
            let _ = started.send(());
            while !worker_release.load(Ordering::SeqCst) {
                std::thread::sleep(Duration::from_millis(1));
            }
        });
        started_rx.await.unwrap();
        let result = retire_initial_idle_api(
            (stuck, tokio::spawn(async {})),
            &shutdown,
            tokio::time::Instant::now() + Duration::from_millis(10),
        )
        .await;
        release.store(true, Ordering::SeqCst);
        assert!(result.is_err());
    }

    #[test]
    fn activation_fence_keeps_disabled_and_cancelled_configuration_in_idle() {
        let shutdown = CancellationToken::new();
        shutdown.cancel();
        let cancelled = attempt_under_config_fence(
            &[],
            &shutdown,
            || panic!("cancelled activation must not read config"),
            |_| panic!("cancelled activation must not exec"),
        );
        assert!(matches!(cancelled, ActivationOutcome::Cancelled));
        let disabled = attempt_under_config_fence(
            &[],
            &CancellationToken::new(),
            || false,
            |_| panic!("disabled activation must not exec"),
        );
        assert!(matches!(disabled, ActivationOutcome::NotReady));
        let called = std::cell::Cell::new(false);
        let args = [
            OsString::from("--config"),
            OsString::from("/data/dcentrald.toml"),
        ];
        let refused = attempt_under_config_fence(
            &args,
            &CancellationToken::new(),
            || true,
            |actual| {
                assert_eq!(actual, args);
                called.set(true);
                std::io::Error::from_raw_os_error(13)
            },
        );
        assert!(called.get());
        assert!(
            matches!(refused,ActivationOutcome::ExecRefused(error) if error.raw_os_error()==Some(13))
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_activation_exec_preserves_pid_and_start_time() {
        const NAME: &str =
            "runtime::cold_activation::tests::linux_activation_exec_preserves_pid_and_start_time";
        fn identity() -> String {
            let stat = std::fs::read_to_string("/proc/self/stat").unwrap();
            let ticks = stat
                .rsplit_once(')')
                .unwrap()
                .1
                .split_whitespace()
                .nth(19)
                .unwrap();
            format!("{} {ticks}\n", std::process::id())
        }
        if let Ok(phase) = std::env::var("DCENT_TEST_COLD_EXEC_PHASE") {
            let directory = std::path::PathBuf::from(
                std::env::var_os("DCENT_TEST_COLD_EXEC_DIRECTORY").unwrap(),
            );
            if phase == "before" {
                std::fs::write(directory.join("before"), identity()).unwrap();
                // Test-only isolated process. Successful exec destroys this
                // address space; no runtime/hardware service is constructed.
                std::env::set_var("DCENT_TEST_COLD_EXEC_PHASE", "after");
                let args = ["--exact", NAME, "--test-threads=1", "--nocapture"].map(OsString::from);
                panic!(
                    "production self-exec unexpectedly returned: {}",
                    replace_current_process(&args)
                );
            }
            assert_eq!(phase, "after");
            assert_eq!(
                std::fs::read_to_string(directory.join("before")).unwrap(),
                identity()
            );
            std::fs::write(directory.join("after"), identity()).unwrap();
            return;
        }
        struct Scratch(std::path::PathBuf);
        impl Drop for Scratch {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let scratch = Scratch(
            std::env::temp_dir().join(format!("dcent-cold-exec-{}-{nonce}", std::process::id())),
        );
        std::fs::create_dir(&scratch.0).unwrap();
        let mut child = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", NAME, "--test-threads=1", "--nocapture"])
            .env("DCENT_TEST_COLD_EXEC_PHASE", "before")
            .env("DCENT_TEST_COLD_EXEC_DIRECTORY", &scratch.0)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let deadline = std::time::Instant::now() + Duration::from_secs(20);
        loop {
            if let Some(status) = child.try_wait().unwrap() {
                assert!(status.success(), "exec child failed: {status}");
                break;
            }
            if std::time::Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                panic!("self-exec child exceeded bounded deadline");
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(
            std::fs::read_to_string(scratch.0.join("before")).unwrap(),
            std::fs::read_to_string(scratch.0.join("after")).unwrap()
        );
    }

    #[test]
    fn persistent_xil_template_has_its_own_idle_route() {
        let mut cfg = DcentraldConfig::management_only_default();
        cfg.mining.passthrough = false;
        let path = "/etc/dcentrald/xil_override.toml";
        assert!(eligible("am2-s19j", &cfg, path, true, false, false));
        assert!(eligible("am2-s19j", &cfg, "/etc/dcentrald.toml", true, false, false));
        assert!(!eligible("am2-s19j", &cfg, "/tmp/dcentrald.toml", true, false, false));
        assert!(!eligible("am2-s19j", &cfg, path, true, true, false));
        assert!(!eligible("am2-s19j", &cfg, path, true, false, true));
        assert!(!eligible("am2-s19j", &cfg, path, false, false, false));
        assert!(!eligible("am2-s19pro", &cfg, path, true, false, false));
        let args = ["dcentrald", "--s19j-hybrid", "--accept-crash-cut-gap"].map(OsString::from);
        assert_eq!(activation_arguments(&args), ["--s19j-hybrid", "--config", "/data/dcentrald.toml"].map(OsString::from));
    }

    #[test]
    fn cold_activation_arguments_preserve_engine_and_use_persisted_config() {
        let original = [
            "dcentrald",
            "--serial-mining",
            "--config",
            "/etc/dcentrald.toml",
        ]
        .map(OsString::from);
        assert_eq!(
            activation_arguments(&original),
            ["--serial-mining", "--config", "/data/dcentrald.toml"].map(OsString::from)
        );
    }

    #[test]
    fn cold_activation_is_exact_idle_native_and_without_inherited_custody() {
        let mut config = DcentraldConfig::management_only_default();
        config.mining.passthrough = false;
        for target in [
            "am2-s17p",
            "am2-s17plus",
            "am2-t17",
            "am2-t17plus",
            "am2-t17e",
            "am2-s17e",
            "am2-s19pro",
            "am2-s19",
            "am2-t19",
            "am2-s19a",
            "am2-s19plus",
            "am1-s9",
            "am1-s9i",
            "am1-s9j",
            "am3-s21",
            "am3-s21pro",
            "am3-s21xp",
            "am3-s19xp",
            "am3-s19jxp",
            "am3-s19jproa",
            "am3-s19jproplus",
            "am1-s9se",
            "am1-s9k",
        ] {
            assert!(eligible(
                target,
                &config,
                "/etc/dcentrald.toml",
                true,
                false,
                false
            ));
            assert!(!eligible(
                target,
                &config,
                "/etc/dcentrald.toml",
                false,
                false,
                false
            ));
            assert!(!eligible(
                target,
                &config,
                "/etc/dcentrald.toml",
                true,
                true,
                false
            ));
            assert!(!eligible(
                target,
                &config,
                "/etc/dcentrald.toml",
                true,
                false,
                true
            ));
            assert!(!eligible(
                target,
                &config,
                "/tmp/dcentrald.toml",
                true,
                false,
                false
            ));
        }
        for target in [
            "amlogic-s21plus",
            "am2-s19jpro",
            "am2-s19proa",
            "am2-s17p-extra",
            "am2-s17e-extra",
            "am2-s17",
            "am2-t17e-extra",
            "",
        ] {
            assert!(!eligible(
                target,
                &config,
                "/etc/dcentrald.toml",
                true,
                false,
                false
            ));
        }
        config.mining.passthrough = true;
        assert!(!eligible(
            "am2-s19pro",
            &config,
            "/etc/dcentrald.toml",
            true,
            false,
            false
        ));
    }

    #[test]
    fn bm1398_cold_activation_preserves_all_admission_conditions() {
        for target in [
            "am2-s19pro",
            "am2-s19",
            "am2-t19",
            "am2-s19a",
            "am2-s19apro",
            "am2-s19plus",
        ] {
            let mut config = DcentraldConfig::management_only_default();
            config.mining.passthrough = false;
            for path in ["/etc/dcentrald.toml", "/data/dcentrald.toml"] {
                assert!(
                    eligible(target, &config, path, true, false, false),
                    "{target} {path}"
                );
                assert!(!eligible(target, &config, path, false, false, false));
                assert!(!eligible(target, &config, path, true, true, false));
                assert!(!eligible(target, &config, path, true, false, true));
            }
            assert!(!eligible(
                target,
                &config,
                "/tmp/dcentrald.toml",
                true,
                false,
                false
            ));
            config.mining.passthrough = true;
            assert!(!eligible(
                target,
                &config,
                "/etc/dcentrald.toml",
                true,
                false,
                false
            ));
            config.mining.passthrough = false;
            config.mining.enabled = true;
            config.pool.url = "stratum+tcp://fixture.invalid:3333".into();
            config.pool.worker = "idle-admission-fixture".into();
            assert!(config.mining_start_enabled());
            assert!(!eligible(
                target,
                &config,
                "/etc/dcentrald.toml",
                true,
                false,
                false
            ));
        }
        let mut config = DcentraldConfig::management_only_default();
        config.mining.passthrough = false;
        for target in [
            "am2-s19jpro",
            "am2-s19proa",
            "am2-s19-extra",
            "am2-s19a-extra",
            "am2-s19plus-extra",
            "am2-t19-extra",
            "AM2-S19",
            "am2s19",
            "",
        ] {
            assert!(
                !eligible(target, &config, "/etc/dcentrald.toml", true, false, false),
                "{target}"
            );
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn cold_activation_linux_exec_preserves_pid_and_closes_listener() {
        const TEST: &str = "runtime::cold_activation::tests::cold_activation_linux_exec_preserves_pid_and_closes_listener";
        match std::env::var("DCENT_COLD_EXEC_TEST_STAGE").as_deref() {
            Ok("second") => {
                assert_eq!(
                    std::env::var("DCENT_COLD_EXEC_TEST_PID").unwrap(),
                    std::process::id().to_string()
                );
                let address = std::env::var("DCENT_COLD_EXEC_TEST_ADDRESS").unwrap();
                let _listener =
                    std::net::TcpListener::bind(address).expect("old API socket closed by exec");
            }
            Ok("first") => {
                let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
                std::env::set_var(
                    "DCENT_COLD_EXEC_TEST_ADDRESS",
                    listener.local_addr().unwrap().to_string(),
                );
                std::env::set_var("DCENT_COLD_EXEC_TEST_PID", std::process::id().to_string());
                std::env::set_var("DCENT_COLD_EXEC_TEST_STAGE", "second");
                let error = replace_current_process(&[
                    OsString::from("--exact"),
                    TEST.into(),
                    "--nocapture".into(),
                ]);
                panic!("exec failed: {error}");
            }
            _ => {
                assert!(std::process::Command::new(std::env::current_exe().unwrap())
                    .args(["--exact", TEST, "--nocapture"])
                    .env("DCENT_COLD_EXEC_TEST_STAGE", "first")
                    .status()
                    .unwrap()
                    .success());
            }
        }
    }
}

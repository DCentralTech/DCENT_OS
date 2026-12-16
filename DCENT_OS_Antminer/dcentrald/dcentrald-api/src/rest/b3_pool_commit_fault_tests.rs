use super::*;

#[test]
fn b3_bb_pool_write_failure_and_concurrent_wake() {
    // The production activation waiter is process-wide and installs only once.
    const NAME: &str =
        "rest::initial_idle_api_tests::commit_faults::b3_bb_pool_write_failure_and_concurrent_wake";
    const CHILD_MARKER: &str = "unused_b3_commit_fault_subprocess_marker";
    if !std::env::args().any(|arg| arg == CHILD_MARKER) {
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", NAME, "--skip", CHILD_MARKER, "--nocapture"])
            .status()
            .unwrap();
        assert!(status.success());
        return;
    }
    let root = std::env::temp_dir().join(format!("b3-commit-fault-{}", Uuid::new_v4()));
    std::fs::create_dir(&root).unwrap();
    let parent = root.join("store");
    let persistent = parent.join("persistent.toml");
    let factory = root.join("factory.toml");
    let original = include_bytes!(
        "../../../../br2_external_dcentos/board/beaglebone/am3-bb-s19jpro/rootfs-overlay/etc/dcentrald.toml"
    );
    std::fs::write(&factory, original).unwrap();
    std::fs::write(root.join("release-image"), "").unwrap();
    std::fs::write(root.join("board_target"), "am3-bb-s19jpro\n").unwrap();
    std::fs::write(&parent, b"ordinary-file obstruction").unwrap();
    CONFIG_TEST_BOARD_IDENTITY.set(root.clone()).unwrap();
    CONFIG_TEST_PATHS
        .set((
            Box::leak(persistent.to_string_lossy().into_owned().into_boxed_str()),
            Box::leak(factory.to_string_lossy().into_owned().into_boxed_str()),
        ))
        .unwrap();

    let state = idle_state("am3-bb-s19jpro", "BM1362");
    let router = build_router().with_state(state.clone());
    let wake = crate::cold_activation::install_initial_idle_activation().unwrap();
    assert!(crate::cold_activation::install_initial_idle_activation().is_err());
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap()
        .block_on(async {
            let pool = serde_json::json!({"pools": [{
                "url": "stratum+tcp://fixture.invalid:3333", "worker": "fixture", "password": ""
            }]});
            let silence = std::time::Duration::from_millis(40);
            let refused = post(router.clone(), "/api/pools", pool.clone()).await;
            assert_eq!(refused.status(), StatusCode::INTERNAL_SERVER_ERROR);
            assert_eq!(std::fs::read(&parent).unwrap(), b"ordinary-file obstruction");
            assert!(!persistent.exists());
            assert!(tokio::time::timeout(silence, wake.notified()).await.is_err());
            assert!(state.hardware_mutation_gate.try_acquire().is_err());

            std::fs::remove_file(&parent).unwrap();
            std::fs::create_dir(&parent).unwrap();
            let ready = Arc::new(tokio::sync::Barrier::new(3));
            let save = || {
                let (router, pool, ready) = (router.clone(), pool.clone(), ready.clone());
                tokio::spawn(async move {
                    ready.wait().await;
                    post(router, "/api/pools", pool).await.status()
                })
            };
            let (first, duplicate) = (save(), save());
            ready.wait().await;
            assert_eq!(first.await.unwrap(), StatusCode::OK);
            assert_eq!(duplicate.await.unwrap(), StatusCode::OK);
            let saved: toml::Table = std::fs::read_to_string(&persistent).unwrap().parse().unwrap();
            assert_eq!(saved["pool"]["url"].as_str(), Some("stratum+tcp://fixture.invalid:3333"));
            assert_eq!(saved["pool"]["worker"].as_str(), Some("fixture"));
            assert_eq!(saved["pool"]["owner_selected"].as_bool(), Some(true));
            assert_eq!(saved["mining"]["enabled"].as_bool(), Some(true));
            assert_eq!(saved["thermal"]["fan_max_pwm"].as_integer(), Some(30));
            tokio::time::timeout(std::time::Duration::from_millis(250), wake.notified())
                .await.unwrap();
            assert!(tokio::time::timeout(silence, wake.notified()).await.is_err());
            assert!(state.hardware_mutation_gate.try_acquire().is_err());
            println!("B3_POOL_COMMIT failure_status=500 failed_wakes=0 successful_posts=2 pending_wakes=1 hardware_gate=closed");

            // The installed gRPC delegate uses this same persistence boundary.
            // Calling the bridge here exercises its capability and validation
            // checks without binding a listener or acquiring a hardware lease.
            let bridge_url = "stratum+tcp://bridge.invalid:3333";
            let bridge_pool = |worker: &str| {
                vec![(bridge_url.to_owned(), worker.to_owned(), String::new(), 0)]
            };
            let before_bridge = std::fs::read(&persistent).unwrap();
            let unknown = idle_state("unregistered-target", "BM1362");
            let denied = grpc_bridge_set_pools(&unknown, bridge_pool("fixture")).await;
            assert!(denied.is_err());
            let invalid = grpc_bridge_set_pools(&state, bridge_pool("")).await;
            assert!(invalid.is_err());
            assert_eq!(std::fs::read(&persistent).unwrap(), before_bridge);
            assert!(tokio::time::timeout(silence, wake.notified()).await.is_err());
            let response = grpc_bridge_set_pools(&state, bridge_pool("bridge-fixture"))
                .await.unwrap();
            assert_eq!(response.pool_count, 1);
            assert_eq!(response.primary_url, bridge_url);
            let committed: toml::Table = std::fs::read_to_string(&persistent).unwrap().parse().unwrap();
            assert_eq!(committed["pool"]["url"].as_str(), Some(bridge_url));
            assert_eq!(committed["pool"]["worker"].as_str(), Some("bridge-fixture"));
            assert_eq!(committed["pool"]["owner_selected"].as_bool(), Some(true));
            assert!(bb_pool_commit::ready(&persistent));
            tokio::time::timeout(silence, wake.notified()).await.unwrap();
            assert!(tokio::time::timeout(silence, wake.notified()).await.is_err());
            assert!(state.hardware_mutation_gate.try_acquire().is_err());
            println!("B3_POOL_BRIDGE refused_identity=true refused_blank=true accepted=true pending_wakes=1 hardware_gate=closed");
        });
    assert_eq!(std::fs::read(&factory).unwrap().as_slice(), original);
    std::fs::remove_dir_all(root).unwrap();
}

/// Locate the config directory sync from a successful call, then inject EIO at
/// that syscall in a fresh process. The same oracle can be applied to old
/// writers whose number of syncs before the primary rename differs.
#[cfg(target_os = "linux")]
#[test]
#[ignore = "Linux diagnostic requiring strace"]
fn b3_bb_post_rename_error_keeps_visible_primary_in_idle() {
    use std::path::{Path, PathBuf};
    use std::process::{Command, Output};

    const NAME: &str =
        "rest::initial_idle_api_tests::commit_faults::b3_bb_post_rename_error_keeps_visible_primary_in_idle";
    const PREFIX: &str = "b3-fsync-case=";
    let child_case = std::env::args().find_map(|arg| arg.strip_prefix(PREFIX).map(str::to_owned));
    if let Some(directory) = child_case {
        let root = PathBuf::from(directory);
        let persistent = root.join("dcentrald.toml");
        let factory = root.join("factory.toml");
        CONFIG_TEST_PATHS
            .set((
                Box::leak(persistent.to_string_lossy().into_owned().into_boxed_str()),
                Box::leak(factory.to_string_lossy().into_owned().into_boxed_str()),
            ))
            .unwrap();
        CONFIG_TEST_BOARD_IDENTITY.set(root.clone()).unwrap();
        let state = idle_state("am3-bb-s19jpro", "BM1362");
        let router = build_router().with_state(state.clone());
        let notification = crate::cold_activation::install_initial_idle_activation().unwrap();
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async {
                let payload = serde_json::json!({"pools":[{
                    "url":"stratum+tcp://fixture.invalid:3333","worker":"owner","password":""
                }]});
                let response = post(router, "/api/pools", payload).await;
                if root.ends_with("fault") {
                    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
                    assert!(tokio::time::timeout(
                        std::time::Duration::from_millis(40),
                        notification.notified()
                    )
                    .await
                    .is_err());
                } else {
                    assert_eq!(response.status(), StatusCode::OK);
                    tokio::time::timeout(
                        std::time::Duration::from_millis(250),
                        notification.notified(),
                    )
                    .await
                    .unwrap();
                }
                assert!(state.hardware_mutation_gate.try_acquire().is_err());
            });
        let cfg: toml::Table = std::fs::read_to_string(&persistent)
            .unwrap()
            .parse()
            .unwrap();
        assert_eq!(cfg["pool"]["owner_selected"].as_bool(), Some(true));
        assert_eq!(cfg["pool"]["worker"].as_str(), Some("owner"));
        return;
    }

    fn fixture(root: &Path) {
        std::fs::create_dir(root).unwrap();
        std::fs::write(root.join("factory.toml"), include_bytes!(
            "../../../../br2_external_dcentos/board/beaglebone/am3-bb-s19jpro/rootfs-overlay/etc/dcentrald.toml"
        )).unwrap();
        std::fs::write(root.join("release-image"), "").unwrap();
        std::fs::write(root.join("board_target"), "am3-bb-s19jpro\n").unwrap();
    }

    fn traced(root: &Path, inject_at: Option<usize>) -> Output {
        let mut command = Command::new("/usr/bin/strace");
        command
            .args([
                "-ff",
                "-qq",
                "-yy",
                "-s",
                "4096",
                "-e",
                "trace=fsync,rename,renameat,renameat2",
                "-o",
            ])
            .arg(root.join("trace"));
        if let Some(n) = inject_at {
            command.args(["-e", &format!("inject=fsync:error=EIO:when={n}")]);
        }
        command
            .arg("--")
            .arg(std::env::current_exe().unwrap())
            .args(["--exact", NAME, "--include-ignored", "--skip"])
            .arg(format!("{PREFIX}{}", root.display()))
            .args(["--test-threads=1", "--nocapture"])
            .output()
            .unwrap()
    }

    fn trace_lines(directory: &Path) -> Vec<String> {
        std::fs::read_dir(directory)
            .unwrap()
            .filter_map(|entry| {
                let entry = entry.unwrap();
                entry
                    .file_name()
                    .to_string_lossy()
                    .starts_with("trace.")
                    .then(|| std::fs::read_to_string(entry.path()).unwrap())
            })
            .collect()
    }

    let base = std::env::temp_dir().join(format!("b3-real-pool-sync-{}", Uuid::new_v4()));
    std::fs::create_dir(&base).unwrap();
    let control = base.join("control");
    let fault = base.join("fault");
    fixture(&control);
    fixture(&fault);
    let run = traced(&control, None);
    assert!(
        run.status.success(),
        "{}",
        String::from_utf8_lossy(&run.stderr)
    );
    let destination = format!("\"{}\")", control.join("dcentrald.toml").display());
    let directory_fd = format!("<{}>", control.display());
    let mut indices = Vec::new();
    for text in trace_lines(&control) {
        let mut syncs = 0;
        let mut renamed = false;
        for line in text.lines() {
            if line.starts_with("rename") && line.contains(&destination) {
                assert!(line.trim_end().ends_with("= 0"));
                renamed = true;
            } else if line.starts_with("fsync(") {
                syncs += 1;
                if renamed {
                    assert!(line.contains(&directory_fd) && line.trim_end().ends_with("= 0"));
                    indices.push(syncs);
                    break;
                }
            }
        }
    }
    assert_eq!(indices.len(), 1);
    let run = traced(&fault, Some(indices[0]));
    assert!(
        run.status.success(),
        "{}",
        String::from_utf8_lossy(&run.stderr)
    );
    let directory_fd = format!("<{}>", fault.display());
    assert_eq!(
        trace_lines(&fault)
            .iter()
            .flat_map(|text| text.lines())
            .filter(|l| {
                l.starts_with("fsync(")
                    && l.contains(&directory_fd)
                    && l.contains("EIO")
                    && l.contains("(INJECTED)")
            })
            .count(),
        1
    );
    assert!(fault.join("dcentrald.toml").is_file());
    // This observation happens after the writer process exited. A fresh
    // selector also sees the durable marker and must wait for another save.
    assert!(
        std::fs::symlink_metadata(fault.join(".dcentrald-bb-pool-save-pending")).is_ok(),
        "failed POST left a visible owner selection without a pending marker"
    );
    assert!(!control.join(".dcentrald-bb-pool-save-pending").exists());
    println!("B3_POOL_DIRSYNC_EIO syscall={} status=500 visible_intent=true pending_after_writer_exit=true notified=false", indices[0]);
    std::fs::remove_dir_all(base).unwrap();
}

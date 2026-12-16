// The enclosing test module supplies the real router, a non-energizing
// AppState and its ordinary JSON POST helper. Restart the test process for
// each readback. Only the storage paths and one final write fault are injected.

#[test]
fn fu105_pool_complete_and_independent_reload() {
    const TEST: &str = "rest::initial_idle_api_tests::b10_setup_journey_tests::fu105_pool_complete_and_independent_reload";
    let cwd = std::env::current_dir().unwrap();
    let control = cwd.join("b10-fu105-test-control");
    if !control.exists() {
        for case in ["quick", "guided", "upgraded", "late-save", "paused", "final-write-fault"] {
            let root = std::env::temp_dir().join(format!("b10-fu105-{}", Uuid::new_v4()));
            std::fs::create_dir(&root).unwrap();
            let stages: &[&str] = if case == "final-write-fault" {
                &["save", "inspect-pending", "retry", "readback"]
            } else {
                &["save", "readback"]
            };
            for stage in stages {
                std::fs::write(root.join("b10-fu105-test-control"), format!("{case}\n{stage}")).unwrap();
                let status = std::process::Command::new(std::env::current_exe().unwrap())
                    .current_dir(&root).args(["--exact", TEST, "--nocapture"]).status().unwrap();
                assert!(status.success(), "case {case}, stage {stage}");
            }
            std::fs::remove_dir_all(&root).unwrap();
        }
        return;
    }

    let control = std::fs::read_to_string(control).unwrap();
    let (case, stage) = control.split_once('\n').unwrap();
    let leak = |name: &str| -> &'static str {
        Box::leak(cwd.join(name).into_os_string().into_string().unwrap().into_boxed_str())
    };
    CONFIG_TEST_PATHS.set((leak("saved.toml"), leak("baked.toml"))).unwrap();
    late::B10_ONBOARDING_PATHS.set((leak("onboarding.json"), leak("commissioning.pending"))).unwrap();
    assert!(!std::path::Path::new("/usr/sbin/dcent-enable-ssh").exists());
    assert!(!std::path::Path::new("/data/dcent").exists(), "requires host sandbox");
    let enabled = case != "paused";
    let url = "stratum+tcp://fixture.invalid:3333";
    let worker = "fixture.worker";
    let pool = serde_json::json!({"url":url, "worker":worker});
    let complete = "/api/setup/complete?confirm_pool=true";
    let file = cwd.join("saved.toml");
    let read_config = || {
        let bytes = std::fs::read_to_string(&file).unwrap();
        toml::from_str::<toml::Table>(&bytes).unwrap()
    };
    let status_file = cwd.join("onboarding.json");

    tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async {
        let router = build_router().with_state(idle_state("am2-s19pro", "BM1398"));
        if stage == "save" {
            let mut config = format!("[mining]\nenabled = {enabled}\n");
            if case == "upgraded" {
                config.push_str(&format!("[pool]\nurl = \"{url}\"\nworker = \"{worker}\"\n"));
            }
            std::fs::write(&file, config).unwrap();
            // This fixture starts after the ordinary owner, mode, and safety
            // decisions. The upgraded row deliberately omits circuit fields.
            let state = serde_json::json!({
                "version":1, "created_at":"fixture", "updated_at":"fixture",
                "auth":{"password_opt_out":true},
                "steps":{"mode_configured":true,"safety_opt_out":true,
                    "pool_configured":case == "upgraded","circuit_configured":case == "guided"}
            });
            std::fs::write(&status_file, serde_json::to_vec(&state).unwrap()).unwrap();
            let original = std::fs::read(&file).unwrap();
            for invalid in [
                serde_json::json!({}),
                serde_json::json!({"url":"", "worker":worker}),
                serde_json::json!({"url":url, "worker":"   "}),
                serde_json::json!({"url":"https://fixture.invalid:3333", "worker":worker}),
            ] {
                let response = post(router.clone(), "/api/setup/step5-pool", invalid).await;
                assert_eq!(response.status(), StatusCode::BAD_REQUEST);
                assert_eq!(std::fs::read(&file).unwrap(), original);
                assert!(!late::onboarding_commissioning_pending());
            }
            if case == "late-save" {
                let response = post(router.clone(), "/api/setup/complete", serde_json::json!({})).await;
                assert_eq!(response.status(), StatusCode::OK);
                assert!(read_config().get("pool").is_none());
            }
            if case != "upgraded" {
                let response = post(router.clone(), "/api/setup/step5-pool", pool.clone()).await;
                assert_eq!(response.status(), StatusCode::OK);
                let first = std::fs::read(&file).unwrap();
                let retry = post(router.clone(), "/api/setup/step5-pool", pool.clone()).await;
                assert_eq!(retry.status(), StatusCode::OK);
                assert_eq!(std::fs::read(&file).unwrap(), first);
            }
            if case == "final-write-fault" {
                late::B10_FAIL_FINAL_STATE.store(true, std::sync::atomic::Ordering::SeqCst);
            }
        }
        if stage == "save" || stage == "retry" {
            let response = post(router.clone(), complete, serde_json::json!({})).await;
            let expect_failure = stage == "save" && case == "final-write-fault";
            assert_eq!(response.status(), if expect_failure { StatusCode::INTERNAL_SERVER_ERROR } else { StatusCode::OK });
        } else {
            let pending = stage == "inspect-pending";
            let response = router.oneshot(Request::builder().uri("/api/setup/status")
                .header("host","fixture.invalid").header("sec-fetch-site","same-origin")
                .body(Body::empty()).unwrap()).await.unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            let bytes = axum::body::to_bytes(response.into_body(), 128 * 1024).await.unwrap();
            let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(json["progress"]["complete"], !pending);
            assert_eq!(json["progress"]["pool"], true);
            assert_eq!(late::onboarding_commissioning_pending(), pending);
            assert_eq!(cwd.join("commissioning.pending").exists(), pending);
            let saved = read_config();
            assert_eq!(saved["mining"]["enabled"].as_bool(), Some(enabled));
            assert_eq!(saved["pool"]["worker"].as_str(), Some(worker));
            assert_eq!(saved["pool"]["url"].as_str(), Some(url));
        }
    });
}

mod peer_effect_observations {
    use super::*;
    include!("b10_peer_effects_tests.rs");
}

include!("b10_wizard_router_tests.rs");

// Included by the FU-105 router test module. The child serves one allowlisted
// browser request with a closed gate; no TCP listener or hardware is opened.
#[test]
fn fu105_pool_complete_and_independent_reload_chromium() {
    use std::io::Read;
    use std::process::{Command, Stdio};
    const TEST: &str = "rest::initial_idle_api_tests::b10_setup_journey_tests::fu105_pool_complete_and_independent_reload_chromium";
    let cwd = std::env::current_dir().unwrap();
    let binary = std::env::current_exe().unwrap();
    let marker = "b10-browser-router";
    if !cwd.join(marker).exists() {
        for scenario in ["enabled", "intentional-pause", "final-write-retry"] {
            let root = std::env::temp_dir().join(format!("b10-ui-{}", Uuid::new_v4()));
            std::fs::create_dir(&root).unwrap();
            std::fs::write(root.join(marker), scenario).unwrap();
            std::fs::write(
                root.join("saved.toml"),
                format!("[mining]\nenabled = {}\n", scenario != "intentional-pause"),
            )
            .unwrap();
            if scenario == "final-write-retry" {
                std::fs::write(root.join("fault-armed"), b"once").unwrap();
            }
            let state = serde_json::json!({
                "version":1,"created_at":"fixture","updated_at":"fixture",
                "auth":{"password_opt_out":true},"steps":{}
            });
            std::fs::write(root.join("onboarding.json"), state.to_string()).unwrap();
            let git = Command::new("git")
                .args(["rev-parse", "--show-toplevel"])
                .output()
                .unwrap();
            assert!(git.status.success());
            let checkout = std::path::PathBuf::from(String::from_utf8(git.stdout).unwrap().trim());
            let overlay = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .ancestors()
                .find(|p| p.ends_with("projects"))
                .unwrap()
                .parent()
                .unwrap();
            let status = Command::new("python3")
                .arg(checkout.join("tools/trackb/b10/contract/wizard-router.py"))
                .arg(&binary)
                .arg(overlay)
                .arg(&root)
                .status()
                .unwrap();
            assert!(status.success(), "wizard HTTP bridge failed");
            // This process has never served a request. Verify the durable state and
            // public status independently after Chromium acknowledges completion.
            let status = Command::new(&binary)
                .current_dir(&root)
                .args(["--exact", TEST, "--nocapture"])
                .stdin(Stdio::null())
                .status()
                .unwrap();
            assert!(status.success(), "fresh reader failed");
            let observed: serde_json::Value = serde_json::from_slice(
                &std::fs::read(root.join("browser-observation.json")).unwrap(),
            )
            .unwrap();
            let readback: serde_json::Value = serde_json::from_slice(
                &std::fs::read(root.join("readback-observation.json")).unwrap(),
            )
            .unwrap();
            let summary = serde_json::json!({"scenario":scenario,"run_id":root.file_name().unwrap().to_str().unwrap(),"browser":observed,"fresh_process":readback});
            let evidence = overlay.join("fixture-ui/observations");
            if evidence.is_dir() {
                let name = format!("{}.json", root.file_name().unwrap().to_str().unwrap());
                std::fs::write(evidence.join(name), summary.to_string()).unwrap();
            }
            eprintln!("B10_FU105_BROWSER {summary}");
            std::fs::remove_dir_all(root).unwrap();
        }
        return;
    }
    assert!(!std::path::Path::new("/usr/sbin/dcent-enable-ssh").exists());
    assert!(
        !std::path::Path::new("/data/dcent").exists(),
        "requires host sandbox"
    );
    let location = |name: &str| -> &'static str {
        Box::leak(
            cwd.join(name)
                .into_os_string()
                .into_string()
                .unwrap()
                .into_boxed_str(),
        )
    };
    CONFIG_TEST_PATHS
        .set((location("saved.toml"), location("baked.toml")))
        .unwrap();
    late::B10_ONBOARDING_PATHS
        .set((
            location("onboarding.json"),
            location("commissioning.pending"),
        ))
        .unwrap();
    let mut line = String::new();
    std::io::stdin().read_to_string(&mut line).unwrap();
    let independent_read = line.is_empty();
    let message = if independent_read {
        serde_json::json!({"method":"GET","url":"/api/setup/status","body":""})
    } else {
        serde_json::from_str(&line).unwrap()
    };
    let url = message["url"].as_str().unwrap();
    let method = message["method"].as_str().unwrap();
    assert!(matches!(
        (method, url),
        ("GET", "/api/setup/status")
            | ("POST", "/api/setup/skip-safety")
            | ("POST", "/api/setup/step4-mode")
            | ("POST", "/api/setup/step5-pool")
            | ("POST", "/api/setup/complete?confirm_pool=true")
    ));
    let scenario = std::fs::read_to_string(cwd.join(marker)).unwrap();
    let inject =
        url == "/api/setup/complete?confirm_pool=true" && cwd.join("fault-armed").is_file();
    if inject {
        std::fs::rename(cwd.join("fault-armed"), cwd.join("fault-fired")).unwrap();
        late::B10_FAIL_FINAL_STATE.store(true, std::sync::atomic::Ordering::SeqCst);
    }
    let expected_worker = format!("fixture.{}", cwd.file_name().unwrap().to_str().unwrap());
    let body = message["body"].as_str().unwrap();
    if url == "/api/setup/step5-pool" {
        let pool: serde_json::Value = serde_json::from_str(body).unwrap();
        assert_eq!(pool["url"], "stratum+tcp://fixture.invalid:3333");
        assert_eq!(pool["worker"].as_str(), Some(expected_worker.as_str()));
    }
    let request = Request::builder()
        .method(method)
        .uri(url)
        .header("host", "fixture.invalid")
        .header("sec-fetch-site", "same-origin")
        .header("content-type", "application/json")
        .body(Body::from(body.to_owned()))
        .unwrap();
    tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async {
        let state = idle_state("am2-s19pro", "BM1398");
        assert!(state.hardware_mutation_gate.try_acquire().is_err());
        let router = build_router().with_state(state);
        let response = router.oneshot(request).await.unwrap();
        let status = response.status();
        if inject {
            assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
        } else {
            assert_eq!(status, StatusCode::OK, "{method} {url}");
        }
        let bytes = axum::body::to_bytes(response.into_body(), 128 * 1024).await.unwrap();
        let result: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        if independent_read {
            assert_eq!(result["safety_opt_out"], true);
            assert_eq!(result["progress"]["mode"], true);
            assert_eq!(result["progress"]["complete"], true);
            assert_eq!(result["progress"]["pool"], true);
            assert!(!late::onboarding_commissioning_pending());
            assert!(!cwd.join("commissioning.pending").exists());
            let config: toml::Table = std::fs::read_to_string(cwd.join("saved.toml")).unwrap().parse().unwrap();
            assert_eq!(config["mode"]["active"].as_str(), Some("standard"));
            assert_eq!(config["pool"]["url"].as_str(), Some("stratum+tcp://fixture.invalid:3333"));
            assert_eq!(config["pool"]["worker"].as_str(), Some(expected_worker.as_str()));
            assert_eq!(config["pool"]["owner_selected"].as_bool(), Some(true));
            if scenario == "intentional-pause" {
                assert_eq!(config["mining"]["enabled"].as_bool(), Some(false));
            } else {
                assert_eq!(config["mining"]["enabled"].as_bool(), Some(true));
            }
            if scenario == "final-write-retry" {
                let interrupted: toml::Table = std::fs::read_to_string(cwd.join("interrupted.toml")).unwrap().parse().unwrap();
                assert_eq!(config, interrupted, "retry changed the already durable configuration");
            }
            let facts = serde_json::json!({"progress_complete":result["progress"]["complete"],
                "progress_pool":result["progress"]["pool"],"mode":"standard","safety_opt_out":result["safety_opt_out"],"synthetic_worker_matches_run_id":true,
                "owner_selected":true,"mining_enabled_on_disk":config["mining"]["enabled"].as_bool(),"hardware_gate":"closed",
                "commissioning_inhibited":false});
            std::fs::write(cwd.join("readback-observation.json"), facts.to_string()).unwrap();
        } else {
            if method == "GET" && cwd.join("fault-fired").is_file() {
                assert_eq!(result["progress"]["complete"], false);
                assert_eq!(result["progress"]["pool"], true);
                assert!(late::onboarding_commissioning_pending());
                assert!(cwd.join("commissioning.pending").is_file());
                std::fs::copy(cwd.join("saved.toml"), cwd.join("interrupted.toml")).unwrap();
            }
            let reply = serde_json::json!({"status":status.as_u16(),"body":std::str::from_utf8(&bytes).unwrap()});
            std::fs::write(cwd.join("router-reply.json"), reply.to_string()).unwrap();
        }
    });
}

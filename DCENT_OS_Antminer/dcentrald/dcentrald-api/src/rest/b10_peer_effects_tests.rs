// Exercise only the documented denials. Both dispatch queues and the real
// persistent-config destination are observable, with no attached equipment.
#[test]
fn denied_peer_leaves_config_and_dispatch_untouched() {
    const NAME: &str = concat!(
        "rest::initial_idle_api_tests::b10_setup_journey_tests::",
        "peer_effect_observations::denied_peer_leaves_config_and_dispatch_untouched"
    );
    let root = std::env::current_dir().unwrap();
    if !root.join("b10-peer-effects.control").exists() {
        let directory = std::env::temp_dir().join(format!("b10-peer-{}", Uuid::new_v4()));
        std::fs::create_dir(&directory).unwrap();
        std::fs::write(directory.join("b10-peer-effects.control"), []).unwrap();
        let result = std::process::Command::new(std::env::current_exe().unwrap())
            .current_dir(&directory).args(["--exact", NAME, "--nocapture"]).output().unwrap();
        std::fs::remove_dir_all(directory).unwrap();
        assert!(result.status.success(), "peer-denial child failed: {}", String::from_utf8_lossy(&result.stderr));
        assert!(String::from_utf8_lossy(&result.stdout).contains("B10-PEER-EFFECTS 16 denials"));
        println!("B10-PEER-EFFECTS 16 denials with unchanged config, curtailment, LED queue and tuner queue");
        return;
    }
    let saved = root.join("saved.toml");
    let baked = root.join("baked.toml");
    let input = b"[mining]\nenabled = false\n[pool]\nworker = 'fixture'\n";
    std::fs::write(&saved, input).unwrap();
    std::fs::write(&baked, input).unwrap();
    let owned = |path: &std::path::Path| -> &'static str {
        Box::leak(path.to_str().unwrap().to_owned().into_boxed_str())
    };
    CONFIG_TEST_PATHS.set((owned(&saved), owned(&baked))).unwrap();
    tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async {
        for (observer, writes, peer, cause) in [
            (false, false, "192.0.2.1:1", "LAN writes disabled"),
            (false, true, "192.0.2.1:1", "session"),
            (false, false, "127.0.0.1:1", "session"),
            (true, true, "127.0.0.1:1", "observer-only"),
        ] {
            let mut state = idle_state("am1-s9", "BM1387");
            let (led, mut lights) = tokio::sync::mpsc::channel(2);
            let (tuner, mut clocks) = tokio::sync::mpsc::channel(2);
            let only = Arc::get_mut(&mut state).unwrap();
            only.config.observer_only = observer;
            only.config.cgminer_lan_writes = writes;
            only.led_tx = Some(led);
            only.autotuner_command_tx = Some(tuner);
            let before = state.curtailment.lock().await.state();
            let peer = peer.parse().unwrap();
            for (command, parameter) in [("powertargetset", "no-session,power=450"),
                ("ledset", "no-session,blue,1"), ("curtail", "no-session,sleep"),
                ("frequencyset", "no-session,0,400")] {
                let reply = crate::cgminer::handle_command_from_peer(
                    &state, &crate::cgminer::CgMinerCommand {
                        command: command.into(), parameter: Some(parameter.into()),
                    }, peer,
                ).await;
                assert_eq!(reply["STATUS"][0]["STATUS"], "E");
                let msg = reply["STATUS"][0]["Msg"].as_str().unwrap();
                assert!(msg.to_lowercase().contains(&cause.to_lowercase()), "{msg}");
                assert_eq!(std::fs::read(&saved).unwrap(), input);
                assert_eq!(std::fs::read(&baked).unwrap(), input);
                assert_eq!(state.curtailment.lock().await.state(), before);
                use tokio::sync::mpsc::error::TryRecvError::Empty;
                assert!(matches!(lights.try_recv(), Err(Empty)));
                assert!(matches!(clocks.try_recv(), Err(Empty)));
            }
        }
    });
    println!("B10-PEER-EFFECTS 16 denials");
}

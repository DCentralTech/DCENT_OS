//! Exercise existing denials at the peer entry used by the TCP listener.
//! Peers are SocketAddr values. No machine is contacted.
use dcentrald_api::cgminer::{handle_command_from_peer, CgMinerCommand};
use dcentrald_api::{
    build_minimal_app_state, ApiConfig, MinimalAppStateInputs, NetworkBlockConfig,
};
use dcentrald_api_types::OperatingMode;

#[tokio::test]
async fn production_dispatch_denials() {
    for (observer, lan_writes, peer, command, reason) in [
        (false, false, "192.0.2.1:1", "curtail", "LAN writes disabled"),
        (false, false, "127.0.0.1:1", "curtail", "session"),
        (false, true, "192.0.2.1:1", "curtail", "session"),
        (true, true, "127.0.0.1:1", "curtail", "observer-only"),
        (true, true, "127.0.0.1:1", "logon", "observer-only"),
    ] {
        let app = build_minimal_app_state(MinimalAppStateInputs {
            api_config: ApiConfig {
                observer_only: observer, cgminer_lan_writes: lan_writes, ..Default::default()
            },
            pool_url: String::new(),
            pool_protocol: "sv1".into(),
            mode: OperatingMode::Standard,
            firmware_version: "b10-fixture".into(),
            fan_pwm: 10,
            network_block: NetworkBlockConfig::default(),
            profile_path: "unused".into(),
            control_board_label: "fixture".into(),
            chip_type_label: "fixture".into(),
            external_state_rx: None,
        });
        let peer = peer.parse().unwrap();
        let before = app.curtailment.lock().await.state();
        let read = CgMinerCommand { command: "version".into(), parameter: None };
        let reply = handle_command_from_peer(&app, &read, peer).await;
        assert_eq!(reply["STATUS"][0]["STATUS"], "S");
        assert!(reply["VERSION"].is_array());
        let denied = CgMinerCommand {
            command: command.into(), parameter: Some("no-session,sleep".into()),
        };
        let reply = handle_command_from_peer(&app, &denied, peer).await;
        assert_eq!(reply["STATUS"][0]["STATUS"], "E");
        assert!(reply["STATUS"][0]["Msg"].as_str().unwrap().to_lowercase()
                    .contains(&reason.to_lowercase()), "{reply}");
        assert!(reply.get("CURTAIL").is_none());
        assert_eq!(app.curtailment.lock().await.state(), before);
        assert!(!dcentrald_api::cgminer_luxos::global_session_manager().status().0);
    }
}

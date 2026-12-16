// Compiled inside the real installed-image authority tests.
#[tokio::test]
async fn b2_hhb56_observes_normal_authority_before_any_worker_io() {
    let board = BoardDesc::am2_s19xp_hydro();
    let policy = dcentrald_common::runtime_policy::BoardRuntimePolicy::for_board(&board).unwrap();
    assert!(!policy.daemon_hardware && !board.release_channel.is_publishable());
    let error = load(&board, false).await.unwrap_err();
    assert!(error.contains("no implemented work engine"), "{error}");
    eprintln!("{} normal admission: {error}", board.board_target);
    let crossed = admit_board_desc_runtime_dispatch(Some(&board), RuntimeDispatchKind::Bm1396Native,
        true, Some(AsicProtocolIdentity::Bm1396));
    assert!(crossed.is_err(), "Hydro must never borrow the air BM1396 route");
}

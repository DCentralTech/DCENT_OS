//! An unidentified T9+ carrier must never gain the classic S9 owner.
use super::*;

#[tokio::test]
async fn unclassified_carrier_refuses_image_authority_before_dispatch() {
    let board = dcentrald_common::BoardDesc::lookup("am1-t9plus").unwrap();
    let err = runtime_image_admission::load(board, false).await.unwrap_err();
    assert_eq!(err, "am1-t9plus has no implemented work engine");
    let helper = |active| admit_board_desc_runtime_dispatch(
        Some(board), RuntimeDispatchKind::StandardDaemon, active,
        Some(dcentrald_common::AsicProtocolIdentity::Bm1387),
    );
    assert!(matches!(helper(false), Ok(DeclaredRuntimeDispatchAdmission::MiningInactive)));
    assert!(helper(true).unwrap_err().contains("is management-only"));
}

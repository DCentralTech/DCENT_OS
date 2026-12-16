// SPDX-License-Identifier: GPL-3.0-only
#[path = "../src/b6_signed_profile.rs"]
mod b6_signed_profile;
use b6_signed_profile::B6Profile;

#[test]
fn same_member_requires_the_exact_hydro_product_and_selector() {
    let mut profile = B6Profile {
        stock_sha256: "ad8a695385bdd29a81975b5f8cefcc5a196546b9f825b7e5c5d5b92e937de53a".into(),
        member_sha256: "e604ab785fa68964a35011ea73cfbeb8e25daf83d7008899ac936ed1e0b20b8d".into(),
        release: "20261111".into(), selector: "H6HB70701".into(), controller: "Zynq".into(),
        medium: "liquid".into(), engine: "zynq-fifo".into(), route: "sd-trial".into(),
    };
    assert!(profile.matches_stock("am2-s21plus-hydro"));
    assert!(!profile.matches_stock("am2-s21plus-hydro-hv"));
    profile.selector = "H6HB70704".into();
    assert!(profile.matches_stock("am2-s21plus-hydro-hv"));
    assert!(!profile.matches_stock("am2-s21plus-hydro"));
    profile.route = "persistent".into();
    assert!(!profile.matches_stock("am2-s21plus-hydro-hv"));
}

#[test]
fn exact_board_membership_excludes_aliases_and_unrelated_families() {
    assert!(b6_signed_profile::known_board("am2-s21plus-hydro-hv"));
    assert!(!b6_signed_profile::known_board("am2-s21plus-hydro-HV"));
    assert!(!b6_signed_profile::known_board("am1-s9"));
}

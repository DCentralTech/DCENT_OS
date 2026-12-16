use dcentrald_silicon_profiles::operating_points::{
    PointConfidence, ALL_MODELS, S19J_PRO, S19J_PRO_A, S19J_PRO_PLUS, S19K_PRO, S19_PRO, S21, S9,
};

#[test]
fn no_measured_point_sourced_from_vendor() {
    for (model, watts) in [
        (S19J_PRO, 1714),
        (S19J_PRO_PLUS, 1450),
        (S19J_PRO_A, 1850),
        (S19K_PRO, 3570),
        (S9, 1320),
        (S19_PRO, 3250),
        (S21, 3500),
    ] {
        let point = model
            .points
            .iter()
            .find(|p| p.watts_per_unit == Some(watts))
            .unwrap();
        assert_eq!(
            serde_json::to_value(point.confidence).unwrap(),
            "vendor_observed",
            "{} at {watts} W",
            model.model
        );
        assert!(!point.confidence.is_measured());
        assert!(point.confidence.rank() < PointConfidence::Measured.rank());
        assert!(point.has_power_data() && point.computed_j_per_th().is_some());
        assert!(!point.source.is_empty());
    }
    for model in ALL_MODELS {
        for point in model.points {
            if point.has_power_data()
                && (point.source.contains("POWER_PROFILES_CATALOG")
                    || point.source.starts_with("LuxOS")
                    || point.label.to_ascii_lowercase().contains("nameplate"))
            {
                assert_eq!(
                    serde_json::to_value(point.confidence).unwrap(),
                    "vendor_observed",
                    "{} / {}",
                    model.model,
                    point.label
                );
            }
        }
    }
    let unmetered = S9
        .points
        .iter()
        .find(|p| p.watts_per_unit == Some(880))
        .unwrap();
    assert_eq!(unmetered.confidence, PointConfidence::Inferred);
    let live = S9
        .points
        .iter()
        .find(|p| p.source.contains("no wall-watt meter"))
        .unwrap();
    assert!(live.confidence.is_measured());
    assert!(live.watts_per_unit.is_none() && !live.has_power_data());
}

#[test]
fn vendor_profile_labels_describe_points_without_promising_performance() {
    for (model, watts, label, source) in [
        (S19J_PRO, 1714, "Vendor profile step -9", "LuxOS"),
        (
            S19J_PRO_PLUS,
            1450,
            "Catalog low end (1450 W / 65 TH/s)",
            "§2.5",
        ),
        (
            S19J_PRO_A,
            1850,
            "Catalog air profile (1850 W / 76 TH/s)",
            "§2.4",
        ),
    ] {
        let point = model
            .points
            .iter()
            .find(|p| p.watts_per_unit == Some(watts))
            .expect("catalog row identified by model and watts");
        assert_eq!(point.label, label);
        assert!(point.source.contains(source));
    }
}

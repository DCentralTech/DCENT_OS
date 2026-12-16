//! Software decision revocation against the actual evaluator creator.
//! The source below is the existing explicit policy fixture, not a miner.
use super::*;
use dcentrald_common::hydro_cooling_feedback::CoolingSourceRevoker;
use std::sync::{Arc, Mutex};

fn proof_valid(binding: &S19HydroFlowBinding, proof: &S19HydroFlowObservation, now: u64) -> bool {
    binding.validates(
        proof,
        now,
        f32::from(proof.water[0].temp_c),
        f32::from(proof.water[1].temp_c),
        (proof.water[0].tick, proof.water[1].tick),
    )
}

#[test]
fn actual_owner_can_evaluate_again_after_publication_revokes_old_decisions() {
    let mut owner = healthy_owner("am2-s19-hydro");
    let revoker = owner.bind_live_source();
    assert_eq!(owner.tick(10), HydroOwnerAction::Hold);
    assert!(owner.permits_work(10));
    let binding = owner.supervisor_flow_binding().unwrap();
    let proof = owner.supervisor_flow_observation(10).unwrap();
    assert!(proof_valid(&binding, &proof, 10));
    let snapshot = owner.snapshot_for_report(10);
    assert_eq!(snapshot.permit, HydroPermitSummary::Granted);
    assert_eq!(snapshot.hydro_inlet_c, Some(30.0));
    assert_eq!(snapshot.hydro_outlet_c, Some(34.0));
    assert_eq!(snapshot.delta_c, Some(4.0));
    assert!(revoker.revoke());
    // Check the already-copied proof BEFORE any later owner decision. A
    // side effect of permits_work must not be responsible for this refusal.
    assert!(!proof_valid(&binding, &proof, 10));
    let snapshot = owner.snapshot_for_report(10);
    assert_eq!(snapshot.permit, HydroPermitSummary::default());
    assert_eq!(snapshot.gate_state, HydroGateSummary::Armed);
    assert_eq!(snapshot.hydro_inlet_c, None);
    assert_eq!(snapshot.hydro_outlet_c, None);
    assert_eq!(snapshot.delta_c, None);
    assert_eq!(owner.snapshot().hydro_inlet_c, Some(30.0));
    assert!(!owner.mining().permits_work(10));
    assert!(owner.supervisor_flow_observation(10).is_none());
    assert_eq!(owner.tick(11), HydroOwnerAction::Hold);
    assert_eq!(owner.snapshot_for_report(11).hydro_inlet_c, Some(31.0));
    assert!(owner.mining().permits_work(11));
    let next = owner.supervisor_flow_observation(11).unwrap();
    assert!(proof_valid(&binding, &next, 11));
    assert!(!proof_valid(&binding, &proof, 11));
}

struct RevokeDuringAcquire {
    inner: SimSource,
    revoke_once: Arc<Mutex<Option<CoolingSourceRevoker>>>,
}
impl HydroSensorSource for RevokeDuringAcquire {
    fn acquire(&mut self, tick: u64) -> HydroSensorReadings {
        let readings = self.inner.acquire(tick);
        if let Some(revoker) = self.revoke_once.lock().unwrap().take() {
            assert!(revoker.revoke());
        }
        readings
    }
    fn declares(&self) -> &'static HydroSensorCensus {
        self.inner.declares()
    }
}

#[test]
fn revoke_during_acquire_cannot_bless_returned_scalars_with_a_new_revision() {
    let revoke_once = Arc::new(Mutex::new(None));
    let source = RevokeDuringAcquire {
        inner: SimSource::healthy("am2-s19-hydro"),
        revoke_once: revoke_once.clone(),
    };
    let mut owner = owner_with(Box::new(source), "am2-s19-hydro");
    *revoke_once.lock().unwrap() = Some(owner.bind_live_source());
    assert_eq!(owner.tick(10), HydroOwnerAction::Hold);
    assert!(
        owner.snapshot().hydro_inlet_c.is_some(),
        "readings were returned"
    );
    assert_eq!(owner.snapshot().permit, HydroPermitSummary::default());
    let reported = owner.snapshot_for_report(10);
    assert_eq!(reported.hydro_inlet_c, None);
    assert_eq!(reported.hydro_outlet_c, None);
    assert_eq!(reported.delta_c, None);
    assert!(!owner.mining().permits_work(10));
    assert!(owner.supervisor_flow_observation(10).is_none());
    assert_eq!(owner.tick(11), HydroOwnerAction::Hold);
    assert!(owner.mining().permits_work(11));
    assert!(owner.supervisor_flow_observation(11).is_some());
}

#[test]
fn borrowed_mining_view_and_copied_flow_proof_consume_the_same_live_revision() {
    let mut owner = healthy_owner("am2-s19-hydro");
    let revoker = owner.bind_live_source();
    owner.tick(1);
    let binding = owner.supervisor_flow_binding().unwrap();
    let proof = owner.supervisor_flow_observation(1).unwrap();
    let borrowed = owner.mining();
    assert!(borrowed.permits_work(1));
    assert!(revoker.revoke());
    assert!(!proof_valid(&binding, &proof, 1));
    assert!(!borrowed.permits_work(1));
}

#[test]
fn bound_original_sample_deadline_expires_without_another_policy_tick() {
    let mut owner = healthy_owner("am2-s19-hydro");
    let _revoker = owner.bind_live_source();
    let age = owner.config.water_permit_bounds().freshness.max_age_ticks;
    assert!(age > 0);
    owner.tick(10);
    let binding = owner.supervisor_flow_binding().unwrap();
    let proof = owner.supervisor_flow_observation(10).unwrap();
    let deadline = 10 + age;
    assert!(proof_valid(&binding, &proof, deadline - 1));
    assert!(owner.mining().permits_work(deadline - 1));
    assert!(!proof_valid(&binding, &proof, deadline));
    assert!(!owner.mining().permits_work(deadline));
    assert_eq!(owner.last_evaluation_at, Some(10));

    for revoke_before_expiry in [false, true] {
        let target = "am2-s19-hydro";
        let mut source = SimSource::healthy(target);
        source.outlet_c = Some(32);
        let source = CadencedSource {
            inner: source,
            period_s: 12,
        };
        let mut owner = owner_with(Box::new(source), target);
        let revoker = owner.bind_live_source();

        assert_eq!(owner.tick(5), HydroOwnerAction::Hold);
        assert_eq!(owner.water_observation_ticks(), Some((0, 0)));
        assert!(owner.mining().permits_work(9));
        // The floored live lease closes dispatch at its exclusive end.
        // The retained monitor still accepts integer sample age 10.
        assert!(!owner.mining().permits_work(10));
        assert_eq!(owner.monitor.state(), CutoffState::Armed);
        if revoke_before_expiry {
            assert!(revoker.revoke());
        }

        let reported = owner.snapshot_for_report(11);
        assert_eq!(reported.permit, HydroPermitSummary::default());
        assert_eq!(reported.gate_state, HydroGateSummary::Armed);
        assert_eq!(owner.monitor.state(), CutoffState::Armed);
        assert!(!owner.mining().permits_work(11));
        let reported = owner.snapshot_for_report(11);
        assert_eq!(reported.gate_state, HydroGateSummary::Latched { cause: CutoffCause::MonitorLost.into() });
        assert_eq!(reported.permit, HydroPermitSummary::Refused { reason: HydroPermitRefusalLabel::CutoffLatched });
        assert_eq!(
            owner.tick(12),
            HydroOwnerAction::CutHashPower { cause: CutoffCause::MonitorLost },
            "a genuinely stale observation seen at the work gate must survive source recovery",
        );
        assert_eq!(owner.water_observation_ticks(), Some((12, 12)));
        assert!(!owner.mining().permits_work(12));

        let reset = dcentrald_common::hydro_cooling_feedback::operator_reset_token_for_operator_surface();
        owner.operator_reset(reset, 13);
        let reported = owner.snapshot_for_report(13);
        assert_eq!(reported.permit, HydroPermitSummary::default());
        assert_eq!(reported.gate_state, HydroGateSummary::Armed);
        assert_eq!(reported.hydro_inlet_c, None);
        assert_eq!(reported.hydro_outlet_c, None);
        assert_eq!(reported.delta_c, None);
        assert!(!owner.mining().permits_work(13));
        assert_eq!(owner.tick(13), HydroOwnerAction::Hold);
        assert_eq!(owner.snapshot_for_report(13).permit, HydroPermitSummary::Granted);
        assert!(owner.mining().permits_work(13));
    }
}

#[test]
fn foreign_revoker_cannot_revoke_another_evaluator_and_copies_do_not_keep_owner_alive() {
    let mut first = healthy_owner("am2-s19-hydro");
    let mut other = healthy_owner("am2-s19-hydro");
    let first_revoker = first.bind_live_source();
    let other_revoker = other.bind_live_source();
    first.tick(0);
    let binding = first.supervisor_flow_binding().unwrap();
    let proof = first.supervisor_flow_observation(0).unwrap();
    assert!(other_revoker.revoke());
    assert!(proof_valid(&binding, &proof, 0));
    assert!(first.mining().permits_work(0));
    drop(first);
    assert!(!first_revoker.is_live());
    assert!(!first_revoker.revoke());
    assert!(!proof_valid(&binding, &proof, 0));
}

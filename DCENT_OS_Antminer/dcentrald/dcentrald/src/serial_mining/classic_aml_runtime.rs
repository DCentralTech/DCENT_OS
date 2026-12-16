//! Classic BHB42601/21/41 runtime. Power, identity, parser and UART owners
//! remain independent of AM2 and of the A/Plus NoPic runtime.
use super::classic_aml_work::{Ledger, PreparedWork};
use super::*;
use crate::runtime::safety_watchdog::{
    ClassicAmlActorSlot, ClassicAmlActors, ClassicAmlWatchdogRouteScope,
    ClassicAmlWatchdogShutdownManifest,
};
use crate::runtime::watchdog_feed_gate::WatchdogFeedStopSignal;
use dcentrald_hal::platform::amlogic::classic_pic::{ClassicAmlPowerOwner, ClassicHealth};
use dcentrald_stratum::types::{JobTemplate, StratumState, StratumStatus, ValidShare};
use std::collections::{BTreeMap, VecDeque};
use std::future::Future;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{OnceLock, Weak};
#[path = "classic_aml_proof.rs"]
mod proof;
#[cfg(test)]
#[path = "../../tests/sim_support/share_oracle.rs"]
mod independent_pool;

const TARGET: &str = "am3-s19jpro-aml";
const UARTS: [&str; 3] = ["/dev/ttyS3", "/dev/ttyS2", "/dev/ttyS1"];
const POLICY: IndustrialSerialPllPolicy = IndustrialSerialPllPolicy::S19jProClassicAmlBm1362Native;
const HEALTH_MAX_AGE: Duration = Duration::from_secs(5);
const CLASSIC_HEALTH_MAX_CONSECUTIVE_TRANSIENT_MISSES: u32 = 3;
const CLASSIC_HEALTH_TRANSIENT_WINDOW: Duration = Duration::from_secs(15);
const NONCES_PER_UART_TURN: usize = 32;
const RECEIVE_PAUSE: Duration = Duration::from_millis(2);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ClassicHealthVerdict {
    Healthy,
    TransientMiss { consecutive: u32 },
    HardCut { reason: &'static str },
}

/// Bounded consecutive-failure tracker for Classic-AML health supervision.
/// Verified overtemperature, missing/non-finite temperatures, fan-loss, or
/// hardware quarantine/fence faults trigger an immediate first-strike hard cut.
/// Only transient I2C/sensor misses tolerate up to
/// `CLASSIC_HEALTH_MAX_CONSECUTIVE_TRANSIENT_MISSES` consecutive misses over a
/// bounded monotonic window before tearing down the runtime.
#[derive(Debug, Default, Clone)]
struct ClassicHealthResilience {
    consecutive_transient_misses: u32,
    window_started: Option<Instant>,
}

impl ClassicHealthResilience {
    fn is_immediate_hard_cut_error(error: &anyhow::Error) -> bool {
        let lower = format!("{error:#}").to_ascii_lowercase();
        [
            "fan",
            "tach",
            "overtemp",
            "cutoff",
            "thermal",
            "quarantin",
            "fenc",
            "safe-off",
            "safe_off",
            "cancel",
            "closed",
            "poison",
        ]
        .iter()
        .any(|needle| lower.contains(needle))
    }

    fn evaluate(
        &mut self,
        result: &Result<ClassicHealth>,
        cutoff: f64,
        now: Instant,
    ) -> ClassicHealthVerdict {
        match result {
            Ok(health) => {
                if health.temperatures.is_empty()
                    || health.temperatures.iter().any(|t| !t.celsius.is_finite())
                {
                    return ClassicHealthVerdict::HardCut {
                        reason: "classic health sample missing finite temperatures",
                    };
                }
                if health.temperatures.iter().any(|t| t.celsius >= cutoff) {
                    return ClassicHealthVerdict::HardCut {
                        reason: "classic verified overtemperature exceeded cutoff",
                    };
                }
                self.consecutive_transient_misses = 0;
                self.window_started = None;
                ClassicHealthVerdict::Healthy
            }
            Err(error) => {
                if Self::is_immediate_hard_cut_error(error) {
                    return ClassicHealthVerdict::HardCut {
                        reason: "classic verified fan, thermal, or hardware safety fault",
                    };
                }
                match self.window_started {
                    Some(start)
                        if now.saturating_duration_since(start)
                            <= CLASSIC_HEALTH_TRANSIENT_WINDOW =>
                    {
                        self.consecutive_transient_misses =
                            self.consecutive_transient_misses.saturating_add(1);
                    }
                    _ => {
                        self.window_started = Some(now);
                        self.consecutive_transient_misses = 1;
                    }
                }
                if self.consecutive_transient_misses
                    >= CLASSIC_HEALTH_MAX_CONSECUTIVE_TRANSIENT_MISSES
                {
                    ClassicHealthVerdict::HardCut {
                        reason: "classic health monitor exceeded bounded consecutive transient misses",
                    }
                } else {
                    ClassicHealthVerdict::TransientMiss {
                        consecutive: self.consecutive_transient_misses,
                    }
                }
            }
        }
    }
}

fn validate_config(
    config: &DcentraldConfig,
    target: &str,
    identity: dcentrald_common::AsicProtocolIdentity,
    frequency: u16,
) -> Result<()> {
    anyhow::ensure!(
        target == TARGET && identity == dcentrald_common::AsicProtocolIdentity::Bm1362,
        "classic runtime requires its exact controller/BM1362 dispatch"
    );
    anyhow::ensure!(
        !config.mining.passthrough && config.mining.enabled,
        "classic runtime requires enabled cold native mining"
    );
    let (chip, count) = resolve_native_serial_identity_and_geometry(
        config.mining.model.as_deref(),
        config.mining.serial_chip_count,
    )?;
    anyhow::ensure!(
        chip == 0x1362 && count == 126 && POLICY.admits_target(frequency),
        "classic native runtime requires complete126-chip geometry and400..500MHz exact steps"
    );
    anyhow::ensure!(
        (13000..=13800).contains(&config.mining.voltage_mv),
        "classic native runtime requires13.0..13.8V"
    );
    anyhow::ensure!(
        config.thermal.fan_max_pwm >= 30 && config.thermal.fan_min_pwm <= 30,
        "classic native runtime requires fixed quiet PWM30"
    );
    anyhow::ensure!(
        config.watchdog.enabled && config.watchdog.timeout_s >= 40,
        "classic native runtime requires hardware watchdog timeout>=40s"
    );
    anyhow::ensure!(
        !config.hash_on_disconnect.enabled,
        "classic native work requires terminal cutoff on upstream disconnect"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::fd::{AsRawFd, FromRawFd};
    include!("classic_aml_pool_tests.rs");

    #[test]
    fn shipped_classic_image_is_idle_and_can_enter_its_exact_native_profile() {
        let image = include_str!("../../../../br2_external_dcentos/board/amlogic/am3-s19jpro-aml/rootfs-overlay/etc/dcentrald.toml");
        let mut config: DcentraldConfig = toml::from_str(image).unwrap();
        config.validate().unwrap();
        assert!(
            config.mining.enabled,
            "A7 ships with mining.enabled = true while blank pool.url keeps the classic image idle"
        );
        assert!(config.pool.url.is_empty());
        assert_eq!(config.mining.frequency_mhz, 400);
        assert_eq!(config.mining.serial_chip_count, Some(126));
        assert_eq!(config.thermal.dangerous_temp_c, 80);
        assert_eq!(config.watchdog.timeout_s, 40);
        assert!(
            !config.autotuner.enabled,
            "D19 ships the classic image with autotuning off"
        );
        config.mining.enabled = true;
        config.pool.url = "stratum+tcp://127.0.0.1:3333".into();
        config.pool.worker = "local-config-fixture.classic".into();
        validate_config(
            &config,
            TARGET,
            dcentrald_common::AsicProtocolIdentity::Bm1362,
            config.mining.frequency_mhz,
        )
        .unwrap();
    }

    fn canonical_work() -> dcentrald_stratum::work::MiningWork {
        let merkle = [
            0x3b, 0xa3, 0xed, 0xfd, 0x7a, 0x7b, 0x12, 0xb2, 0x7a, 0xc7, 0x2c, 0x3e, 0x67, 0x76,
            0x8f, 0x61, 0x7f, 0xc8, 0x1b, 0xc3, 0x88, 0x8a, 0x51, 0x32, 0x3a, 0x9f, 0xb8, 0xaa,
            0x4b, 0x1e, 0x5e, 0x4a,
        ];
        dcentrald_stratum::work::MiningWork {
            work_generation: dcentrald_stratum::WorkGeneration { session: 1, job: 1 },
            pool_target_difficulty: 1.0,
            midstates: vec![],
            merkle4: merkle[28..].try_into().unwrap(),
            ntime: 1231006505,
            nbits: 0x1d00ffff,
            job_id: "classic-genesis".into(),
            extranonce2: "00000000".into(),
            version: 1,
            version_mask: 0,
            share_target: dcentrald_stratum::work::difficulty_to_target(1.0),
            merkle_root: merkle,
            prev_block_hash: [0; 32],
        }
    }

    #[tokio::test]
    async fn completed_uart_publication_retains_metadata_when_waiter_is_cancelled() {
        use std::io::Read;
        let (uarts, terminal, mut master, _slave) = retained_pty();
        uarts.initialize_work(&[0]).unwrap();
        let prepared = uarts
            .work(|owned| {
                let work = canonical_work();
                owned.activate(work.work_generation)?;
                owned.ledger.prepare(0, work)
            })
            .unwrap();
        let frame = prepared.frame().to_vec();
        let mut expected = vec![0x55, 0xaa];
        expected.extend_from_slice(&frame);
        expected.extend_from_slice(&dcentrald_asic::protocol::crc16(&frame).to_be_bytes());
        let (started, seen) = tokio::sync::oneshot::channel();
        let (release, wait) = std::sync::mpsc::channel();
        let pending = uarts.clone();
        let task = tokio::spawn(async move {
            pending
                .blocking(move |owned| {
                    let backend = owned.backend(0)?;
                    backend.commit("local classic publication", || {
                        backend
                            .backend
                            .send_work(&frame)
                            .map_err(anyhow::Error::from)
                    })?;
                    started.send(()).unwrap();
                    wait.recv().unwrap();
                    owned.work(|work| work.ledger.commit(prepared))
                })
                .await
        });
        seen.await.unwrap();
        let mut actual = vec![0; expected.len()];
        master.read_exact(&mut actual).unwrap();
        assert_eq!(actual, expected);
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        terminal.revoke();
        release.send(()).unwrap();
        uarts
            .close_until(Instant::now() + Duration::from_secs(1))
            .await
            .unwrap();
        let mut body = [0u8; 9];
        body[..4].copy_from_slice(&2083236893u32.to_le_bytes());
        body[8] = (0..32)
            .map(|c| c | 0x80)
            .find(|&flag| {
                body[8] = flag;
                dcentrald_asic::protocol::crc5(&body) == 0
            })
            .unwrap();
        uarts
            .work(|work| {
                work.qualify(0, &body, "worker.classic")?;
                assert_eq!(work.outbox.len(), 1);
                assert_eq!(work.outbox[0].nonce, "7c2bac1d");
                Ok(())
            })
            .unwrap();
    }

    #[tokio::test]
    async fn consumed_nonce_is_qualified_inside_worker_even_when_async_waiter_is_cancelled() {
        use std::io::Write;
        let (uarts, terminal, mut master, _slave) = retained_pty();
        uarts.initialize_work(&[0]).unwrap();
        uarts
            .work(|owned| {
                let work = canonical_work();
                owned.activate(work.work_generation)?;
                let prepared = owned.ledger.prepare(0, work)?;
                owned.ledger.commit(prepared)
            })
            .unwrap();
        let backend = uarts.backend(0).unwrap();
        backend.backend.set_response_len(9);
        backend.backend.set_vtime(0).unwrap();
        let mut body = [0u8; 9];
        body[..4].copy_from_slice(&2083236893u32.to_le_bytes());
        body[8] = (0..32)
            .map(|c| c | 0x80)
            .find(|&flag| {
                body[8] = flag;
                dcentrald_asic::protocol::crc5(&body) == 0
            })
            .unwrap();
        master.write_all(&[0xaa, 0x55]).unwrap();
        master.write_all(&body).unwrap();
        let (started, seen) = tokio::sync::oneshot::channel();
        let (release, wait) = std::sync::mpsc::channel();
        let pending = uarts.clone();
        let task = tokio::spawn(async move {
            pending
                .blocking(move |owned| {
                    let deadline = Instant::now() + Duration::from_secs(1);
                    let backend = owned.backend(0)?;
                    let body = loop {
                        if let Some(body) = backend.read_nonce_response()? {
                            break body;
                        }
                        anyhow::ensure!(Instant::now() < deadline, "local PTY response missing");
                    };
                    started.send(()).unwrap();
                    wait.recv().unwrap();
                    owned.work(|work| work.qualify(0, &body, "worker.classic"))
                })
                .await
        });
        seen.await.unwrap();
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        terminal.revoke();
        release.send(()).unwrap();
        uarts
            .close_until(Instant::now() + Duration::from_secs(1))
            .await
            .unwrap();
        let (output, mut receiver) = tokio::sync::mpsc::channel(1);
        uarts
            .work(|work| {
                assert_eq!(work.outbox.len(), 1);
                assert_eq!(work.outbox[0].nonce, "7c2bac1d");
                let mut occupied = work.outbox[0].clone();
                occupied.job_id = "occupied".into();
                output.try_send(occupied).unwrap();
                assert!(!work.flush(&output)?);
                assert_eq!(work.outbox.len(), 1);
                Ok(())
            })
            .unwrap();
        assert_eq!(receiver.try_recv().unwrap().job_id, "occupied");
        uarts
            .work(|work| {
                assert!(work.flush(&output)?);
                assert!(work.outbox.is_empty());
                Ok(())
            })
            .unwrap();
        let qualified = receiver.try_recv().unwrap();
        assert_eq!(qualified.job_id, "classic-genesis");
        assert_eq!(qualified.nonce, "7c2bac1d");
        drop(receiver);
        uarts
            .work(|work| {
                work.outbox.push_back(qualified);
                assert!(work.flush(&output).is_err());
                assert_eq!(work.outbox.len(), 1);
                work.invalidate();
                assert_eq!(work.retired, 1);
                assert!(work.outbox.is_empty());
                Ok(())
            })
            .unwrap();
    }

    fn buffered_classic_pool_share() -> (WorkState, [u8; 9]) {
        let mut work = canonical_work();
        work.job_id = independent_pool::JOB_ID.into();
        work.extranonce2 = "00".into();
        let mut work_state = WorkState::new(&[0]).unwrap();
        work_state.activate(work.work_generation).unwrap();
        let prepared = work_state.ledger.prepare(0, work).unwrap();
        work_state.ledger.commit(prepared).unwrap();
        let body = [0x1d, 0xac, 0x2b, 0x7c, 0, 0, 0, 0, 0x90];
        work_state.qualify(0, &body, "worker.classic").unwrap();
        assert_eq!(
            work_state.outbox.len(),
            1,
            "exact published genesis nonce qualified"
        );
        (work_state, body)
    }

    #[test]
    fn classic_outbox_nonclean_notify_preserves_qualified_share_under_backpressure() {
        use dcentrald_stratum::v1::messages::submit_request;
        use dcentrald_stratum::WorkGeneration;

        let (mut work, frame) = buffered_classic_pool_share();
        let (output, mut received) = tokio::sync::mpsc::channel(1);
        let mut occupied = work.outbox.front().unwrap().clone();
        occupied.job_id = "channel-occupancy-marker".into();
        output.try_send(occupied).unwrap();
        assert!(!work.flush(&output).unwrap());

        work.activate_notify(WorkGeneration { session: 1, job: 2 }, false)
            .unwrap();
        work.qualify(0, &frame, "worker.classic").unwrap();
        assert!(
            !work.flush(&output).unwrap(),
            "no capacity while replacement is active"
        );
        assert_eq!(
            received.try_recv().unwrap().job_id,
            "channel-occupancy-marker"
        );
        assert!(work.flush(&output).unwrap());
        let share = received
            .try_recv()
            .expect("eligible older share reached pool input");
        assert_eq!(share.work_generation, WorkGeneration { session: 1, job: 1 });
        assert_eq!(share.nonce, "7c2bac1d");
        let request = submit_request(
            17,
            &share.worker_name,
            &share.job_id,
            &share.extranonce2,
            &share.ntime,
            &share.nonce,
            share.version_bits.as_deref(),
        );
        let wire = serde_json::to_value(request).unwrap();
        assert!(independent_pool::accepts_submission(
            &wire,
            "worker.classic"
        ));
        assert_eq!(work.retired, 0);
        assert!(
            received.try_recv().is_err(),
            "late UART copy did not requalify"
        );
    }

    #[test]
    fn classic_outbox_notify_retirement_preserves_clean_and_subscription_fences() {
        use dcentrald_stratum::WorkGeneration;

        for (next, clean) in [
            (WorkGeneration { session: 1, job: 2 }, true),
            (WorkGeneration { session: 2, job: 1 }, false),
        ] {
            let (mut work, frame) = buffered_classic_pool_share();
            let (output, mut received) = tokio::sync::mpsc::channel(1);
            work.activate_notify(next, clean).unwrap();
            work.qualify(0, &frame, "worker.classic").unwrap();
            assert!(work.flush(&output).unwrap());
            assert_eq!(work.retired, 1, "the retained share was retired once");
            assert!(
                received.try_recv().is_err(),
                "retirement emitted no pool input"
            );
        }
        let (mut work, _) = buffered_classic_pool_share();
        let (output, mut received) = tokio::sync::mpsc::channel(1);
        work.invalidate();
        work.activate_notify(WorkGeneration { session: 1, job: 2 }, false)
            .unwrap();
        assert!(work.flush(&output).unwrap());
        assert_eq!(work.retired, 1);
        assert!(
            received.try_recv().is_err(),
            "authority loss did not revive retired shares"
        );
    }

    #[test]
    fn classic_runtime_configuration_cannot_select_an_adjacent_electrical_route() {
        let mut config: DcentraldConfig = toml::from_str(include_str!("../../../../br2_external_dcentos/board/amlogic/am3-s19jpro-aml/rootfs-overlay/etc/dcentrald.toml")).unwrap();
        config.mining.enabled = true;
        config.mining.passthrough = false;
        config.mining.model = Some("s19jpro".into());
        config.mining.serial_chip_count = Some(126);
        config.mining.voltage_mv = 13700;
        config.thermal.fan_min_pwm = 10;
        config.thermal.fan_max_pwm = 30;
        config.watchdog.enabled = true;
        config.watchdog.timeout_s = 40;
        config.hash_on_disconnect.enabled = false;
        let identity = dcentrald_common::AsicProtocolIdentity::Bm1362;
        assert!(validate_config(&config, TARGET, identity, 400).is_ok());
        for target in ["am2-s19jpro", "am3-s19jproa", "am3-s19jproplus", "am3-s19k"] {
            assert!(validate_config(&config, target, identity, 400).is_err());
        }
        assert!(validate_config(&config, TARGET, identity, 525).is_err());
        config.mining.serial_chip_count = Some(120);
        assert!(validate_config(&config, TARGET, identity, 400).is_err());
        config.mining.serial_chip_count = Some(126);
        config.mining.passthrough = true;
        assert!(validate_config(&config, TARGET, identity, 400).is_err());
    }

    #[test]
    fn classic_health_resilience_tolerates_bounded_transient_i2c_misses_and_cuts_immediately_on_safety_faults() {
        use dcentrald_hal::platform::amlogic::classic_pic::ClassicTemperature;

        let make_health = |temp_c: f64| -> ClassicHealth {
            let now = Instant::now();
            ClassicHealth {
                temperatures: vec![ClassicTemperature {
                    chain: 1,
                    sensor: 0x48,
                    raw_be: [0x37, 0x00],
                    celsius: temp_c,
                }],
                fans: vec![(0, 2_400), (1, 2_400), (2, 2_400), (3, 2_400)],
                voltages: vec![],
                observed_from: now,
                completed_at: now,
            }
        };

        let mut tracker = ClassicHealthResilience::default();
        let t0 = Instant::now();

        // Two transient I2C misses within the monotonic window do not tear down.
        let miss1: Result<ClassicHealth> = Err(anyhow::anyhow!("transient I2C NACK on bus 1"));
        assert_eq!(
            tracker.evaluate(&miss1, 80.0, t0),
            ClassicHealthVerdict::TransientMiss { consecutive: 1 }
        );
        let miss2: Result<ClassicHealth> = Err(anyhow::anyhow!("sensor read timed out"));
        assert_eq!(
            tracker.evaluate(&miss2, 80.0, t0 + Duration::from_secs(2)),
            ClassicHealthVerdict::TransientMiss { consecutive: 2 }
        );

        // A healthy read resets the consecutive counter.
        let ok = Ok(make_health(58.0));
        assert_eq!(
            tracker.evaluate(&ok, 80.0, t0 + Duration::from_secs(3)),
            ClassicHealthVerdict::Healthy
        );

        // Three consecutive transient misses within the window trigger a hard cut.
        assert_eq!(
            tracker.evaluate(&miss1, 80.0, t0 + Duration::from_secs(4)),
            ClassicHealthVerdict::TransientMiss { consecutive: 1 }
        );
        assert_eq!(
            tracker.evaluate(&miss1, 80.0, t0 + Duration::from_secs(6)),
            ClassicHealthVerdict::TransientMiss { consecutive: 2 }
        );
        assert!(matches!(
            tracker.evaluate(&miss1, 80.0, t0 + Duration::from_secs(8)),
            ClassicHealthVerdict::HardCut { .. }
        ));

        // Verified overtemp cuts immediately on the first strike.
        let mut overtemp_tracker = ClassicHealthResilience::default();
        let hot = Ok(make_health(80.5));
        assert!(matches!(
            overtemp_tracker.evaluate(&hot, 80.0, t0),
            ClassicHealthVerdict::HardCut { .. }
        ));

        // Verified fan-loss error cuts immediately on the first strike.
        let mut fan_tracker = ClassicHealthResilience::default();
        let fan_err: Result<ClassicHealth> =
            Err(anyhow::anyhow!("classic requires four credible fan tach samples"));
        assert!(matches!(
            fan_tracker.evaluate(&fan_err, 80.0, t0),
            ClassicHealthVerdict::HardCut { .. }
        ));
    }

    fn retained_pty() -> (
        Arc<Uarts>,
        SerialExecutionTerminal,
        std::fs::File,
        std::fs::File,
    ) {
        let uarts = Arc::new(Uarts::default());
        let (terminal, master, slave) = retain_pty_slot(&uarts, 0);
        (uarts, terminal, master, slave)
    }

    fn retain_pty_slot(
        uarts: &Uarts,
        slot: u8,
    ) -> (SerialExecutionTerminal, std::fs::File, std::fs::File) {
        let (mut master, mut slave) = (-1, -1);
        // SAFETY: two descriptor outputs are writable, optional PTY metadata
        // is absent, and this test contacts no physical UART or miner.
        assert_eq!(
            unsafe {
                libc::openpty(
                    &mut master,
                    &mut slave,
                    std::ptr::null_mut(),
                    std::ptr::null(),
                    std::ptr::null(),
                )
            },
            0
        );
        // SAFETY: successful openpty returned two newly owned descriptors.
        let master = unsafe { std::fs::File::from_raw_fd(master) };
        // SAFETY: this is the second new descriptor, adopted exactly once.
        let slave = unsafe { std::fs::File::from_raw_fd(slave) };
        let path = format!("/proc/self/fd/{}", slave.as_raw_fd());
        let (execution, terminal) = execution_fence_domain(SerialSessionToken {
            _run_scope: crate::runtime::safety_watchdog::WatchdogRunScope::new(),
            route: ExactSerialRoute::ClassicAml,
            descriptor: SerialSessionDescriptor {
                board_target: TARGET,
                identity: dcentrald_common::AsicProtocolIdentity::Bm1362,
                active_slot: slot,
                serial_device: path.clone(),
                configured_chip_count: 126,
                industrial_pll_policy: Some(POLICY),
            },
        });
        uarts.backends.lock().unwrap().insert(
            slot,
            Arc::new(
                ValidatedSerialBackend::new(
                    SerialChainBackend::open_native_linux_only(slot, &path, 115200).unwrap(),
                    execution,
                )
                .with_classic_aml_cancellation(CancellationToken::new()),
            ),
        );
        (terminal, master, slave)
    }

    #[test]
    fn classic_busy_uart_yields_to_peer_and_reports_crc_on_the_faulted_slot() {
        use std::io::Write;

        let (uarts, _head_terminal, mut head, _head_slave) = retained_pty();
        let (_peer_terminal, mut peer, _peer_slave) = retain_pty_slot(&uarts, 2);
        for slot in [0, 2] {
            let backend = uarts.backend(slot).unwrap();
            backend.set_response_len(9);
            backend.backend.set_vtime(0).unwrap();
        }
        uarts.initialize_work(&[0, 2]).unwrap();
        uarts
            .work(|work| {
                let genesis = canonical_work();
                work.activate(genesis.work_generation)?;
                let prepared = work.ledger.prepare(2, genesis)?;
                work.ledger.commit(prepared)
            })
            .unwrap();

        let valid = [0xaa, 0x55, 0x1d, 0xac, 0x2b, 0x7c, 0, 0, 0, 0, 0x90];
        assert_eq!(dcentrald_asic::protocol::crc5(&valid[2..]), 0);
        let mut corrupt = valid;
        corrupt[10] ^= 1;
        let mut flood = corrupt.to_vec();
        flood.extend(valid.repeat(43));
        head.write_all(&flood).unwrap();
        peer.write_all(&valid).unwrap();

        uarts.poll_nonces(&[0, 2], "worker.classic").unwrap();
        let head_rx = uarts.backend(0).unwrap().backend.rx_observation();
        assert!(head_rx.framed_responses > 1);
        assert!(head_rx.wire_bytes <= 256 && head_rx.wire_bytes < flood.len() as u64);
        let crc_errors = uarts.crc_errors(&[0, 2]).unwrap();
        let now = Instant::now();
        let health = ClassicHealth {
            temperatures: vec![],
            fans: vec![],
            voltages: vec![],
            observed_from: now,
            completed_at: now,
        };
        let mut state = dcentrald_api::MinerState::empty(dcentrald_api::OperatingMode::Standard);
        uarts
            .work(|work| {
                assert_eq!(work.outbox.len(), 1);
                assert_eq!(work.outbox[0].nonce, "7c2bac1d");
                let geometry = [0, 2].map(|slot| ObservedChain {
                    slot,
                    chips: 126,
                    frequency_mhz: 400,
                });
                update_state(
                    &mut state,
                    &health,
                    &geometry,
                    &mut work.ledger,
                    crc_errors,
                    now,
                );
                Ok(())
            })
            .unwrap();
        assert_eq!((state.chains[0].id, state.chains[0].errors), (0, 1));
        assert_eq!((state.chains[1].id, state.chains[1].errors), (2, 0));
        assert!(state.chains[1].hashrate_ghs > 0.0);
    }

    #[tokio::test]
    async fn classic_qualified_share_reaches_router_while_health_is_pending() {
        use std::io::Write;

        let (uarts, _terminal, mut peer, _slave) = retained_pty();
        let backend = uarts.backend(0).unwrap();
        backend.set_response_len(9);
        backend.backend.set_vtime(0).unwrap();
        uarts.initialize_work(&[0]).unwrap();
        let genesis = canonical_work();
        let generation = genesis.work_generation;
        uarts
            .work(|work| {
                work.activate(generation)?;
                let sent = work.ledger.prepare(0, genesis)?;
                work.ledger.commit(sent)
            })
            .unwrap();
        const GENESIS: [u8; 11] = [0xaa, 0x55, 0x1d, 0xac, 0x2b, 0x7c, 0, 0, 0, 0, 0x90];
        peer.write_all(&GENESIS).unwrap();

        let (share_tx, mut router_rx) = tokio::sync::mpsc::channel(1);
        let (health_tx, health_rx) = tokio::sync::oneshot::channel();
        let stop = CancellationToken::new();
        let receive = || uarts.service_nonces(&[0], "worker.classic", &share_tx, &backend.execution, &stop);
        let waiting = wait_for_health_while_receiving(health_rx, receive);
        tokio::pin!(waiting);
        let share = tokio::time::timeout(Duration::from_secs(1), async {
            tokio::select! {
                result = &mut waiting => panic!("health completed before its owner signaled: {result:?}"),
                share = router_rx.recv() => share.expect("verified share delivered"),
            }
        })
        .await
        .expect("receive turn must reach the router before health is released");
        assert_eq!(share.nonce, "7c2bac1d");
        assert_eq!(share.work_generation, generation);
        let observed_from = Instant::now();
        health_tx.send(observed_from).unwrap();
        assert_eq!(waiting.await.unwrap(), observed_from);
        assert_eq!(uarts.inflight.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn classic_ready_health_cannot_pass_a_receive_turn_already_in_progress() {
        let (health_tx, health_rx) = tokio::sync::oneshot::channel();
        let (started_tx, started_rx) = tokio::sync::oneshot::channel();
        let (retire_tx, retire_rx) = tokio::sync::oneshot::channel();
        let mut receive = Some((started_tx, retire_rx));
        let waiting = wait_for_health_while_receiving(health_rx, move || {
            let (started, retire) = receive.take().expect("one admitted receive turn");
            async move {
                started.send(()).unwrap();
                retire.await?;
                Ok(())
            }
        });
        tokio::pin!(waiting);
        tokio::select! {
            _ = &mut waiting => panic!("health returned before receive started"),
            started = started_rx => started.unwrap(),
        }
        let observed_from = Instant::now();
        health_tx.send(observed_from).unwrap();
        tokio::select! {
            biased;
            _ = &mut waiting => panic!("fresh work must wait for in-flight receive retirement"),
            _ = std::future::ready(()) => {},
        }
        retire_tx.send(()).unwrap();
        assert_eq!(waiting.await.unwrap(), observed_from);
    }

    #[tokio::test]
    async fn readonly_reporting_waits_for_inflight_complete_health_and_preserves_original_age() {
        let sample = |age| {
            Arc::new(ClassicHealth {
                temperatures: vec![],
                fans: vec![],
                voltages: vec![],
                observed_from: Instant::now() - age,
                completed_at: Instant::now(),
            })
        };
        let (sender, mut receiver) = tokio::sync::watch::channel(sample(Duration::from_secs(6)));
        let stop = CancellationToken::new();
        let waiting_stop = stop.clone();
        let waiting = tokio::spawn(async move {
            fresh_reported_health(
                &mut receiver,
                &waiting_stop,
                Instant::now() + Duration::from_secs(1),
            )
            .await
        });
        tokio::task::yield_now().await;
        assert!(!waiting.is_finished());
        let fresh = sample(Duration::from_millis(3500));
        sender.send_replace(fresh.clone());
        let reported = waiting.await.unwrap().unwrap();
        assert!(Arc::ptr_eq(&reported, &fresh));
        assert!(reported.observed_from.elapsed() >= Duration::from_millis(3500));
        let (_stale_sender, mut stale) =
            tokio::sync::watch::channel(sample(Duration::from_secs(6)));
        assert!(fresh_reported_health(
            &mut stale,
            &stop,
            Instant::now() + Duration::from_millis(20)
        )
        .await
        .is_err());
        stop.cancel();
        assert!(
            fresh_reported_health(&mut stale, &stop, Instant::now() + Duration::from_secs(1))
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn classic_devs_withdraws_expired_lm75_while_reporting_waits() {
        use dcentrald_api::cgminer::{handle_command_from_peer, CgMinerCommand};
        use dcentrald_api::{build_minimal_app_state, ApiConfig, MinimalAppStateInputs};
        use dcentrald_hal::platform::amlogic::classic_pic::ClassicTemperature;
        use tokio::sync::watch;

        let mode = dcentrald_api::OperatingMode::Standard;
        let (report_tx, report_rx) = watch::channel(None);
        let (state_tx, mut state_rx) = watch::channel(dcentrald_api::MinerState::empty(mode));
        let stop = CancellationToken::new();
        let reporter = tokio::spawn(publish_api_snapshots(report_rx, state_tx, stop.clone()));
        let api = build_minimal_app_state(MinimalAppStateInputs {
            api_config: ApiConfig::default(),
            pool_url: String::new(),
            pool_protocol: "sv1".into(),
            mode,
            firmware_version: "test".into(),
            fan_pwm: 30,
            network_block: Default::default(),
            profile_path: "test-profiles".into(),
            control_board_label: "Amlogic Classic".into(),
            chip_type_label: "BM1362".into(),
            external_state_rx: Some(state_rx.clone()),
        });
        let request = CgMinerCommand {
            command: "devs".into(),
            parameter: None,
        };
        let peer = "192.0.2.20:4028".parse().unwrap();
        let read = || handle_command_from_peer(&api, &request, peer);
        let report = |values: [(u16, f64); 4], age: Duration| {
            let mut state = dcentrald_api::MinerState::empty(mode);
            let now = Instant::now();
            let health = ClassicHealth {
                temperatures: values
                    .into_iter()
                    .enumerate()
                    .map(|(index, (raw, celsius))| ClassicTemperature {
                        chain: 1,
                        sensor: 0x48 + index as u8,
                        raw_be: raw.to_be_bytes(),
                        celsius,
                    })
                    .collect(),
                fans: vec![(0, 2_400)],
                voltages: vec![],
                observed_from: now - age,
                completed_at: now,
            };
            update_state(
                &mut state,
                &health,
                &[ObservedChain {
                    slot: 0,
                    chips: 126,
                    frequency_mhz: 400,
                }],
                &mut Ledger::new(&[0]).unwrap(),
                [0; UARTS.len()],
                now,
            );
            report_tx.send_replace(Some(ClassicApiSnapshot {
                state,
                temperatures_expire_at: health.observed_from + HEALTH_MAX_AGE,
            }));
        };

        // The retained LM75 decode vectors include subzero samples. Age is modeled.
        let cold = [
            (0xff00, -1.0),
            (0xff80, -0.5),
            (0xff00, -1.0),
            (0xffff, -0.5),
        ];
        let warm = [
            (0x1ae0, 26.5),
            (0x3380, 51.5),
            (0x1ae0, 26.5),
            (0x33e0, 51.5),
        ];
        report(cold, Duration::from_millis(4_500));
        state_rx.changed().await.unwrap();
        assert_eq!(read().await["DEVS"][0]["Temperature"], -0.5);
        assert!(state_rx.borrow().chains[0].temp_source.is_some());
        // No further miner-state publication arrives during the wait.
        tokio::time::timeout(Duration::from_secs(2), state_rx.changed())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(read().await["DEVS"][0]["Temperature"], 0.0);
        assert_eq!(state_rx.borrow().chains[0].temp_source, None);
        assert_eq!(state_rx.borrow().chains[0].chips, 126);
        assert_eq!(state_rx.borrow().fans.rpm, 2_400);

        report(warm, HEALTH_MAX_AGE);
        state_rx.changed().await.unwrap();
        assert_eq!(read().await["DEVS"][0]["Temperature"], 0.0);
        assert_eq!(state_rx.borrow().chains[0].temp_source, None);
        report(warm, Duration::ZERO);
        state_rx.changed().await.unwrap();
        assert_eq!(read().await["DEVS"][0]["Temperature"], 51.5);

        stop.cancel();
        reporter.await.unwrap();
        assert_eq!(read().await["DEVS"][0]["Temperature"], 0.0);
        assert_eq!(state_rx.borrow().chains[0].temp_source, None);

        for cancelled in [false, true] {
            let stop = CancellationToken::new();
            if cancelled {
                stop.cancel();
            }
            let fenced = AtomicBool::new(false);
            tokio::time::timeout(Duration::from_secs(1), supervise_health_reporting(
                async {},
                stop.cancelled(),
                &stop,
                || fenced.store(true, Ordering::SeqCst),
            ))
            .await
            .expect("a completed monitor must release the waiting reporter");
            assert!(stop.is_cancelled());
            assert_eq!(fenced.load(Ordering::SeqCst), !cancelled);
        }
    }

    fn assigned_geometry(frequency: u16) -> ValidatedSerialAssignedGeometry {
        let bodies = (0..126u8)
            .map(|index| {
                let address = index * 2;
                let mut body = [0x13, 0x62, 3, address, address, 0, 0, 0, 0];
                body[8] = dcentrald_asic::protocol::bm13xx_command_response_crc5(&body[..8]);
                body
            })
            .collect::<Vec<_>>();
        let window =
            validate_serial_chip_address_window(bodies.iter().map(|body| &body[..])).unwrap();
        ValidatedSerialAssignedGeometry::from_window(
            window,
            dcentrald_common::AsicProtocolIdentity::Bm1362,
            126,
            2,
        )
        .unwrap()
        .with_applied_frequency(frequency)
    }

    #[tokio::test]
    async fn cancelled_initializer_retains_exact_geometry_and_publishes_observed_values() {
        let (uarts, terminal, _master, _slave) = retained_pty();
        assert!(uarts.observed_geometry(&[0]).is_err());
        assert!(uarts.require_geometry(0).is_err());
        assert!(uarts.retain_geometry(1, assigned_geometry(425)).is_err());
        let mut wrong = assigned_geometry(425);
        wrong.identity = dcentrald_common::AsicProtocolIdentity::Bm1368;
        assert!(uarts.retain_geometry(0, wrong).is_err());
        assert!(uarts.retain_geometry(0, assigned_geometry(525)).is_err());
        let (stored, seen) = tokio::sync::oneshot::channel();
        let (release, wait) = std::sync::mpsc::channel();
        let owned = uarts.clone();
        let pending = tokio::spawn(async move {
            owned
                .blocking(move |custody| {
                    custody.retain_geometry(0, assigned_geometry(425))?;
                    stored.send(()).unwrap();
                    wait.recv().unwrap();
                    Ok(())
                })
                .await
        });
        seen.await.unwrap();
        pending.abort();
        assert!(pending.await.unwrap_err().is_cancelled());
        let observed = uarts.observed_geometry(&[0]).unwrap();
        assert_eq!(
            observed,
            vec![ObservedChain {
                slot: 0,
                chips: 126,
                frequency_mhz: 425
            }]
        );
        assert!(uarts.observed_geometry(&[0, 1]).is_err());
        assert!(uarts.retain_geometry(0, assigned_geometry(450)).is_err());
        uarts.require_geometry(0).unwrap();
        let mut state = dcentrald_api::MinerState::empty(dcentrald_api::OperatingMode::Standard);
        let health = ClassicHealth {
            temperatures: vec![],
            fans: vec![],
            voltages: vec![],
            observed_from: Instant::now(),
            completed_at: Instant::now(),
        };
        let mut ledger = Ledger::new(&[0]).unwrap();
        update_state(
            &mut state,
            &health,
            &observed,
            &mut ledger,
            [0; UARTS.len()],
            Instant::now(),
        );
        assert_eq!(state.chains[0].chips, 126);
        assert_eq!(state.chains[0].frequency_mhz, 425);
        assert!(matches!(
            terminal.revoke().try_wait_for_commit_fence(),
            ExecutionFenceTryWait::Fenced(_)
        ));
        assert!(uarts
            .close_until(Instant::now() + Duration::from_millis(20))
            .await
            .is_err());
        assert_eq!(uarts.geometry.lock().unwrap().len(), 1);
        release.send(()).unwrap();
        uarts
            .close_until(Instant::now() + Duration::from_secs(1))
            .await
            .unwrap();
        assert!(uarts.geometry.lock().unwrap().is_empty());
        assert!(uarts.require_geometry(0).is_err());
    }

    #[tokio::test]
    async fn cancelled_uart_waiter_retains_actual_worker_and_rejects_later_commit() {
        let (uarts, terminal, master, _slave) = retained_pty();
        let (started, seen) = tokio::sync::oneshot::channel();
        let (release, wait) = std::sync::mpsc::channel();
        let pending_uarts = uarts.clone();
        let task = tokio::spawn(async move {
            pending_uarts
                .blocking(move |owned| {
                    started.send(()).unwrap();
                    wait.recv().unwrap();
                    owned.backend(0)?.send_get_address_bm1397plus()
                })
                .await
        });
        seen.await.unwrap();
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        assert_eq!(uarts.inflight.load(Ordering::SeqCst), 1);
        assert_eq!(uarts.backends.lock().unwrap().len(), 1);
        assert!(matches!(
            terminal.revoke().try_wait_for_commit_fence(),
            ExecutionFenceTryWait::Fenced(_)
        ));
        assert!(uarts
            .close_until(Instant::now() + Duration::from_millis(20))
            .await
            .is_err());
        release.send(()).unwrap();
        uarts
            .close_until(Instant::now() + Duration::from_secs(1))
            .await
            .unwrap();
        let mut descriptor = libc::pollfd {
            fd: master.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: one owned local PTY descriptor; immediate read-only poll.
        assert_eq!(
            unsafe { libc::poll(&mut descriptor, 1, 0) },
            0,
            "revoked late worker must not emit any UART command"
        );
        assert!(
            uarts.blocking(|_| Ok(())).await.is_err(),
            "closed UART custody must refuse later health-proof workers too"
        );
    }

    #[tokio::test]
    async fn failed_uart_initialization_keeps_the_exclusive_backend_for_cutoff() {
        let (uarts, terminal, _master, _slave) = retained_pty();
        let result = uarts
            .blocking(|owned| {
                let serial = owned.backend(0)?;
                // A genuine init preflight failure before any protocol write. The
                // same retained borrow is used for all later protocol failures.
                SerialMiner::init_bm1362_aml_chain_retained(
                    &serial,
                    "local-test",
                    115200,
                    120,
                    400,
                    POLICY,
                )
            })
            .await;
        assert!(result.is_err());
        assert_eq!(uarts.backends.lock().unwrap().len(), 1);
        assert_eq!(uarts.inflight.load(Ordering::SeqCst), 0);
        assert!(matches!(
            terminal.revoke().try_wait_for_commit_fence(),
            ExecutionFenceTryWait::Fenced(_)
        ));
        uarts
            .close_until(Instant::now() + Duration::from_secs(1))
            .await
            .unwrap();
        assert!(uarts.backends.lock().unwrap().is_empty());
    }
}

const MAX_PENDING_SHARES: usize = 4096;
struct WorkState {
    ledger: Ledger,
    generation: Option<dcentrald_stratum::WorkGeneration>,
    newest: Option<dcentrald_stratum::WorkGeneration>,
    minimum_submit_job: u64,
    outbox: VecDeque<ValidShare>,
    retired: u64,
}
impl WorkState {
    fn new(slots: &[u8]) -> Result<Self> {
        Ok(Self {
            ledger: Ledger::new(slots)?,
            generation: None,
            newest: None,
            minimum_submit_job: 0,
            outbox: VecDeque::new(),
            retired: 0,
        })
    }
    fn invalidate(&mut self) {
        self.ledger.invalidate();
        self.generation = None;
        self.minimum_submit_job = 0;
        self.retired = self.retired.saturating_add(self.outbox.len() as u64);
        self.outbox.clear();
    }
    #[cfg(test)]
    fn activate(&mut self, generation: dcentrald_stratum::WorkGeneration) -> Result<()> {
        self.activate_notify(generation, true)
    }

    fn activate_notify(
        &mut self,
        generation: dcentrald_stratum::WorkGeneration,
        clean_jobs: bool,
    ) -> Result<()> {
        anyhow::ensure!(
            generation != dcentrald_stratum::WorkGeneration::UNTRACKED,
            "classic untracked pool generation rejected"
        );
        if let Some(prior) = self.newest {
            anyhow::ensure!(
                (generation.session, generation.job) >= (prior.session, prior.job),
                "classic delayed pool job cannot rewind the retained generation"
            );
        }
        // V1 accepts already qualified shares from older same-session jobs until
        // a clean boundary. The physical ledger still switches to the new job.
        if clean_jobs
            || !self
                .generation
                .is_some_and(|current| current.session == generation.session)
        {
            self.invalidate();
            self.minimum_submit_job = generation.job;
        }
        self.newest = Some(generation);
        self.generation = Some(generation);
        self.ledger.select_generation(generation);
        Ok(())
    }
    fn qualify(&mut self, slot: u8, body: &[u8], worker: &str) -> Result<()> {
        if let Some(verified) = self.ledger.validate(slot, body, worker)? {
            if let Some(share) = verified.share {
                // Preserve the just-consumed result even on the terminal
                // overflow edge. The worker returns an error immediately, so
                // this one additional entry is the absolute bounded maximum.
                self.outbox.push_back(share);
                anyhow::ensure!(
                    self.outbox.len() <= MAX_PENDING_SHARES,
                    "classic retained share outbox exhausted"
                );
            }
        }
        Ok(())
    }
    fn flush(&mut self, output: &tokio::sync::mpsc::Sender<ValidShare>) -> Result<bool> {
        use tokio::sync::mpsc::error::TrySendError;
        while let Some(share) = self.outbox.pop_front() {
            if !self.generation.is_some_and(|current| {
                share.work_generation.session == current.session
                    && (self.minimum_submit_job..=current.job).contains(&share.work_generation.job)
            }) {
                self.retired = self.retired.saturating_add(1);
                continue;
            }
            match output.try_send(share) {
                Ok(()) => (),
                Err(TrySendError::Full(share)) => {
                    self.outbox.push_front(share);
                    return Ok(false);
                }
                Err(TrySendError::Closed(share)) => {
                    self.outbox.push_front(share);
                    anyhow::bail!("classic pool share actor closed with retained qualified work");
                }
            }
        }
        Ok(true)
    }
}

/// All opened descriptors remain here through initialization errors. A
/// blocking task increments before queueing and holds this Arc until exit;
/// cancelling its async waiter never manufactures physical quiescence.
#[derive(Default)]
struct Uarts {
    backends: Mutex<BTreeMap<u8, Arc<ValidatedSerialBackend>>>,
    inflight: AtomicUsize,
    work: Mutex<Option<WorkState>>,
    admission_closed: Mutex<bool>,
    proof_published: AtomicBool,
    geometry: Mutex<BTreeMap<u8, ValidatedSerialAssignedGeometry>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ObservedChain {
    slot: u8,
    chips: u8,
    frequency_mhz: u16,
}
struct Flight(Arc<Uarts>);
impl Drop for Flight {
    fn drop(&mut self) {
        self.0.inflight.fetch_sub(1, Ordering::SeqCst);
    }
}
impl Uarts {
    fn retain_geometry(&self, slot: u8, geometry: ValidatedSerialAssignedGeometry) -> Result<()> {
        self.backend(slot)?;
        anyhow::ensure!(
            geometry.identity == dcentrald_common::AsicProtocolIdentity::Bm1362
                && geometry.observed_chip_count() == 126
                && POLICY.admits_target(geometry.applied_frequency_mhz)
                && geometry.addresses == dcentrald_common::linear_chip_addresses(126, 2),
            "classic assigned coverage lost its exact family, population or applied PLL"
        );
        let mut retained = self
            .geometry
            .lock()
            .map_err(|_| anyhow::anyhow!("classic assigned geometry custody poisoned"))?;
        anyhow::ensure!(
            !retained.contains_key(&slot),
            "classic assigned geometry cannot replace a retained observation"
        );
        retained.insert(slot, geometry);
        Ok(())
    }
    fn observed_geometry(&self, slots: &[u8]) -> Result<Vec<ObservedChain>> {
        let retained = self
            .geometry
            .lock()
            .map_err(|_| anyhow::anyhow!("classic assigned geometry custody poisoned"))?;
        anyhow::ensure!(
            !slots.is_empty() && retained.keys().copied().eq(slots.iter().copied()),
            "classic publication requires complete assigned coverage of every selected UART"
        );
        Ok(retained
            .iter()
            .map(|(&slot, geometry)| ObservedChain {
                slot,
                chips: geometry.observed_chip_count(),
                frequency_mhz: geometry.applied_frequency_mhz,
            })
            .collect())
    }
    fn require_geometry(&self, slot: u8) -> Result<()> {
        anyhow::ensure!(
            self.geometry
                .lock()
                .map_err(|_| anyhow::anyhow!("classic assigned geometry custody poisoned"))?
                .contains_key(&slot),
            "classic work has no retained assigned coverage for this UART"
        );
        Ok(())
    }
    fn work<T>(&self, operation: impl FnOnce(&mut WorkState) -> Result<T>) -> Result<T> {
        let mut retained = self
            .work
            .lock()
            .map_err(|_| anyhow::anyhow!("classic work owner poisoned"))?;
        operation(
            retained
                .as_mut()
                .context("classic selected work owner is not initialized")?,
        )
    }
    fn initialize_work(&self, slots: &[u8]) -> Result<()> {
        let mut retained = self
            .work
            .lock()
            .map_err(|_| anyhow::anyhow!("classic work owner poisoned"))?;
        anyhow::ensure!(retained.is_none(), "classic work owner already initialized");
        *retained = Some(WorkState::new(slots)?);
        Ok(())
    }
    async fn blocking<T, F>(self: &Arc<Self>, operation: F) -> Result<T>
    where
        T: Send + 'static,
        F: FnOnce(&Uarts) -> Result<T> + Send + 'static,
    {
        {
            let closed = self
                .admission_closed
                .lock()
                .map_err(|_| anyhow::anyhow!("classic worker admission poisoned"))?;
            anyhow::ensure!(!*closed, "classic worker admission is closed");
            self.inflight.fetch_add(1, Ordering::SeqCst);
        }
        let flight = Flight(self.clone());
        tokio::task::spawn_blocking(move || {
            let result = operation(&flight.0);
            drop(flight);
            result
        })
        .await
        .context("classic UART worker panicked")?
    }
    fn backend(&self, slot: u8) -> Result<Arc<ValidatedSerialBackend>> {
        self.backends
            .lock()
            .map_err(|_| anyhow::anyhow!("classic UART custody poisoned"))?
            .get(&slot)
            .cloned()
            .context("classic UART slot has not been retained")
    }
    fn poll_nonces(&self, slots: &[u8], worker: &str) -> Result<()> {
        for &slot in slots {
            let backend = self.backend(slot)?;
            let Some(first) = backend.read_nonce_response()? else {
                continue;
            };
            // Qualify each consumed response within the counted UART worker.
            // After one wire poll, give the next UART a turn once the current
            // buffer is drained or its frame budget is exhausted.
            self.work(|work| work.qualify(slot, &first, worker))?;
            for _ in 1..NONCES_PER_UART_TURN {
                let Some(body) = backend.read_buffered_nonce()? else {
                    break;
                };
                self.work(|work| work.qualify(slot, &body, worker))?;
            }
        }
        Ok(())
    }
    async fn service_nonces(
        self: &Arc<Self>,
        slots: &[u8],
        worker: &str,
        output: &tokio::sync::mpsc::Sender<ValidShare>,
        publication: &SerialExecutionCommitPort,
        shutdown: &CancellationToken,
    ) -> Result<()> {
        let slots = slots.to_vec();
        let worker = worker.to_owned();
        let output = output.clone();
        let publication = publication.clone();
        let stop = shutdown.clone();
        self.blocking(move |owned| {
            publication.commit_if(
                "classic queued share publication",
                || !stop.is_cancelled(),
                || owned.work(|work| work.flush(&output)),
            )?;
            owned.poll_nonces(&slots, &worker)?;
            publication
                .commit_if(
                    "classic qualified share publication",
                    || !stop.is_cancelled(),
                    || {
                        owned.work(|work| {
                            work.flush(&output)?;
                            work.ledger.require_liveness()
                        })
                    },
                )
                .map_err(anyhow::Error::from)
        })
        .await
    }
    fn crc_errors(&self, slots: &[u8]) -> Result<[u32; UARTS.len()]> {
        let mut errors = [0; UARTS.len()];
        for &slot in slots {
            let rejected = self
                .backend(slot)?
                .backend
                .rx_observation()
                .crc_rejected_frames;
            errors[usize::from(slot)] = u32::try_from(rejected).unwrap_or(u32::MAX);
        }
        Ok(errors)
    }
    async fn close_until(&self, deadline: Instant) -> Result<()> {
        *self
            .admission_closed
            .lock()
            .map_err(|_| anyhow::anyhow!("classic worker admission poisoned"))? = true;
        while self.inflight.load(Ordering::SeqCst) != 0 {
            anyhow::ensure!(
                Instant::now() < deadline,
                "classic UART workers still own descriptors"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        self.backends
            .lock()
            .map_err(|_| anyhow::anyhow!("classic UART custody poisoned"))?
            .clear();
        self.geometry
            .lock()
            .map_err(|_| anyhow::anyhow!("classic assigned geometry custody poisoned"))?
            .clear();
        if self.proof_published.swap(false, Ordering::SeqCst) {
            proof::remove()?;
        }
        if let Some(work) = self
            .work
            .lock()
            .map_err(|_| anyhow::anyhow!("classic work owner poisoned"))?
            .as_ref()
        {
            tracing::info!(
                pending_qualified_shares = work.outbox.len(),
                retired_qualified_shares = work.retired,
                "classic terminal work custody observed; no late submissions"
            );
        }
        anyhow::ensure!(
            Instant::now() < deadline,
            "classic UART closeout exceeded deadline"
        );
        Ok(())
    }
}

struct Crash {
    armed: AtomicBool,
    power: Arc<ClassicAmlPowerOwner>,
    serial: SerialExecutionTerminal,
    feed: WatchdogFeedStopSignal,
    shutdown: CancellationToken,
}
impl Crash {
    fn stop(&self) {
        if !self.armed.load(Ordering::SeqCst) {
            return;
        }
        self.feed.close_terminal_lock_free();
        self.shutdown.cancel();
        self.serial.clone().revoke();
        self.power.fence();
        // Independent pins only. Parser/PSU workers may still be blocked.
        let _ = self
            .power
            .emergency_cut_until(Instant::now() + Duration::from_millis(100));
    }
}
struct CrashDrop(Arc<Crash>);
impl Drop for CrashDrop {
    fn drop(&mut self) {
        self.0.stop();
    }
}
static CRASH: OnceLock<Mutex<Option<Weak<Crash>>>> = OnceLock::new();
pub(super) fn panic_teardown() {
    let Some(registry) = CRASH.get() else {
        return;
    };
    let Ok(registered) = registry.try_lock() else {
        return;
    };
    let owner = registered.as_ref().and_then(Weak::upgrade);
    drop(registered);
    if let Some(owner) = owner {
        owner.stop();
    }
}

async fn adopt_api(
    actors: &mut ClassicAmlActors,
    config: &DcentraldConfig,
    state: tokio::sync::watch::Receiver<dcentrald_api::MinerState>,
    gate: dcentrald_hal::platform::HardwareMutationGate,
    shutdown: CancellationToken,
) -> Result<()> {
    // Construct just the two actual server tasks. The generic runtime API
    // helper also spawns notification actors outside this fixed roster.
    let app = dcentrald_api::build_minimal_app_state_with_hardware_mutation_gate(
        dcentrald_api::MinimalAppStateInputs {
            api_config: dcentrald_api::ApiConfig {
                cgminer_port: config.api.cgminer_port,
                http_port: config.api.http_port,
                http_bind: config.api.http_bind.clone(),
                websocket_enabled: config.api.websocket,
                websocket_tickets: config.api.websocket_tickets,
                cgminer_bind_lan: config.api.cgminer_bind_lan,
                cgminer_lan_writes: false,
                metrics_require_auth: config.api.metrics_require_auth,
                expose_boot_timeline: config.api.expose_boot_timeline,
                observer_only: true,
            },
            pool_url: config.pool.url.clone(),
            pool_protocol: config.pool.protocol.clone().unwrap_or_else(|| "sv1".into()),
            mode: dcentrald_api::OperatingMode::Standard,
            firmware_version: env!("CARGO_PKG_VERSION").into(),
            fan_pwm: 0,
            network_block: config.network_block.clone(),
            profile_path: config.autotuner.profile_path.clone(),
            control_board_label: "Amlogic classic fw89 application".into(),
            chip_type_label: "BM1362".into(),
            external_state_rx: Some(state),
        },
        gate,
    );
    app.hardware_info
        .lock()
        .map_err(|_| anyhow::anyhow!("classic API identity lock poisoned"))?
        .identification = dcentrald_api::HardwareIdentification::from_evidence(
        vec![
            dcentrald_api::HardwareIdentityEvidence::observed_control_board("Amlogic"),
            dcentrald_api::HardwareIdentityEvidence::declared_asic_board_target(TARGET, "BM1362"),
        ],
        Some(
            "Retained current-boot factory/PIC owner; ASIC coverage is reported per runtime chain"
                .into(),
        ),
    );
    let (first, second) = crate::runtime::api::start_runtime_api_stack(
        crate::runtime::api::RuntimeApiStartup {
            config: config.clone(),
            app_state: app,
            shutdown,
            reload_path: None,
            has_live_state: true,
            has_external_stats_producer: false,
            command_sink: None,
            board_target_hint: Some(TARGET.to_string()),
        },
    )
    .await?;
    if let Err(first) = actors.adopt(ClassicAmlActorSlot::ApiServer, first) {
        first.abort();
        second.abort();
        let _ = first.await;
        let _ = second.await;
        anyhow::bail!("classic API server custody rejected");
    }
    if let Err(second) = actors.adopt(ClassicAmlActorSlot::ApiState, second) {
        second.abort();
        let _ = second.await;
        anyhow::bail!("classic API state custody rejected");
    }
    Ok(())
}

fn update_state(
    state: &mut dcentrald_api::MinerState,
    health: &ClassicHealth,
    geometry: &[ObservedChain],
    ledger: &mut Ledger,
    crc_errors: [u32; UARTS.len()],
    started: Instant,
) {
    state.uptime_s = started.elapsed().as_secs();
    state.hashrate_ghs = 0.0;
    state.hashrate_5s_ghs = 0.0;
    state.chains = geometry
        .iter()
        .map(|observed| {
            let slot = observed.slot;
            let (all, recent) = ledger.hashrates(slot, started.elapsed());
            state.hashrate_ghs += all;
            state.hashrate_5s_ghs += recent;
            dcentrald_api::ChainState {
                id: slot,
                chips: observed.chips,
                frequency_mhz: observed.frequency_mhz,
                voltage_mv: health
                    .voltages
                    .iter()
                    .find(|v| v.chain == slot + 1)
                    .map(|v| (v.volts * 1000.0).round() as u16)
                    .unwrap_or(0),
                temp_c: health
                    .temperatures
                    .iter()
                    .filter(|t| t.chain == slot + 1)
                    .map(|t| t.celsius as f32)
                    .reduce(f32::max)
                    .unwrap_or(0.0),
                temp_source: Some("classic_pic_lm75".into()),
                hashrate_ghs: recent,
                errors: crc_errors[usize::from(slot)],
                status: if recent > 0.0 { "mining" } else { "active" }.into(),
            }
        })
        .collect();
    state.fans = dcentrald_api::FanState {
        pwm: 30,
        rpm: health.fans.iter().map(|(_, rpm)| *rpm).min().unwrap_or(0),
        per_fan: health
            .fans
            .iter()
            .map(|&(id, rpm)| dcentrald_api::PerFanReading {
                id,
                rpm,
                pwm_percent: 30,
            })
            .collect(),
    };
}

async fn fresh_reported_health(
    updates: &mut tokio::sync::watch::Receiver<Arc<ClassicHealth>>,
    shutdown: &CancellationToken,
    deadline: Instant,
) -> Result<Arc<ClassicHealth>> {
    loop {
        let health = updates.borrow().clone();
        if health.observed_from.elapsed() < HEALTH_MAX_AGE {
            return Ok(health);
        }
        // Work uses the locked HAL observation directly. Read-only API state
        // waits for the actor to publish an in-flight complete scan instead of
        // converting its older watch value into a false hardware fault.
        tokio::select! {
            _ = shutdown.cancelled() => anyhow::bail!("classic reporting cancelled"),
            changed = tokio::time::timeout_at(deadline.into(), updates.changed()) => {
                changed.context("classic health publication remained stale")?
                    .context("classic health publisher closed")?;
            }
        }
    }
}

struct ClassicApiSnapshot {
    state: dcentrald_api::MinerState,
    temperatures_expire_at: Instant,
}

fn clear_reported_temperatures(state: &mut dcentrald_api::MinerState) {
    for chain in &mut state.chains {
        chain.temp_c = 0.0;
        chain.temp_source = None;
    }
}

async fn publish_api_snapshots(
    mut snapshots: tokio::sync::watch::Receiver<Option<ClassicApiSnapshot>>,
    state: tokio::sync::watch::Sender<dcentrald_api::MinerState>,
    shutdown: CancellationToken,
) {
    let mut expiry = None;
    loop {
        let expire = async move {
            if let Some(deadline) = expiry {
                tokio::time::sleep_until(deadline).await;
            } else {
                std::future::pending::<()>().await;
            }
        };
        tokio::select! {
            biased;
            _ = shutdown.cancelled() => break,
            changed = snapshots.changed() => {
                if changed.is_err() {
                    break;
                }
                let sample = snapshots.borrow_and_update();
                if let Some(snapshot) = sample.as_ref() {
                    let mut current = snapshot.state.clone();
                    expiry = (snapshot.temperatures_expire_at > Instant::now())
                        .then_some(snapshot.temperatures_expire_at.into());
                    if expiry.is_none() {
                        clear_reported_temperatures(&mut current);
                    }
                    state.send_replace(current);
                }
            }
            _ = expire => {
                state.send_modify(clear_reported_temperatures);
                expiry = None;
            }
        }
    }
    state.send_modify(clear_reported_temperatures);
}

async fn supervise_health_reporting(
    monitor: impl Future<Output = ()>,
    reporting: impl Future<Output = ()>,
    shutdown: &CancellationToken,
    fence: impl FnOnce(),
) {
    let monitored = async {
        monitor.await;
        if !shutdown.is_cancelled() {
            tracing::error!("classic health monitor exited during active operation");
            fence();
            shutdown.cancel();
        }
    };
    tokio::join!(monitored, reporting);
}

/// Continue receiving work already dispatched while the health owner is busy.
/// Preserve the original health future and finish a started receive turn before
/// allowing a fresh hardware dispatch on the successful path.
async fn wait_for_health_while_receiving<T, E, R>(
    health: impl Future<Output = std::result::Result<T, E>>,
    mut receive: impl FnMut() -> R,
) -> Result<T>
where
    E: Into<anyhow::Error>,
    R: Future<Output = Result<()>>,
{
    tokio::pin!(health);
    loop {
        tokio::select! {
            biased;
            result = &mut health => return result.map_err(Into::into),
            _ = tokio::time::sleep(RECEIVE_PAUSE) => {},
        }
        let turn = receive();
        tokio::pin!(turn);
        tokio::select! {
            biased;
            result = &mut health => {
                let health = result.map_err(Into::into)?;
                turn.await?;
                return Ok(health);
            }
            result = &mut turn => result?,
        }
    }
}

async fn mining(
    config: &DcentraldConfig,
    shutdown: &CancellationToken,
    watchdog: &mut SafetyWatchdogOwner,
    route: &ClassicAmlWatchdogRouteScope,
    actors: &mut ClassicAmlActors,
    crash: &Arc<Crash>,
    uarts: &Arc<Uarts>,
    execution: SerialExecutionCommitPort,
    frequency: u16,
    liveness: SafetyLiveness,
) -> Result<()> {
    let health = crash
        .power
        .start_at(
            f64::from(config.mining.voltage_mv) / 1000.0,
            1800,
            Instant::now() + Duration::from_secs(60),
        )
        .await?;
    anyhow::ensure!(
        health
            .temperatures
            .iter()
            .all(|t| t.celsius < f64::from(config.thermal.dangerous_temp_c.min(80))),
        "classic initial thermal observation exceeds configured cutoff"
    );
    let (health_tx, mut health_rx) = tokio::sync::watch::channel(Arc::new(health));
    let health_crash = crash.clone();
    let health_uarts = uarts.clone();
    let health_publication = execution.clone();
    let cutoff = f64::from(config.thermal.dangerous_temp_c.min(80));
    let health_monitor = async move {
        let mut health_resilience = ClassicHealthResilience::default();
        loop {
            if health_crash.shutdown.is_cancelled() {
                break;
            }
            let sample = health_crash
                .power
                .health_at(Instant::now() + Duration::from_secs(5))
                .await
                .map_err(anyhow::Error::from);
            match health_resilience.evaluate(&sample, cutoff, Instant::now()) {
                ClassicHealthVerdict::Healthy => {
                    let health = Arc::new(sample.expect("healthy verdict guarantees Ok(health)"));
                    let published_health = health.clone();
                    let publication = health_publication.clone();
                    let stop = health_crash.shutdown.clone();
                    let chains = health_crash.power.physical_chains();
                    let published = health_uarts
                        .blocking(move |owned| {
                            publication
                                .commit_if(
                                    "classic application health proof",
                                    || !stop.is_cancelled(),
                                    || -> Result<()> {
                                        proof::publish(&published_health, &chains, || {
                                            !stop.is_cancelled()
                                        })?;
                                        owned.proof_published.store(true, Ordering::SeqCst);
                                        Ok(())
                                    },
                                )
                                .map_err(anyhow::Error::from)
                        })
                        .await;
                    if let Err(error) = published {
                        tracing::error!(%error, "classic application health proof publication failed");
                        health_crash.serial.clone().revoke();
                        health_crash.power.fence();
                        health_crash.shutdown.cancel();
                        break;
                    }
                    liveness.mark_progress();
                    health_tx.send_replace(health);
                }
                ClassicHealthVerdict::TransientMiss { consecutive } => {
                    tracing::warn!(
                        consecutive,
                        max_consecutive = CLASSIC_HEALTH_MAX_CONSECUTIVE_TRANSIENT_MISSES,
                        ?sample,
                        "classic power/thermal health read transient miss; retaining supervision within bounded window"
                    );
                }
                ClassicHealthVerdict::HardCut { reason } => {
                    tracing::error!(
                        reason,
                        ?sample,
                        "classic power/thermal heartbeat supervision failed"
                    );
                    health_crash.serial.clone().revoke();
                    health_crash.power.fence();
                    health_crash.shutdown.cancel();
                    break;
                }
            }
            tokio::select! {
                _ = health_crash.shutdown.cancelled() => break,
                _ = tokio::time::sleep(Duration::from_millis(250)) => {}
            }
        }
    };
    let (report_tx, report_rx) = tokio::sync::watch::channel(None);
    let mut state = dcentrald_api::MinerState::empty(dcentrald_api::OperatingMode::Standard);
    let (state_tx, state_rx) = tokio::sync::watch::channel(state.clone());
    let reporting = publish_api_snapshots(report_rx, state_tx, shutdown.clone());
    let monitor_owner = crash.clone();
    actors.spawn(ClassicAmlActorSlot::Health, async move {
        supervise_health_reporting(health_monitor, reporting, &monitor_owner.shutdown, || {
            monitor_owner.serial.clone().revoke();
            monitor_owner.power.fence();
        }).await;
    })?;
    let slots: Vec<u8> = crash
        .power
        .physical_chains()
        .into_iter()
        .map(|c| c - 1)
        .collect();
    for &slot in &slots {
        let execution = execution.clone();
        let stop = shutdown.clone();
        let init = uarts.blocking(move |custody| {
            anyhow::ensure!(
                !stop.is_cancelled(),
                "classic UART init cancelled before open"
            );
            let serial =
                execution.commit("classic exclusive Linux UART open", || -> Result<_> {
                    anyhow::ensure!(
                        !stop.is_cancelled(),
                        "classic UART cancelled at open commit"
                    );
                    Ok(SerialChainBackend::open_native_linux_only(
                        slot,
                        UARTS[slot as usize],
                        115200,
                    )?)
                })?;
            let serial = Arc::new(
                ValidatedSerialBackend::new(serial, execution).with_classic_aml_cancellation(stop),
            );
            custody
                .backends
                .lock()
                .map_err(|_| anyhow::anyhow!("classic UART custody poisoned"))?
                .insert(slot, serial.clone());
            serial.commit("classic nonblocking kernel read configuration", || {
                serial.backend.set_vtime(0).map_err(anyhow::Error::from)
            })?;
            let geometry = SerialMiner::init_bm1362_aml_chain_retained(
                &serial,
                UARTS[slot as usize],
                115200,
                126,
                frequency,
                POLICY,
            )?;
            serial.set_response_len(9);
            custody.retain_geometry(slot, geometry)
        });
        tokio::select! {
            _ = shutdown.cancelled() => anyhow::bail!("classic cancelled during complete-chain initialization"),
            result = init => { result?; }
        }
    }
    // Initialization workers retain their actual coverage before their waiter
    // can be cancelled. Only the complete selected roster creates normal work.
    let observed = uarts.observed_geometry(&slots)?;
    uarts.initialize_work(&observed.iter().map(|row| row.slot).collect::<Vec<_>>())?;
    adopt_api(actors, config, state_rx, route.api_gate()?, shutdown.clone()).await?;
    let (job_tx, mut job_rx) = tokio::sync::mpsc::channel::<JobTemplate>(16);
    let (share_tx, share_rx) = tokio::sync::mpsc::channel::<ValidShare>(128);
    let (status_tx, mut status_rx) = tokio::sync::mpsc::channel::<StratumStatus>(128);
    let router_config = crate::config::build_stratum_config_with_enumerated_chips(
        config,
        crate::config::stratum_donation_config(&config.donation),
        config.mining.version_rolling,
        false,
        Some(observed.iter().map(|row| u32::from(row.chips)).sum()),
    );
    let stop = shutdown.clone();
    actors.spawn(ClassicAmlActorSlot::Stratum, async move {
        let mut router = dcentrald_stratum::StratumRouter::new(router_config);
        tokio::select! {
            _ = stop.cancelled() => {},
            _ = router.run(job_tx, share_rx, status_tx) => { stop.cancel(); }
        }
    })?;
    watchdog.enter_classic_aml_mining(route, actors).await?;
    let started = Instant::now();
    state.pool.url = config.pool.url.clone();
    state.pool.worker = config.pool.worker.clone();
    let receive = || uarts.service_nonces(&slots, &config.pool.worker, &share_tx, &execution, shutdown);
    let mut builder = dcentrald_stratum::work::WorkBuilder::new();
    let mut job: Option<JobTemplate> = None;
    let mut dispatched = false;
    let mut next_work = Instant::now();
    let mut next_state = Instant::now();
    loop {
        anyhow::ensure!(
            !shutdown.is_cancelled(),
            "classic runtime shutdown requested"
        );
        actors.require_running()?;
        while let Ok(event) = status_rx.try_recv() {
            match event {
                StratumStatus::StateChanged(value) => {
                    state.pool.status = format!("{value:?}").to_ascii_lowercase();
                    if matches!(value, StratumState::Disconnected | StratumState::AuthFailed) {
                        uarts.work(|work| {
                            work.invalidate();
                            Ok(())
                        })?;
                        job = None;
                        anyhow::ensure!(!dispatched,
                            "classic pool disconnected after physical work; independent cutoff required");
                    }
                }
                StratumStatus::DifficultyChanged(difficulty) => state.pool.difficulty = difficulty,
                StratumStatus::ShareAccepted { .. } => {
                    state.accepted += 1;
                }
                StratumStatus::ShareRejected { .. } => {
                    state.rejected += 1;
                }
                _ => {}
            }
        }
        while let Ok(incoming) = job_rx.try_recv() {
            if incoming.is_flush_only() {
                uarts.work(|work| {
                    work.invalidate();
                    Ok(())
                })?;
                job = None;
                anyhow::ensure!(
                    !dispatched,
                    "classic upstream work cut requires independent rail cutoff"
                );
                continue;
            }
            builder.set_version_mask(if config.mining.version_rolling {
                incoming.version_mask
            } else {
                0
            });
            uarts.work(|work| work.activate_notify(incoming.work_generation, incoming.clean_jobs))?;
            job = Some(incoming);
            next_work = Instant::now();
        }
        if Instant::now() >= next_work {
            if let Some(job) = &job {
                for &slot in &slots {
                    // Full source-paced health scans take more than one second
                    // even for one board. Wait for this same owner's fresh scan;
                    // bind the returned observation, not a lagging API watch.
                    let health_from = wait_for_health_while_receiving(
                        crash.power.require_work_health_at(Instant::now() + HEALTH_MAX_AGE),
                        receive,
                    )
                    .await?;
                    let health_deadline = health_from + HEALTH_MAX_AGE;
                    let work = builder.next_work(job)?;
                    let prepared: PreparedWork =
                        uarts.work(|owned| owned.ledger.prepare(slot, work))?;
                    let frame = prepared.frame().to_vec();
                    let power = crash.power.clone();
                    uarts
                        .blocking(move |owned| {
                            let backend = owned.backend(slot)?;
                            backend.commit("classic mining work health-bound commit", || {
                                owned.require_geometry(slot)?;
                                anyhow::ensure!(
                                    !power.is_fenced(),
                                    "classic power fenced before UART commit"
                                );
                                anyhow::ensure!(
                                    Instant::now() < health_deadline,
                                    "classic work health expired while waiting for UART commit"
                                );
                                backend
                                    .backend
                                    .send_work(&frame)
                                    .map_err(anyhow::Error::from)
                            })?;
                            // Actual write completion and its metadata publish
                            // are both owned by this counted physical worker.
                            owned.work(|work| work.ledger.commit(prepared))
                        })
                        .await?;
                    dispatched = true;
                }
            }
            next_work = Instant::now() + Duration::from_millis(100);
        }
        receive().await?;
        if Instant::now() >= next_state {
            let health = wait_for_health_while_receiving(
                fresh_reported_health(&mut health_rx, shutdown, Instant::now() + HEALTH_MAX_AGE),
                receive,
            )
            .await?;
            let crc_errors = uarts.crc_errors(&slots)?;
            uarts.work(|work| {
                update_state(
                    &mut state,
                    &health,
                    &observed,
                    &mut work.ledger,
                    crc_errors,
                    started,
                );
                Ok(())
            })?;
            report_tx.send_replace(Some(ClassicApiSnapshot {
                state: state.clone(),
                temperatures_expire_at: health.observed_from + HEALTH_MAX_AGE,
            }));
            next_state = Instant::now() + Duration::from_secs(1);
        }
        tokio::select! {
            _ = shutdown.cancelled() => anyhow::bail!("classic runtime shutdown requested"),
            _ = tokio::time::sleep(RECEIVE_PAUSE) => {}
        }
    }
}

pub(super) async fn run(
    config: DcentraldConfig,
    shutdown: CancellationToken,
    admission: crate::SerialRuntimeDispatchAdmission,
    frequency: u16,
) -> Result<()> {
    validate_config(
        &config,
        admission.board_target(),
        admission.identity(),
        frequency,
    )?;
    let software_closeout_run =
        dcentrald_common::mutation_disposition::capture_software_closeout_run(admission.board_target());
    let liveness = SafetyLiveness::default();
    let (mut watchdog, armed) = SafetyWatchdogOwner::start_before_energizing(
        &config.watchdog,
        Duration::from_secs(180),
        Duration::from_secs(5),
        liveness.clone(),
    )
    .await?;
    armed.require_armed("classic AML native")?;
    let (mut route, mut actors) = watchdog.claim_classic_aml_route_scope(shutdown.clone())?;
    let power =
        match ClassicAmlPowerOwner::acquire_at(Instant::now() + Duration::from_secs(30)).await {
            Ok(owner) => Arc::new(owner),
            Err(error) => {
                watchdog.feed_stop_signal().close_terminal_lock_free();
                return Err(watchdog_reset_pending_error(
                    "classic AML native",
                    format!("retained classic factory/PIC admission failed: {error}"),
                ));
            }
        };
    route.bind_power(power.clone())?;
    let slots = power.physical_chains();
    let first = *slots.first().context("classic retained population empty")? - 1;
    let (execution, terminal) = execution_fence_domain(SerialSessionToken {
        _run_scope: route.serial_scope()?,
        route: ExactSerialRoute::ClassicAml,
        descriptor: SerialSessionDescriptor {
            board_target: TARGET,
            identity: admission.identity(),
            active_slot: first,
            serial_device: UARTS[first as usize].into(),
            configured_chip_count: 126,
            industrial_pll_policy: Some(POLICY),
        },
    });
    let crash = Arc::new(Crash {
        armed: AtomicBool::new(true),
        power,
        serial: terminal,
        feed: watchdog.feed_stop_signal(),
        shutdown: shutdown.clone(),
    });
    let crash_drop = CrashDrop(crash.clone());
    let registry = CRASH.get_or_init(|| Mutex::new(None));
    {
        let mut registered = registry
            .lock()
            .map_err(|_| anyhow::anyhow!("classic crash registry poisoned"))?;
        anyhow::ensure!(
            registered.as_ref().and_then(Weak::upgrade).is_none(),
            "classic runtime already owns crash custody"
        );
        *registered = Some(Arc::downgrade(&crash));
    }
    let uarts = Arc::new(Uarts::default());
    let result = tokio::select! {
        _ = shutdown.cancelled() => Err(anyhow::anyhow!("classic runtime shutdown requested")),
        result = mining(&config, &shutdown, &mut watchdog, &route, &mut actors,
            &crash, &uarts, execution, frequency, liveness) => result,
    };
    shutdown.cancel();
    actors.request_stop();
    crash.power.fence();
    let mut serial = crash.serial.clone().revoke();
    // Budget publication and serial/API revocation precede independent GPIO
    // cutoff. Never wait on a UART kernel call before cutting the shared rail.
    let request = match watchdog.request_teardown_budget() {
        Ok(request) => request,
        Err(error) => {
            // Missing budget authority forbids Disarm, but cannot suppress
            // the actual hardware cleanup. Stop feed admission synchronously.
            crash.feed.close_terminal_lock_free();
            let _ = route
                .close_api_at(Instant::now() + Duration::from_secs(2))
                .await;
            let _ = crash
                .power
                .close_at(Instant::now() + Duration::from_secs(26))
                .await;
            crash.stop();
            return Err(watchdog_reset_pending_error(
                "classic AML native",
                format!("watchdog could not issue terminal budget: {error:#}"),
            ));
        }
    };
    let closeout = async {
        let (budget, teardown_ack) = request.into_parts();
        let view = budget.view();
        let deadline = view.deadline(TeardownStage::CleanupComplete);
        let api_result = route
            .close_api_at(view.deadline(TeardownStage::CutoffStart))
            .await;
        // A failed API drain still cannot skip physical cutoff.
        let controls = crash.power.close_at(deadline).await;
        watchdog
            .observe_teardown_admission(teardown_ack, &view)
            .await
            .map_err(anyhow::Error::msg)?;
        let api = api_result?;
        let serial_receipt = loop {
            match serial.try_wait_for_commit_fence() {
                ExecutionFenceTryWait::Fenced(receipt) => {
                    break SerialExecutionBarrierReceipt::from_receipt(receipt)
                }
                ExecutionFenceTryWait::Pending(pending) => serial = pending,
            }
            anyhow::ensure!(
                Instant::now() < deadline,
                "classic serial physical commit did not quiesce"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        };
        uarts.close_until(deadline).await?;
        let actor_receipt = actors.close_until(deadline).await?;
        let teardown = budget.begin_disarm_at(Instant::now())?;
        let permit = WatchdogDisarmPermit::from_classic_aml_manifest(
            ClassicAmlWatchdogShutdownManifest::new(
                route,
                api,
                serial_receipt,
                controls,
                actor_receipt,
                view,
                teardown,
            ),
        )?;
        watchdog
            .disarm_and_join(permit, DEFAULT_WATCHDOG_STOP_TIMEOUT)
            .await
    }
    .await;
    match closeout {
        Ok(receipt) => {
            crash.armed.store(false, Ordering::SeqCst);
            drop(crash_drop);
            match result {
                Ok(()) => crate::daemon::publish_orderly_software_closeout(software_closeout_run, &receipt),
                Err(error) => Err(terminal_safe_off_error(error, receipt)),
            }
        }
        Err(error) => {
            crash.stop();
            Err(watchdog_reset_pending_error(
                "classic AML native",
                format!(
                    "{}; terminal closeout: {error:#}",
                    result.err().map(|e| format!("{e:#}")).unwrap_or_default()
                ),
            ))
        }
    }
}

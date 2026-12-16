//! Default API-server bring-up shared by every non-`Daemon` mining mode.
//!
//! Originally lived in `main.rs::spawn_proxy_mode_api` (W2.1). Hoisted here
//! so the [`crate::runtime::MiningRuntime`] trait can reference it from a
//! default method, closing .
//!
//! The function constructs a minimal `AppState` (per
//! `dcentrald_api::build_minimal_app_state`) and spawns the CGMiner TCP
//! server on `:4028` plus the HTTP/REST/WebSocket server on `:8080`. It is
//! safe to call from any mode that doesn't already construct its own
//! `AppState` from live telemetry channels.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};

use anyhow::Result;
use tokio_util::sync::CancellationToken;
use tracing::{error, info, warn};

use dcentrald_hal::platform::HardwareMutationGate;

use crate::config::DcentraldConfig;

/// Process-level one-shot gRPC snapshot hub shared across all seven production
/// API start sites (WP-37). `dcentrald_api_grpc::install_runtime_snapshot_rx`
/// is one-shot; installing a single hub watch receiver once allows idle-to-live
/// transitions and standalone runtimes to publish and withdraw snapshots cleanly.
static GRPC_SNAPSHOT_HUB: OnceLock<
    tokio::sync::watch::Sender<Option<dcentrald_api_grpc::GrpcRuntimeSnapshot>>,
> = OnceLock::new();
static GRPC_SNAPSHOT_OWNER_GEN: AtomicU64 = AtomicU64::new(0);
static GRPC_LISTENER_STARTED: AtomicBool = AtomicBool::new(false);

fn ensure_grpc_snapshot_hub(
) -> &'static tokio::sync::watch::Sender<Option<dcentrald_api_grpc::GrpcRuntimeSnapshot>> {
    GRPC_SNAPSHOT_HUB.get_or_init(|| {
        let (tx, rx) = tokio::sync::watch::channel::<
            Option<dcentrald_api_grpc::GrpcRuntimeSnapshot>,
        >(None);
        dcentrald_api_grpc::install_runtime_snapshot_rx(rx);
        tx
    })
}

struct GrpcSnapshotOwnerGuard {
    owner_gen: u64,
    tx: &'static tokio::sync::watch::Sender<Option<dcentrald_api_grpc::GrpcRuntimeSnapshot>>,
}

impl GrpcSnapshotOwnerGuard {
    fn claim() -> Self {
        let tx = ensure_grpc_snapshot_hub();
        let owner_gen = GRPC_SNAPSHOT_OWNER_GEN.fetch_add(1, Ordering::AcqRel) + 1;
        Self { owner_gen, tx }
    }

    fn is_current_owner(&self) -> bool {
        GRPC_SNAPSHOT_OWNER_GEN.load(Ordering::Acquire) == self.owner_gen
    }

    fn publish(&self, snapshot: dcentrald_api_grpc::GrpcRuntimeSnapshot) -> bool {
        if !self.is_current_owner() {
            return false;
        }
        self.tx.send(Some(snapshot)).is_ok()
    }

    fn withdraw(&self) {
        if self.is_current_owner() {
            let _ = self.tx.send(None);
        }
    }
}

impl Drop for GrpcSnapshotOwnerGuard {
    fn drop(&mut self) {
        self.withdraw();
    }
}

struct GrpcListenerGuard;

impl Drop for GrpcListenerGuard {
    fn drop(&mut self) {
        GRPC_LISTENER_STARTED.store(false, Ordering::Release);
    }
}

/// Inputs for the single shared daemon-side API startup path (WP-37).
///
/// Every production API start site — standard daemon, idle daemon, proxy/hybrid,
/// active serial, BM1391, BM1396, and classic AML — composes REST/CGMiner,
/// owned notifications, live stats forwarding, and opt-in gRPC reads through
/// [`start_runtime_api_stack`].
pub(crate) struct RuntimeApiStartup {
    pub config: DcentraldConfig,
    pub app_state: Arc<dcentrald_api::AppState>,
    pub shutdown: CancellationToken,
    pub reload_path: Option<String>,
    pub has_live_state: bool,
    pub has_external_stats_producer: bool,
    pub command_sink: Option<Arc<dyn dcentrald_api::mqtt::MqttCommandSink>>,
    pub board_target_hint: Option<String>,
}

fn resolve_grpc_chip_family(config: &DcentraldConfig, board_target_hint: Option<&str>) -> String {
    config
        .mining
        .serial_chip_type
        .clone()
        .or_else(|| {
            config
                .mining
                .model
                .as_deref()
                .and_then(crate::model::model_chip_label)
                .map(str::to_string)
        })
        .or_else(|| {
            board_target_hint
                .and_then(crate::model::board_target_chip_label)
                .map(str::to_string)
        })
        .or_else(|| {
            std::fs::read_to_string("/etc/dcentos-board-target")
                .ok()
                .and_then(|raw| crate::model::board_target_chip_label(raw.trim()).map(str::to_string))
        })
        .unwrap_or_default()
}

/// Single shared daemon-side API startup entry (WP-37).
///
/// Polls the prepared notification stack, optional live stats producer, and
/// opt-in gRPC read publisher + listener inside the retained HTTP listener task
/// via [`dcentrald_api::start_api_servers_with_auxiliary`], preserving the exact
/// two-listener `(cgminer, http)` handle contract.
pub(crate) async fn start_runtime_api_stack(
    startup: RuntimeApiStartup,
) -> Result<(tokio::task::JoinHandle<()>, tokio::task::JoinHandle<()>)> {
    let RuntimeApiStartup {
        config,
        app_state,
        shutdown,
        reload_path,
        has_live_state,
        has_external_stats_producer,
        command_sink,
        board_target_hint,
    } = startup;

    let mac = std::fs::read_to_string("/sys/class/net/eth0/address")
        .unwrap_or_default()
        .trim()
        .to_string();
    let prepared_notifications = crate::runtime::notifications::prepare_notification_stack(
        crate::runtime::notifications::RuntimeNotificationConfig::from_config(&config),
        reload_path,
        mac,
        config.general.hostname.clone(),
        app_state.stats_tx.clone(),
        app_state.mining_sync_tx.clone(),
        shutdown.clone(),
        command_sink,
    );

    let live_stats_state_rx = (has_live_state && !has_external_stats_producer)
        .then(|| app_state.state_rx.clone());
    let live_stats_power_rx = app_state.power_rx.clone();
    let live_stats_tx = app_state.stats_tx.clone();
    let live_stats_shutdown = shutdown.clone();

    let grpc_enabled = config.api.grpc.enabled;
    let grpc_addr_str = format!("{}:{}", config.api.grpc.bind, config.api.grpc.port);
    let grpc_reflection_enabled = config.api.grpc.reflection;
    let grpc_home_mode =
        dcentrald_api::OperatingMode::from_config_str(&config.mode.active).is_home();
    let grpc_chip_family = resolve_grpc_chip_family(&config, board_target_hint.as_deref());
    let grpc_home_cap_pwm = config.thermal.fan_max_pwm as u32;
    let grpc_tuner = crate::daemon::grpc_tuner_snapshot_from_config(&config.autotune.mode);
    let grpc_platform_marker = config
        .mining
        .model
        .clone()
        .or_else(|| board_target_hint.clone())
        .unwrap_or_else(|| {
            app_state
                .hardware_info
                .lock()
                .map(|hw| hw.control_board.clone())
                .unwrap_or_else(|_| "unknown".to_string())
        });
    let grpc_state_rx = app_state.state_rx.clone();
    let grpc_shutdown = shutdown.clone();
    // Install the one-shot hub receiver up front when gRPC is enabled so reads
    // deterministically map to UNAVAILABLE until a live state owner publishes.
    if grpc_enabled {
        let _ = ensure_grpc_snapshot_hub();
    }

    let auxiliary = async move {
        let notifications_fut = prepared_notifications.run();

        let stats_fut = async move {
            if let Some(state_rx) = live_stats_state_rx {
                crate::runtime::notifications::run_live_stats_producer(
                    state_rx,
                    live_stats_power_rx,
                    live_stats_tx,
                    live_stats_shutdown,
                )
                .await;
            }
        };

        let grpc_chip_family_pub = grpc_chip_family.clone();
        let grpc_pub_fut = async move {
            if !grpc_enabled || !has_live_state {
                return;
            }
            let guard = GrpcSnapshotOwnerGuard::claim();
            let mut state_rx = grpc_state_rx;
            loop {
                let snapshot = {
                    let state = state_rx.borrow_and_update();
                    crate::daemon::build_grpc_runtime_snapshot(
                        &state,
                        &grpc_platform_marker,
                        &grpc_chip_family_pub,
                        grpc_home_cap_pwm,
                        grpc_tuner.clone(),
                    )
                };
                if !guard.publish(snapshot) {
                    break;
                }
                tokio::select! {
                    _ = grpc_shutdown.cancelled() => break,
                    changed = state_rx.changed() => {
                        if changed.is_err() {
                            break;
                        }
                    }
                }
            }
            guard.withdraw();
        };

        let grpc_server_fut = async move {
            if !grpc_enabled {
                return;
            }
            match grpc_addr_str.parse::<std::net::SocketAddr>() {
                Ok(addr) => {
                    if GRPC_LISTENER_STARTED
                        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                        .is_err()
                    {
                        return;
                    }
                    let _listener_guard = GrpcListenerGuard;
                    info!(
                        addr = %grpc_addr_str,
                        reflection = grpc_reflection_enabled,
                        "starting dcentrald-api-grpc listener inside owned API task"
                    );
                    if let Err(err) = dcentrald_api_grpc::serve(
                        addr,
                        grpc_home_mode,
                        grpc_chip_family,
                        grpc_reflection_enabled,
                    )
                    .await
                    {
                        error!(error = %err, "dcentrald-api-grpc server exited with error");
                    }
                }
                Err(err) => {
                    error!(
                        addr = %grpc_addr_str,
                        error = %err,
                        "invalid [api.grpc] bind/port — gRPC server NOT started"
                    );
                }
            }
        };

        tokio::join!(notifications_fut, stats_fut, grpc_pub_fut, grpc_server_fut);
    };

    dcentrald_api::start_api_servers_with_auxiliary(app_state, auxiliary)
        .await
        .map_err(Into::into)
}

/// Route-admitted API identity. Construction belongs to the hardware route;
/// the API cannot mint this from a presentation string or mutable config.
#[derive(Debug, Clone)]
pub(crate) struct AdmittedApiHardwareIdentity {
    pub control_board_label: String,
    pub chip_type_label: String,
    pub identification: dcentrald_api::HardwareIdentification,
}

/// Build a minimal AppState and spawn the dashboard / CGMiner API servers.
///
/// Used by `--stratum-proxy`, `--s19j-hybrid`, `--tap-mode`,
/// `--serial-mining` (idle path), and `--stock-fpga`. All of these own
/// their hardware state outside of `Daemon::run()`, but the dashboard and
/// `pyasic`-style monitoring still need to bind `:8080` + `:4028`. Returns
/// the CGMiner + HTTP `JoinHandle`s so the caller can explicitly own their
/// lifetime. Dropping a Tokio handle detaches its still-running task.
///
/// Errors are fatal — the dashboard not coming up is a deploy-rollback
/// condition for proxy / hybrid mode, since the operator's only
/// indication that the daemon is alive is the API.
pub async fn spawn_proxy_mode_api(
    config: DcentraldConfig,
    runtime_mode: dcentrald_api::RuntimeHealthMode,
    runtime_health_rx: Option<tokio::sync::watch::Receiver<dcentrald_api::RuntimeHealthSnapshot>>,
    shutdown: tokio_util::sync::CancellationToken,
) -> Result<(tokio::task::JoinHandle<()>, tokio::task::JoinHandle<()>)> {
    spawn_proxy_mode_api_with_state(config, runtime_mode, runtime_health_rx, None, shutdown).await
}

/// Variant of [`spawn_proxy_mode_api`] that shares mutation admission with a
/// hardware-owning mining runtime.
///
/// The supplied gate is installed into the API's [`dcentrald_api::AppState`]
/// by identity. This lets the mining owner close and drain API hardware calls
/// before safe-off. The legacy wrapper remains open-by-default for modes that
/// do not supply an ownership domain.
pub async fn spawn_proxy_mode_api_with_hardware_mutation_gate(
    config: DcentraldConfig,
    runtime_mode: dcentrald_api::RuntimeHealthMode,
    runtime_health_rx: Option<tokio::sync::watch::Receiver<dcentrald_api::RuntimeHealthSnapshot>>,
    hardware_mutation_gate: HardwareMutationGate,
    shutdown: tokio_util::sync::CancellationToken,
) -> Result<(tokio::task::JoinHandle<()>, tokio::task::JoinHandle<()>)> {
    spawn_proxy_mode_api_with_state_and_hardware_mutation_gate(
        config,
        runtime_mode,
        runtime_health_rx,
        None,
        hardware_mutation_gate,
        shutdown,
    )
    .await
}

/// Variant of [`spawn_proxy_mode_api`] that also accepts a live `MinerState`
/// receiver published by the mining mode itself.
///
/// When `external_state_rx` is `Some`, the dashboard / CGMiner API serve that
/// receiver, so `/api/status` reflects real hashrate, per-chain
/// (per-dsPIC) `ChainState`, and accepted/rejected shares. This is what the
/// `--s19j-hybrid` standalone path uses so its dashboard is no longer blank.
/// When `None`, behaviour is identical to the original
/// `spawn_proxy_mode_api` (static default-empty `MinerState`).
///
/// Purely additive + fail-closed: a missing/empty receiver only makes the
/// dashboard show zeros — it never blocks API bring-up or mining.
pub async fn spawn_proxy_mode_api_with_state(
    config: DcentraldConfig,
    runtime_mode: dcentrald_api::RuntimeHealthMode,
    runtime_health_rx: Option<tokio::sync::watch::Receiver<dcentrald_api::RuntimeHealthSnapshot>>,
    external_state_rx: Option<tokio::sync::watch::Receiver<dcentrald_api::MinerState>>,
    shutdown: tokio_util::sync::CancellationToken,
) -> Result<(tokio::task::JoinHandle<()>, tokio::task::JoinHandle<()>)> {
    spawn_proxy_mode_api_with_state_and_hardware_mutation_gate(
        config,
        runtime_mode,
        runtime_health_rx,
        external_state_rx,
        HardwareMutationGate::new_open(),
        shutdown,
    )
    .await
}

/// Fully owned proxy-mode API variant with live state and shared mutation
/// admission supplied by the mining runtime.
pub async fn spawn_proxy_mode_api_with_state_and_hardware_mutation_gate(
    config: DcentraldConfig,
    runtime_mode: dcentrald_api::RuntimeHealthMode,
    runtime_health_rx: Option<tokio::sync::watch::Receiver<dcentrald_api::RuntimeHealthSnapshot>>,
    external_state_rx: Option<tokio::sync::watch::Receiver<dcentrald_api::MinerState>>,
    hardware_mutation_gate: HardwareMutationGate,
    shutdown: tokio_util::sync::CancellationToken,
) -> Result<(tokio::task::JoinHandle<()>, tokio::task::JoinHandle<()>)> {
    spawn_proxy_mode_api_with_identity(
        config,
        runtime_mode,
        runtime_health_rx,
        external_state_rx,
        hardware_mutation_gate,
        false,
        None,
        None,
        shutdown,
    )
    .await
}

/// Fully owned proxy-mode API with an explicit, route-admitted control-board
/// identity. Standalone hardware runtimes use this when `RuntimeHealthMode`
/// alone is too coarse to identify the SoC (for example AM3-BB is Native but
/// physically AM335x, not Zynq).
pub async fn spawn_proxy_mode_api_with_state_gate_and_identity(
    config: DcentraldConfig,
    runtime_mode: dcentrald_api::RuntimeHealthMode,
    runtime_health_rx: Option<tokio::sync::watch::Receiver<dcentrald_api::RuntimeHealthSnapshot>>,
    external_state_rx: Option<tokio::sync::watch::Receiver<dcentrald_api::MinerState>>,
    hardware_mutation_gate: HardwareMutationGate,
    identity: AdmittedApiHardwareIdentity,
    shutdown: tokio_util::sync::CancellationToken,
) -> Result<(tokio::task::JoinHandle<()>, tokio::task::JoinHandle<()>)> {
    spawn_proxy_mode_api_with_identity(
        config,
        runtime_mode,
        runtime_health_rx,
        external_state_rx,
        hardware_mutation_gate,
        true,
        Some(identity),
        None,
        shutdown,
    )
    .await
}

/// Observation-only API without asserted hardware identity. Used when an AM3
/// CLI request is disabled or exact route admission fails: management remains
/// reachable, but neither persistent API mutation nor a fabricated board label
/// is allowed.
pub async fn spawn_observer_only_api_with_state_and_hardware_mutation_gate(
    config: DcentraldConfig,
    runtime_mode: dcentrald_api::RuntimeHealthMode,
    runtime_health_rx: Option<tokio::sync::watch::Receiver<dcentrald_api::RuntimeHealthSnapshot>>,
    external_state_rx: Option<tokio::sync::watch::Receiver<dcentrald_api::MinerState>>,
    hardware_mutation_gate: HardwareMutationGate,
    shutdown: tokio_util::sync::CancellationToken,
) -> Result<(tokio::task::JoinHandle<()>, tokio::task::JoinHandle<()>)> {
    spawn_proxy_mode_api_with_identity(
        config,
        runtime_mode,
        runtime_health_rx,
        external_state_rx,
        hardware_mutation_gate,
        true,
        None,
        None,
        shutdown,
    )
    .await
}

fn fallback_hardware_labels(
    observer_only: bool,
    runtime_mode: dcentrald_api::RuntimeHealthMode,
    serial_chip_type: Option<&str>,
    configured_model: Option<&str>,
) -> (String, String) {
    if observer_only {
        return ("Unknown".to_string(), "Unknown".to_string());
    }
    (
        format!("DCENT_OS ({} mode)", runtime_mode.as_str()),
        serial_chip_type
            .or(configured_model)
            .unwrap_or("Proxied")
            .to_string(),
    )
}

/// Initial idle API with the immutable image's declared target. This is
/// configuration identity only: no ASIC, rail, or topology was measured.
pub(crate) async fn spawn_initial_idle_api(
    config: DcentraldConfig,
    board_target: &str,
    shutdown: tokio_util::sync::CancellationToken,
) -> Result<(tokio::task::JoinHandle<()>, tokio::task::JoinHandle<()>)> {
    let chip = match board_target {
        "am2-s17p" | "am2-s17plus" | "am2-t17" | "am2-t17plus" => "BM1397",
        "am2-t17e" | "am2-s17e" => "BM1396",
        "am2-s19pro" | "am2-s19" | "am2-t19" | "am2-s19a" | "am2-s19plus" => "BM1398",
        "am1-s9" | "am1-s9i" | "am1-s9j" => "BM1387",
        "am1-s9se" | "am1-s9k" => "BM1393",
        "am1-s15" | "am1-t15" => "BM1391",
        "am3-s21" => "BM1368",
        "am3-s21pro" | "am3-s21xp" => "BM1370",
        "am3-s19xp" | "am3-s19jxp" => "BM1366",
        "am2-s19j" | "am3-s19jproa" | "am3-s19jproplus" | "am3-s19jpro-aml" => "BM1362",
        _ => anyhow::bail!("no initial idle API composition for {board_target}"),
    };
    let identity = AdmittedApiHardwareIdentity {
        control_board_label: format!("{board_target} (image declaration)"),
        chip_type_label: chip.to_string(),
        identification: dcentrald_api::HardwareIdentification::from_evidence(
            vec![
                dcentrald_api::HardwareIdentityEvidence::declared_asic_board_target(
                    board_target,
                    chip,
                ),
            ],
            Some("Initial idle image declaration; ASIC detection has not run".to_string()),
        ),
    };
    spawn_proxy_mode_api_with_identity(
        config,
        dcentrald_api::RuntimeHealthMode::Native,
        None,
        None,
        HardwareMutationGate::new_closed(),
        false,
        Some(identity),
        None,
        shutdown,
    )
    .await
}

/// Exact S23e initial management has a passive Zynq XADC source.
/// Authentication and setup use the existing idle surface.
#[cfg(target_os = "linux")]
pub(crate) async fn spawn_s23e_idle_api(
    config: DcentraldConfig,
    shutdown: tokio_util::sync::CancellationToken,
) -> Result<(tokio::task::JoinHandle<()>, tokio::task::JoinHandle<()>)> {
    use dcentrald_api::{
        ControlBoardTemperatureSample, DeclaredIdentitySource, HardwareIdentification,
        HardwareIdentityClaim, HardwareIdentityEvidence, HardwareIdentityEvidenceSource,
    };

    let board_target = crate::s23e_u2h_memory_evidence::BOARD_TARGET;
    let identity = AdmittedApiHardwareIdentity {
        control_board_label: format!("{board_target} (image declaration)"),
        chip_type_label: "Unknown".to_string(),
        identification: HardwareIdentification::from_evidence(
            vec![HardwareIdentityEvidence {
                claim: HardwareIdentityClaim::ControlBoard,
                source: HardwareIdentityEvidenceSource::Declared(DeclaredIdentitySource::BoardTarget),
                source_value: board_target.to_string(),
                resolved_value: "Zynq U2H".to_string(),
                composition: None,
            }],
            Some("Initial S23e image declaration. ASIC detection and cooling ownership are unavailable.".to_string()),
        ),
    };
    let (tx, rx) = tokio::sync::watch::channel(None);
    let handles = spawn_proxy_mode_api_with_identity(
        config,
        dcentrald_api::RuntimeHealthMode::Native,
        None,
        None,
        HardwareMutationGate::new_closed(),
        false,
        Some(identity),
        Some(rx),
        shutdown.clone(),
    )
    .await?;
    tokio::spawn(async move {
        let mut cadence = tokio::time::interval(std::time::Duration::from_secs(2));
        cadence.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                _ = shutdown.cancelled() => break,
                _ = tx.closed() => break,
                _ = cadence.tick() => {}
            }
            let sampled_at = std::time::Instant::now();
            let sample = tokio::task::spawn_blocking(dcentrald_hal::xadc::Xadc::read_temp)
                .await
                .ok()
                .and_then(Result::ok)
                .map(|temp_c| ControlBoardTemperatureSample { temp_c, sampled_at });
            tx.send_replace(sample);
        }
    });
    Ok(handles)
}

async fn spawn_proxy_mode_api_with_identity(
    config: DcentraldConfig,
    runtime_mode: dcentrald_api::RuntimeHealthMode,
    runtime_health_rx: Option<tokio::sync::watch::Receiver<dcentrald_api::RuntimeHealthSnapshot>>,
    external_state_rx: Option<tokio::sync::watch::Receiver<dcentrald_api::MinerState>>,
    hardware_mutation_gate: HardwareMutationGate,
    observer_only: bool,
    admitted_identity: Option<AdmittedApiHardwareIdentity>,
    control_board_temperature_rx: Option<tokio::sync::watch::Receiver<Option<dcentrald_api::ControlBoardTemperatureSample>>>,
    shutdown: tokio_util::sync::CancellationToken,
) -> Result<(tokio::task::JoinHandle<()>, tokio::task::JoinHandle<()>)> {
    let api_config = dcentrald_api::ApiConfig {
        cgminer_port: config.api.cgminer_port,
        http_port: config.api.http_port,
        http_bind: config.api.http_bind.clone(),
        websocket_enabled: config.api.websocket,
        websocket_tickets: config.api.websocket_tickets,
        cgminer_bind_lan: config.api.cgminer_bind_lan,
        cgminer_lan_writes: config.api.cgminer_lan_writes,
        metrics_require_auth: config.api.metrics_require_auth,
        // W13.D1: dev-mode boot-timeline gate. See ApiConfig docs.
        expose_boot_timeline: config.api.expose_boot_timeline,
        observer_only,
    };
    let mode = dcentrald_api::OperatingMode::from_config_str(&config.mode.active);
    let firmware_version = std::fs::read_to_string("/etc/dcentos-version")
        .unwrap_or_else(|_| env!("CARGO_PKG_VERSION").to_string())
        .trim()
        .to_string();
    let pool_protocol = config
        .pool
        .protocol
        .clone()
        .unwrap_or_else(|| "sv1".to_string());
    let fallback_labels = fallback_hardware_labels(
        observer_only,
        runtime_mode,
        config.mining.serial_chip_type.as_deref(),
        config.mining.model.as_deref(),
    );
    let has_live_state = external_state_rx.is_some();
    let inputs = dcentrald_api::MinimalAppStateInputs {
        api_config,
        pool_url: config.pool.url.clone(),
        pool_protocol,
        mode,
        firmware_version,
        // Minimal/proxy API state has no live fan command proof. Seed unknown
        // as 0 so the dashboard does not infer quiet from PWM without tach.
        fan_pwm: 0,
        network_block: config.network_block.clone(),
        profile_path: config.autotuner.profile_path.clone(),
        control_board_label: admitted_identity
            .as_ref()
            .map(|identity| identity.control_board_label.clone())
            .unwrap_or_else(|| fallback_labels.0.clone()),
        chip_type_label: admitted_identity
            .as_ref()
            .map(|identity| identity.chip_type_label.clone())
            .unwrap_or_else(|| fallback_labels.1.clone()),
        external_state_rx,
    };
    if let Some(rx) = runtime_health_rx {
        if !dcentrald_api::install_runtime_health_rx(rx) {
            warn!(
                mode = runtime_mode.as_str(),
                "runtime health channel already installed; keeping existing publisher"
            );
        }
    }
    let mut app_state = dcentrald_api::build_minimal_app_state_with_hardware_mutation_gate(
        inputs,
        hardware_mutation_gate,
    );
    std::sync::Arc::get_mut(&mut app_state)
        .expect("new minimal API state is uniquely owned")
        .control_board_temperature_rx = control_board_temperature_rx;
    if let Some(identity) = admitted_identity {
        let mut hardware = app_state
            .hardware_info
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        hardware.identification = identity.identification;
    }

    let cgminer_port = config.api.cgminer_port;
    let http_port = config.api.http_port;
    let board_target_hint = app_state
        .hardware_info
        .lock()
        .ok()
        .and_then(|hw| hw.identification.declared_board_target().map(str::to_string));
    let command_sink = if observer_only {
        None
    } else {
        Some(dcentrald_api::rest::app_state_mqtt_command_sink(
            app_state.clone(),
        ))
    };

    #[cfg(all(test, target_os = "linux"))]
    initial_idle_api_tests::observe_app_state(&app_state);

    match start_runtime_api_stack(RuntimeApiStartup {
        config,
        app_state,
        shutdown,
        reload_path: None,
        has_live_state,
        has_external_stats_producer: false,
        command_sink,
        board_target_hint,
    })
    .await
    {
        Ok((cg, http)) => {
            info!(
                cgminer_port,
                http_port,
                mode = runtime_mode.as_str(),
                "API servers online (proxy/hybrid mode) — dashboard on :{}, CGMiner API on :{}",
                http_port,
                cgminer_port,
            );
            Ok((cg, http))
        }
        Err(e) => {
            error!(
                error = %e,
                mode = runtime_mode.as_str(),
                "Failed to start API servers in proxy/hybrid mode — dashboard will be unreachable"
            );
            Err(e)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::fallback_hardware_labels;

    #[test]
    fn observer_fallback_never_asserts_configured_hardware_identity() {
        let labels = fallback_hardware_labels(
            true,
            dcentrald_api::RuntimeHealthMode::Native,
            Some("BM1362"),
            Some("S19j Pro"),
        );
        assert_eq!(labels, ("Unknown".to_string(), "Unknown".to_string()));

        let labels = fallback_hardware_labels(
            false,
            dcentrald_api::RuntimeHealthMode::Native,
            Some("BM1362"),
            Some("S19j Pro"),
        );
        assert_eq!(labels.1, "BM1362");
    }

    /// WP-37: Census every executable production API start site across the
    /// daemon crate. All seven production start sites (standard daemon, idle
    /// daemon, proxy/hybrid, active serial, BM1391, BM1396, classic AML) must
    /// flow through `start_runtime_api_stack`, which owns notifications,
    /// live stats forwarding, and opt-in gRPC inside the retained HTTP task.
    /// Reject any raw `dcentrald_api::start_api_servers` bypass or duplicate
    /// `dcentrald_api_grpc::serve` listener outside `runtime/api.rs`.
    #[test]
    fn every_api_start_spawns_notification_stack() {
        let strip_test_and_comments = |src: &str| -> String {
            let mut out = Vec::new();
            let lines: Vec<&str> = src.lines().collect();
            let mut i = 0usize;
            while i < lines.len() {
                let line = lines[i];
                if line.trim().starts_with("//") {
                    i += 1;
                    continue;
                }
                if line == "#[cfg(test)]"
                    && i + 1 < lines.len()
                    && lines[i + 1].starts_with("mod ")
                {
                    let mod_line = lines[i + 1];
                    i += 2;
                    if mod_line.trim_end().ends_with(';') {
                        continue;
                    }
                    while i < lines.len() && lines[i] != "}" {
                        i += 1;
                    }
                    if i < lines.len() {
                        i += 1;
                    }
                    continue;
                }
                out.push(line);
                i += 1;
            }
            out.join("\n")
        };

        let runtime_api = strip_test_and_comments(include_str!("api.rs"));
        let daemon = strip_test_and_comments(include_str!("../daemon.rs"));
        let main_rs = strip_test_and_comments(include_str!("../main.rs"));
        let serial = strip_test_and_comments(include_str!("../serial_mining.rs"));
        let bm1391 = strip_test_and_comments(include_str!("../bm1391_mining.rs"));
        let bm1396 = strip_test_and_comments(include_str!("../bm1396_mining.rs"));
        let classic = strip_test_and_comments(include_str!("../serial_mining/classic_aml_runtime.rs"));

        // Shared composition wires notifications, gRPC read publisher, and auxiliary API start.
        assert!(runtime_api.contains("prepare_notification_stack("));
        assert!(runtime_api.contains("dcentrald_api::start_api_servers_with_auxiliary("));
        assert!(runtime_api.contains("dcentrald_api_grpc::install_runtime_snapshot_rx("));
        assert!(runtime_api.contains("dcentrald_api_grpc::serve("));
        assert_eq!(
            runtime_api.matches("dcentrald_api_grpc::serve(").count(),
            1,
            "exactly one production gRPC listener serve site is permitted"
        );
        assert!(
            !main_rs.contains("dcentrald_api_grpc::serve("),
            "main.rs must not spawn a second independent gRPC listener"
        );

        // Zero direct bypasses to `dcentrald_api::start_api_servers(` in any production owner.
        for (name, body) in [
            ("runtime/api.rs", &runtime_api),
            ("daemon.rs", &daemon),
            ("serial_mining.rs", &serial),
            ("bm1391_mining.rs", &bm1391),
            ("bm1396_mining.rs", &bm1396),
            ("classic_aml_runtime.rs", &classic),
        ] {
            assert!(
                !body.contains("dcentrald_api::start_api_servers("),
                "{name} bypasses the unified start_runtime_api_stack helper"
            );
        }

        // Exact 7-site production census (2 in daemon.rs + 1 each in the 5 other owners).
        assert_eq!(
            daemon.matches("start_runtime_api_stack(").count(),
            2,
            "daemon.rs must route both idle and standard starts through start_runtime_api_stack"
        );
        for (name, body) in [
            ("runtime/api.rs", &runtime_api),
            ("serial_mining.rs", &serial),
            ("bm1391_mining.rs", &bm1391),
            ("bm1396_mining.rs", &bm1396),
            ("classic_aml_runtime.rs", &classic),
        ] {
            let expected = if name == "runtime/api.rs" { 2 } else { 1 };
            assert_eq!(
                body.matches("start_runtime_api_stack(").count(),
                expected,
                "{name} must invoke start_runtime_api_stack cleanly"
            );
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
#[path = "initial_idle_api_tests.rs"]
mod initial_idle_api_tests;

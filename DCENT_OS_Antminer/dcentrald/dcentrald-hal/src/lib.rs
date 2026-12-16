//! Hardware Abstraction Layer (HAL) for dcentrald.
//!
//! Provides safe Rust wrappers around Linux hardware interfaces used to
//! control Antminer hardware. This crate has NO dependencies on other
//! dcentrald crates -- it is pure hardware access.
//!
//! Modules:
//! - `uio`              - UIO device: open, mmap, IRQ wait (foundation of BraiinsOS FPGA access)
//! - `fpga_chain`       - BraiinsOS FPGA chain register blocks (common, cmd, work-rx, work-tx)
//! - `i2c`              - I2C bus: open /dev/i2c-N, ioctl, read/write
//! - `gpio`             - AXI GPIO: direct register access for plug detect + board reset
//! - `fan`              - Fan PWM controller (7-bit PWM, 7-bit tach)
//! - `watchdog`         - /dev/watchdog open, periodic kick
//! - `xadc`             - XADC IIO sysfs: die temp, VCCINT, VCCAUX
//! - `led`              - LED control via GPIO output register
//! - `platform`         - Platform trait and auto-detection (Zynq S9/S19, Amlogic, BeagleBone)
//! - `platform::config` - Runtime platform config (replaces hardcoded S9 constants)
//! - `epic_umc_psu_v1` - pure, non-dispatching ePIC UMC proprietary PSU-v1 telemetry decoder
//! - `serial`           - Standard Linux serial port with custom baud rate support
//! - `serial_chain`     - Serial-based chain transport (NS16550A UART backend for ASIC comms)
//! - `psu`              - APW PSU controller via I2C bus 1 (PMBus-like protocol, watchdog)
//! - `psu_apw12_smbus`  - APW12 SMBus opcode driver for CV1835/AM335x BB/Amlogic S19j Pro (NOT for Zynq am2 — that uses `psu::Apw121215a`). SET_VOLTAGE is refused until the millivolt LSB is bound.
//! - `psu_apw12_plus`   - quarantined APW12+ register-model evidence and exact framed-protocol builders; no production constructor.
//! - `psu_apw9`         - fail-closed APW9 framed-I²C host codec (Toolbox port; no SET, no I²C).
//! - `psu_routing`      - fail-closed APW8 routing row (no SET voltage; opcode/LSB unbound).
//! - `psu_apw_uart_tunnel` - APW121215f framed UART-tunnel driver for the AM335x BB S19j Pro on S19J_IO_BOARD_V2_0 (the `a lab unit` unit). DIFFERENT framing from `psu_apw12_smbus`. Frame format LIVE-CONFIRMED (2026-05-12 ftrace on `a lab unit`); calibration read + watchdog-disable opcodes Ghidra-confirmed (2026-05-31); set-voltage payload still TODO.
//! - `stock_fpga`       - Stock Bitmain FPGA register access (/dev/axi_fpga_dev, 352-byte flat space)
//! - `stock_fpga_iic`   - Stock FPGA PIC I2C via IIC_COMMAND register (no /dev/i2c-*)
//! - `stock_fpga_work`  - Stock FPGA DMA work dispatch + nonce FIFO (DHASH accelerator)
//! - `stock_fpga_axi_ioctl` - bitmain_axi.ko IOCTL adapter (DEV/DEBUG ONLY; gated behind `axi-ioctl-debug` Cargo feature per W13.B5; QEMU rehosting helper, NOT compiled into shipping firmware)
//! - `stock_fpga_axi_mmap`  - bitmain_axi.ko mmap adapter (production canonical per RE3 — `BitmainAxiMmapBackend` + `BitmainAxiUnifiedBackend`)
//! - `uio_discover`     - UIO device discovery by kernel-published name (shared by fan + FPGA chain backend)
//! - `chain_backend`    - `Bm1397PlusChainBackend` trait abstracting BM1362-family chain transport (PL UART vs FPGA FIFO)
//! - `fpga_chain_backend` - `FpgaChainBackend` impl of `Bm1397PlusChainBackend` over the FPGA FIFO IP blocks (am2 chain1 at 0x43C0Nxxx)

#![allow(clippy::doc_lazy_continuation, clippy::doc_overindented_list_items)]

#[cfg(all(
    feature = "sim-hal",
    target_os = "linux",
    any(target_arch = "arm", target_arch = "aarch64")
))]
compile_error!("sim-hal is host-only and must never be compiled into ARM Linux firmware artifacts");

pub mod adc;
pub mod bb_pic_application;
pub mod bb_pic_heartbeat;
pub(crate) mod bb_pic_lm75;
pub(crate) mod bb_apw_diagnostics;
pub(crate) mod bb_apw_diagnostic_owner;
pub(crate) mod bb_pre_power_diagnostics;
pub(crate) mod bb_apw_voltage_exchange;
pub(crate) mod bb_management_owner;
pub mod bb_management_runtime;
pub(crate) mod bb_voltage_planner;
pub(crate) mod bb_voltage_profile;
pub mod bb_pic_rail;
// BM13xx per-chip die-temperature readback (Synopsys DWC PVT macro) —
// evidence-pinned family table, frame decoder, read-only poll executor and
// the shared snapshot store consumed by the daemon thermal loop.
pub mod bm13xx_die_temp;
pub mod board_control;
pub mod chain_backend;
pub mod epic_umc_psu_v1;
pub mod fan;
pub mod fpga_chain;
pub mod fpga_chain_backend;
pub mod fpga_uart_relay;
pub mod glitch_monitor;
pub mod gpio;
pub mod gpio_name_resolver; // UB-23: by-name (DT gpio-line-names) resolution; name-first, integer-fallback
pub mod hydro_sensors; // UB-23: by-name (DT gpio-line-names) resolution; name-first, integer-fallback
pub mod i2c;
pub mod ina226;
pub mod led;
pub mod led_patterns;
pub mod libgpiod;
pub mod pl_surface;
pub mod platform;
pub mod pmbus;
pub mod psu;
pub mod psu_apw11_hydro;
pub mod psu_apw12_plus;
pub mod psu_apw12_smbus;
pub mod psu_apw9;
pub mod psu_apw_uart_tunnel;
pub mod psu_bypass_gate;
pub mod psu_gpio_gate;
pub mod psu_gpio_i2c;
pub mod psu_routing;
/// S19 (88) BHB42801 offline stock work and history formats.
pub mod s19_88_bhb42801_work;
/// S19 XP Hydro HHB56XXX passive stock DMA and FIFO capture reconciliation.
pub mod s19_xp_hydro_capture;
/// S19 XP Hydro HHB56XXX offline stock job, DMA payload and captured return formats.
pub mod s19_xp_hydro_work;
pub mod serial;
pub mod serial_chain;
/// Exact S23e U2H captured-word diagnostics; no hardware opener or writes.
pub mod s23e_u2h_fpga;
/// S23e U2H offline work payload and captured FIFO reply format.
pub mod s23e_u2h_work;
/// G32: pure stock BC SetConfig plan → register I/O execute (T9+ VIL order).
pub mod stock_bc_execute;
pub mod stock_fpga;
/// W13.B5 (2026-05-10): IOCTL adapter is gated behind the `axi-ioctl-debug`
/// Cargo feature. Production `dcentrald` does NOT enable this feature, so
/// this module does not compile into shipping firmware. RE3 DWARF-confirms
/// production kernels have ZERO IOCTL handlers — the mmap path
/// (`stock_fpga_axi_mmap`) is canonical. This module is preserved only for
/// QEMU `fake_axi_fpga.c` rehosting.
#[cfg(feature = "axi-ioctl-debug")]
pub mod stock_fpga_axi_ioctl;
pub mod stock_fpga_axi_mmap;
pub mod stock_fpga_iic;
pub mod stock_fpga_preflight;
pub mod stock_fpga_work;
/// Pure TransportOp → Bm1397PlusChainBackend execute adapter (P1-3).
pub mod transport_op_execute;
// W13.B1 (2026-05-10): `uart_relay` module DELETED. The `UartRelayReg`
// typed bitfield moved to `dcentrald_asic::bm1362::uart_relay` (BM1362
// ASIC reg 0x2C candidate evidence; production writes remain lab-gated
// pending R6-7). The `UartRelay` mmap struct merged into
// `glitch_monitor::BraiinsGlitchMonitor` (the FPGA `0x43D000xx` window is
// now correctly classified as a Braiins-am2 diagnostic mirror, NOT a
// control surface).
pub mod uio;
pub mod uio_discover;
pub mod watchdog;
pub mod xadc;

use thiserror::Error;

/// Observed result of the one rollback attempt attached to a partial boot.
///
/// `Failed` deliberately retains the typed HAL error. In particular, an
/// accepted SafeOff receipt timeout remains `I2cSafeOffOutcomeUnknown`; it is
/// never flattened into a string or retried behind a still-pending plan.
#[derive(Debug)]
pub enum PowerRollbackOutcome {
    Completed,
    Failed(Box<HalError>),
}

impl std::fmt::Display for PowerRollbackOutcome {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Completed => f.write_str("completed"),
            Self::Failed(error) => write!(f, "failed: {error}"),
        }
    }
}

/// HAL error type.
#[derive(Debug, Error)]
pub enum HalError {
    /// Failed to open a device file.
    #[error("failed to open device {path}: {source}")]
    DeviceOpen {
        path: String,
        source: std::io::Error,
    },

    /// Memory mapping failed.
    #[error("mmap failed for {device}: {source}")]
    MmapFailed { device: String, source: nix::Error },

    /// Register access out of bounds.
    #[error("register offset 0x{offset:04X} out of bounds for {device} (size={size})")]
    RegisterOutOfBounds {
        device: String,
        offset: u32,
        size: usize,
    },

    /// I2C transaction failed.
    #[error("I2C error on bus {bus} addr 0x{addr:02X}: {detail}")]
    I2c { bus: u8, addr: u8, detail: String },

    /// A read-only kernel-owned endpoint has not appeared or cannot yet
    /// satisfy its fixed read. Callers may retry this readiness condition
    /// within an explicit outer deadline. Ownership, safety-generation, and
    /// queue/service failures use their existing terminal variants instead.
    #[error("I2C endpoint not ready on bus {bus} addr 0x{addr:02X}: {detail}")]
    I2cEndpointNotReady { bus: u8, addr: u8, detail: String },

    /// A typed endpoint operation was refused by topology/policy or cannot be
    /// supported by this transport. This is a control-plane/configuration
    /// failure, not evidence of a sick controller, so workers must not reset
    /// or reopen the I2C backend in response.
    #[error("I2C endpoint operation refused on bus {bus} addr 0x{addr:02X}: {detail}")]
    I2cEndpointRefused { bus: u8, addr: u8, detail: String },

    /// Exclusive ownership of the complete physical I2C fabric could not be
    /// established or was lost. This is a control-plane refusal, not a wire
    /// fault: callers must not reset/reopen the controller or fall back to an
    /// unleased GPIO/FPGA master.
    #[error("I2C fabric {fabric} ownership unavailable: {detail}")]
    I2cFabricUnavailable {
        fabric: dcentrald_fabric_lease::PhysicalI2cFabricId,
        detail: String,
    },

    /// A worker-owned protocol job has exclusive use of the serialized bus.
    /// This is a control-flow refusal, not a transport fault.
    #[error("I2C admission job busy on bus {bus} addr 0x{addr:02X}: {detail}")]
    I2cAdmissionBusy { bus: u8, addr: u8, detail: String },

    /// A controller-stage authorization was intentionally revoked by a newer
    /// safe-off generation, or raw authority was permanently superseded by a
    /// managed controller allocation. This is a non-retryable control-flow
    /// refusal, not a transport fault, and must not trigger bus reset/reopen
    /// recovery.
    #[error("I2C request superseded on bus {bus} addr 0x{addr:02X}: {detail}")]
    I2cSafetySuperseded { bus: u8, addr: u8, detail: String },

    /// A reserved SafeOff command was accepted by the worker-owned mailbox,
    /// but the caller could not observe its completion. This is deliberately
    /// distinct from an I2C transport fault: retrying can enqueue work behind
    /// a still-pending shutdown plan and invalidate its compensation policy.
    #[error("I2C SafeOff outcome unknown on bus {bus} addr 0x{addr:02X}: {detail}")]
    I2cSafeOffOutcomeUnknown { bus: u8, addr: u8, detail: String },

    /// GPIO operation failed.
    #[error("GPIO error: {0}")]
    Gpio(String),

    /// Fan controller error.
    #[error("fan controller error: {0}")]
    Fan(String),

    /// Watchdog error.
    #[error("watchdog error: {0}")]
    Watchdog(String),

    /// XADC read error.
    #[error("XADC error: {0}")]
    Xadc(String),

    /// Platform detection failed.
    #[error("platform error: {0}")]
    Platform(String),

    /// PSU reported over-current / OCP latched (V1/V2 error class, non-retryable).
    #[error("PSU over-current protection latched")]
    PsuOverCurrent,

    /// PSU model is not supported or FW byte unknown (P5/P6/P7).
    #[error("PSU unsupported: {0}")]
    PsuUnsupported(String),

    /// PSU framed-I2C protocol error (bad preamble, LEN, CMD echo, or checksum).
    #[error("PSU protocol error: {0}")]
    PsuProtocol(&'static str),

    /// PSU framed-I2C protocol error with runtime context.
    #[error("PSU protocol error: {0}")]
    PsuProtocolOwned(String),

    /// Both evidence-backed APW heartbeat opcodes failed with ordinary wire
    /// errors. This is retryable by the owning heartbeat loop, unlike generic
    /// runtime protocol errors, which may represent a policy or dialect bug.
    #[error("PSU heartbeat wire exhaustion: primary {primary}; fallback {fallback}")]
    PsuHeartbeatExhausted { primary: String, fallback: String },

    /// A boot failed after power could have been enabled and exactly one
    /// worker-owned rollback was attempted. Both outcomes stay structured so
    /// callers never lose the initiating failure when rollback also fails.
    #[error("partial boot failed during {context}: {primary}; power rollback {rollback}")]
    PartialBootRollback {
        context: &'static str,
        #[source]
        primary: Box<HalError>,
        rollback: PowerRollbackOutcome,
    },

    /// PSU telemetry is not yet characterized for this FW byte.
    ///
    /// Returned by protocol-specific PSU telemetry adapters when the detected
    /// model has telemetry capability marked as **unknown** (for example
    /// `Apw121215f` fw=0x76, live-confirmed on `a lab unit` but not yet probed for ADC
    /// behavior). This is
    /// **distinct** from `Ok(None)` returned for known-no-feedback variants
    /// such as `Apw121215a` fw=0x71. Callers that ignore `Ok(None)` get
    /// silent zero-telemetry; callers that ignore this error get a hard
    /// fail — the explicit fail-closed semantics for "we don't know yet".
    ///
    /// Recovery requires a protocol-identified operator probe. Never infer a
    /// telemetry read from a byte shared with another firmware dialect.
    #[error("PSU telemetry unavailable: {0}")]
    PsuTelemetryUnavailable(String),

    /// Generic I/O error.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// Trait method or feature is declared but not yet implemented.
    ///
    ///  (2026-05-23) Phase-1 skeleton uses this for the
    /// `FpgaChainBackend` trait methods. Phase 2 replaces every
    /// `NotImplemented` site with the real FPGA-FIFO body.
    #[error("not implemented: {0}")]
    NotImplemented(&'static str),

    /// Other error (catch-all for /dev/mem mmap failures, etc.).
    #[error("{0}")]
    Other(String),
}

pub type Result<T> = std::result::Result<T, HalError>;

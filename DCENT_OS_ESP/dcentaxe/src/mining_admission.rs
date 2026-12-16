//! Boot inputs for the existing ESP mining sequencer.
use core::sync::atomic::{AtomicBool, AtomicI32, Ordering};

/// Establish the reset latch before enabling the build's reset output, even
/// when no NVS configuration exists yet.
pub fn hold_boot_reset(pin: i32, preload_low: impl FnOnce(i32), bind_output: impl FnOnce(i32)) {
    preload_low(pin);
    bind_output(pin);
}

/// Publish once at boot. The hook acquires the GPIO before reading polarity.
/// No panic can observe a usable GPIO with the reset-default polarity.
pub fn arm_discrete_cut(
    gpio: &AtomicI32,
    polarity: &AtomicBool,
    pin: i32,
    active_low: bool,
    between_stores: impl FnOnce(),
) {
    polarity.store(active_low, Ordering::Relaxed);
    between_stores();
    gpio.store(pin, Ordering::Release);
}

// Factory payout shared by the held ESP-Miner v2.15.1 board presets.
const FACTORY_PAYOUT: &str = "bc1qnp980s5fpp8l94p5cvttmtdqy8rvrq74qly2yrfmzkdsntqzlc5qkc4rkq";

pub fn owner_worker(worker: &str) -> bool {
    let worker = worker.trim();
    let payout = worker.split('.').next().unwrap_or_default();
    !payout.eq_ignore_ascii_case(FACTORY_PAYOUT)
        && !payout.is_empty()
        && !worker.chars().any(|c| c.is_whitespace() || c.is_control())
        && !payout.eq_ignore_ascii_case("dcentaxe")
        && !payout.eq_ignore_ascii_case("replace-this-with-your-btc-address")
        && payout != "***"
}

/// A qualified import or an explicit save records pool provenance. The endpoint
/// and worker still have to validate at the point where boot consumes it.
pub fn owner_pool_ready(saved: bool, endpoint_valid: bool, worker: &str) -> bool {
    saved && endpoint_valid && owner_worker(worker)
}

/// Revalidate each active route, including secondary and failover pools,
/// before persisting a running change or lifting the boot interlock.
pub fn owner_routes<'a>(
    routes: impl IntoIterator<Item = &'a dcentaxe_stratum::StratumConfig>,
    endpoint_ok: impl Fn(&str, u16) -> bool,
) -> bool {
    routes.into_iter().all(|route| {
        owner_pool_ready(
            true,
            endpoint_ok(&route.url, route.port),
            &route.worker_name,
        )
    })
}

/// The two reviewed discrete-cut drawings both route active-low EN to GPIO10.
/// Publication is the proof that the panic handler can command this pin OFF.
pub fn discrete_rail_ready(pin: i32, active_low: bool, armed_pin: i32, armed_low: bool) -> bool {
    pin == 10 && active_low && pin == armed_pin && active_low == armed_low
}

/// Facts established before the GPIO interlock can permit work. Later chip,
/// thermal, rail and PSU checks can still refuse an otherwise admitted boot.
pub struct BootAdmission {
    pub owner_pool: bool,
    pub revision_verified: bool,
    pub ds_requires_consent: bool,
    pub scoped_consent: bool,
    pub safe_mode: bool,
}

impl BootAdmission {
    pub fn allows_work(&self) -> bool {
        self.owner_pool
            && self.revision_verified
            && !self.safe_mode
            && (!self.ds_requires_consent || self.scoped_consent)
    }
}

/// ESP controllers accept percent duty, including the cached EMC paths.
pub const HOME_PWM_PERCENT: u8 = 30;

/// Ordinary owner fan requests retain the firmware's 20% mining floor.
pub fn home_fan_request(percent: u8) -> u8 {
    percent.clamp(20, HOME_PWM_PERCENT)
}

/// A safety controller may require additional cooling. Close the work gate
/// and command all available cuts before increasing duty beyond the home cap.
pub fn cut_before_fan(percent: u8, boot_admitted: bool, already_inhibited: bool) -> bool {
    boot_admitted && !already_inhibited && percent > HOME_PWM_PERCENT
}

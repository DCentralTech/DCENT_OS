//! Use the production watchdog worker and an independently observed guest device.
use super::*;
use dcentrald_hal::platform::c43_bm1393::transport::guest_port as port;

struct ModelWatchdog;
impl WatchdogDevice for ModelWatchdog {
    fn set_timeout(&self, seconds: u32) -> std::result::Result<u32, String> {
        port::transaction(port::WD_TIMEOUT, 0, seconds)
    }
    fn kick(&self) -> std::result::Result<(), String> {
        port::transaction(port::WD_KICK, 0, 0).map(|_| ())
    }
    fn try_close_magic(&mut self) -> std::result::Result<(), String> {
        port::transaction(port::WD_CLOSE, 0, 0).map(|_| ())
    }
}

pub(crate) async fn start(
    config: &WatchdogConfig, liveness: SafetyLiveness,
) -> Result<(SafetyWatchdogOwner, WatchdogAdmission)> {
    Ok(SafetyWatchdogOwner::start_with_factory(
        config, Duration::from_secs(300), Duration::from_secs(2), liveness,
        Box::new(|| {
            port::transaction(port::WD_OPEN, 0, 0)?;
            Ok(Box::new(ModelWatchdog))
        }),
    ).await?)
}

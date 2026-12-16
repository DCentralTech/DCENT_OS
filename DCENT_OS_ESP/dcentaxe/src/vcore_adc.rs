//! Fresh curve-calibrated ESP32-S3 ADC1_CH1 samples from the direct VDD net.
use esp_idf_hal::adc::{
    attenuation,
    oneshot::{
        config::{AdcChannelConfig, Calibration},
        AdcChannelDriver, AdcDriver,
    },
    Resolution, ADC1,
};
use esp_idf_hal::gpio::Gpio2;
use esp_idf_hal::sys::EspError;

pub fn open(
    adc: ADC1<'static>,
    pin: Gpio2<'static>,
) -> Result<Box<dyn FnMut() -> Option<u32>>, EspError> {
    let config = AdcChannelConfig {
        attenuation: attenuation::DB_12,
        calibration: Calibration::Curve,
        resolution: Resolution::Resolution12Bit,
    };
    let mut channel = AdcChannelDriver::new(AdcDriver::new(adc)?, pin, &config)?;
    Ok(Box::new(move || {
        let raw = channel.read_raw().ok()?;
        if raw == 0 || raw >= 4095 {
            return None;
        }
        channel.raw_to_mv(raw).ok().map(|mv| u32::from(mv) * 1000)
    }))
}

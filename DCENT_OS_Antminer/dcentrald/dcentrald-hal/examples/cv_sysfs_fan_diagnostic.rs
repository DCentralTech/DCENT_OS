//! Read-only explicit-profile CV fan diagnostic; no automatic detection.
use dcentrald_hal::platform::cv_sysfs_fan::{read_cv_fan_diagnostic, CvFanProfile, CvFanPwmPolicy, CvSysfsFan};
use std::collections::BTreeMap;
use std::path::PathBuf;

fn arguments() -> Result<CvFanProfile, String> {
    let mut args = std::env::args().skip(1);
    let mut values = BTreeMap::new();
    while let Some(name) = args.next() {
        if !["--profile", "--sysfs-root", "--output-provider", "--capture-provider", "--fan-map"].contains(&name.as_str()) {
            return Err("required: --profile s19kpro-cv-bhb56 --sysfs-root PATH --output-provider RELPATH --capture-provider RELPATH --fan-map CH0,CH1,CH2,CH3; no default mapping".into());
        }
        let value = args.next().ok_or("missing diagnostic option value")?;
        if values.insert(name, value).is_some() { return Err("duplicate diagnostic option".into()); }
    }
    if values.len() != 5 || values.get("--profile").map(String::as_str) != Some("s19kpro-cv-bhb56") {
        return Err("all five explicit diagnostic options and exact profile are required".into());
    }
    let value = |name: &str| values.get(name).cloned().ok_or_else(|| "missing diagnostic option".to_string());
    let map = value("--fan-map")?.split(',').map(|part| part.parse::<u8>().map_err(|_| "invalid explicit fan mapping".to_string())).collect::<Result<Vec<_>, _>>()?;
    let map: [u8; 4] = map.try_into().map_err(|_| "exactly four explicit capture channels are required".to_string())?;
    CvFanProfile::s19kpro_cv_bhb56(PathBuf::from(value("--sysfs-root")?), PathBuf::from(value("--output-provider")?),
        PathBuf::from(value("--capture-provider")?), map, CvFanPwmPolicy::Home).map_err(|failure| failure.to_string())
}
async fn run() -> Result<(), String> {
    let result = async {
        let profile = arguments()?;
        let report = tokio::task::spawn_blocking(move || {
            let owner = CvSysfsFan::open(profile)?;
            read_cv_fan_diagnostic(&owner)
        }).await.map_err(|failure| failure.to_string())?.map_err(|failure| failure.to_string())?;
        let encoded = serde_json::to_string_pretty(&report).map_err(|failure| failure.to_string())?;
        println!("{encoded}");
        Ok::<(), String>(())
    }.await;
    result
}
fn main() {
    let result = tokio::runtime::Builder::new_current_thread().build()
        .map_err(|failure| failure.to_string()).and_then(|runtime| runtime.block_on(run()));
    if let Err(failure) = result { eprintln!("CV fan diagnostic failed: {failure}"); std::process::exit(2); }
}

//! Read-only import of the eight indexed AxeOS pool slots. NVS selectors are
//! zero-based, while the JSON records are stored under one-based key names.
use dcentaxe_stratum::StratumConfig;
use serde::Deserialize;

#[derive(Deserialize)]
struct PoolRecord {
    #[serde(rename = "stratumURL")]
    host: String,
    #[serde(rename = "stratumPort")]
    port: u16,
    #[serde(rename = "stratumUser")]
    worker: String,
    #[serde(rename = "stratumPassword", default)]
    password: String,
    #[serde(rename = "stratumTLS", default)]
    tls: u16,
    #[serde(rename = "stratumProtocol", default)]
    protocol: String,
    #[serde(rename = "stratumSuggestedDifficulty", default)]
    difficulty: u32,
}

pub fn decode(text: &str, rolling: bool) -> Result<StratumConfig, &'static str> {
    let row: PoolRecord = serde_json::from_str(text).map_err(|_| "malformed selected pool")?;
    let host = row.host.trim();
    if row.tls != 0 {
        return Err("TLS pool requires owner reconfiguration");
    }
    if !row.protocol.is_empty() && !row.protocol.eq_ignore_ascii_case("SV1") {
        return Err("unsupported imported pool protocol");
    }
    if let Some((scheme, _)) = host.split_once("://") {
        if !matches!(scheme, "stratum+tcp" | "stratum" | "tcp") {
            return Err("unsupported imported pool scheme");
        }
    }
    crate::config::validate_pool_endpoint(host, row.port)
        .map_err(|_| "invalid selected endpoint")?;
    if !crate::mining_admission::owner_worker(&row.worker) {
        return Err("selected pool requires an owner worker");
    }
    Ok(StratumConfig {
        url: host.into(),
        port: row.port,
        worker_name: row.worker.trim().into(),
        password: row.password,
        suggest_difficulty: row.difficulty,
        version_rolling: rolling,
    })
}

pub type Pools = (StratumConfig, Option<StratumConfig>);

pub fn selected(
    primary: Option<u16>,
    secondary: Option<u16>,
    rolling: bool,
    mut read: impl FnMut(&str) -> Result<Option<String>, &'static str>,
) -> Result<Pools, &'static str> {
    let p = primary
        .filter(|i| *i < 8)
        .ok_or("missing or invalid primary selector")?;
    let record = read(&format!("pool_{}", p + 1))?.ok_or("missing selected primary")?;
    let primary = decode(&record, rolling)?;
    let secondary = match secondary {
        Some(s) if s >= 8 => return Err("invalid secondary selector"),
        Some(s) if s != p => read(&format!("pool_{}", s + 1))?
            .filter(|record| !record.trim().is_empty())
            .map(|record| decode(&record, rolling))
            .transpose()?,
        _ => None,
    };
    Ok((primary, secondary))
}

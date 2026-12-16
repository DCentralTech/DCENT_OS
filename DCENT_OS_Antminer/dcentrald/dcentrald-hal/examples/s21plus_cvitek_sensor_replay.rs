//! Replay one H6HB70701 TMP451 transfer from bounded JSON on stdin.

use std::process::ExitCode;

use dcentrald_hal::hydro_sensors::s21plus_cvitek::{Observation, Tmp451Read, Tmp451Register};
use serde::Deserialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const MAX_CAPTURE_BYTES: u64 = 8 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Capture {
    schema_version: u32,
    board_target: String,
    hashboard: String,
    stock_miner_sha256: String,
    bus: u8,
    chain: u8,
    channel: u8,
    register: Tmp451Register,
    observations: Vec<Observation>,
}

async fn run() -> Result<(), String> {
    let mut input = Vec::new();
    tokio::io::stdin()
        .take(MAX_CAPTURE_BYTES + 1)
        .read_to_end(&mut input)
        .await
        .map_err(|error| error.to_string())?;
    if input.len() as u64 > MAX_CAPTURE_BYTES {
        return Err("capture exceeds 8 KiB".to_owned());
    }
    let capture: Capture = serde_json::from_slice(&input).map_err(|error| error.to_string())?;
    if capture.schema_version != 1 {
        return Err("expected capture schema version 1".to_owned());
    }
    let outcome = Tmp451Read::new(
        &capture.board_target,
        &capture.hashboard,
        &capture.stock_miner_sha256,
        capture.bus,
        capture.chain,
        capture.channel,
        capture.register,
    )
    .and_then(|transfer| transfer.replay(&capture.observations))
    .map_err(|error| error.to_string())?;
    let mut encoded = serde_json::to_vec(&outcome).map_err(|error| error.to_string())?;
    encoded.push(b'\n');
    let mut output = tokio::io::stdout();
    output
        .write_all(&encoded)
        .await
        .map_err(|error| error.to_string())?;
    output.flush().await.map_err(|error| error.to_string())
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            let mut output = tokio::io::stderr();
            let _ = output.write_all(error.as_bytes()).await;
            let _ = output.write_all(b"\n").await;
            let _ = output.flush().await;
            ExitCode::from(1)
        }
    }
}

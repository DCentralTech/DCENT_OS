//! Replay one February 2025 H6HB70701 Zynq TMP451 acquisition from JSON.

use std::process::ExitCode;

use dcentrald_hal::hydro_sensors::s21e_switch::fpga_completion::{
    CompletionFault, FpgaCompletionTrace,
};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const MAX_CAPTURE_BYTES: u64 = 64 * 1024;
const BOARD_TARGET: &str = "am2-s21plus-hydro";
const HASHBOARD: &str = "H6HB70701";
const STOCK_MINER_SHA256: &str = "1269a7e37d03c20173b6bac0317de4aa77a7e8f431d901cc30960ae0ac2c2d1d";
// The exact stock readiness loop at 0x615b0 polls up to 601 times.
const MAX_READY_POLLS: usize = 601;

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Register {
    Local,
    Remote,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Capture {
    schema_version: u32,
    board_target: String,
    hashboard: String,
    stock_miner_sha256: String,
    chain: u8,
    channel: u8,
    register: Register,
    mux: Transaction,
    sensor: Option<Transaction>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Transaction {
    word_index: u8,
    readiness: Vec<u32>,
    command: Option<Command>,
    completion: Vec<u32>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Command {
    word: u32,
    return_code: Option<i32>,
}

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
enum Stage {
    Mux,
    Sensor,
}

#[derive(Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum Fault {
    ReadinessIncomplete,
    ReadinessTimeout,
    CommandMissing,
    CommandReturn { return_code: i32 },
    Completion { fault: CompletionFault },
    SensorTransferMissing,
}

#[derive(Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
enum Outcome {
    Sample { raw: u8 },
    Unavailable { stage: Stage, fault: Fault },
}

impl Transaction {
    fn decode(self, expected_word: u32) -> Result<Result<u8, Fault>, Box<dyn std::error::Error>> {
        if self.readiness.len() > MAX_READY_POLLS {
            return Err("Zynq readiness trace exceeds 601 polls".into());
        }
        let ready = self.readiness.iter().position(|word| word >> 31 == 1);
        let Some(index) = ready else {
            if self.command.is_some() || !self.completion.is_empty() {
                return Err("Zynq command or completion recorded before readiness".into());
            }
            let fault = if self.readiness.len() == MAX_READY_POLLS {
                Fault::ReadinessTimeout
            } else {
                Fault::ReadinessIncomplete
            };
            return Ok(Err(fault));
        };
        if index + 1 != self.readiness.len() {
            return Err("Zynq readiness polls continued after the ready word".into());
        }
        let Some(command) = self.command else {
            if self.completion.is_empty() {
                return Ok(Err(Fault::CommandMissing));
            }
            return Err("Zynq completion recorded without its command".into());
        };
        if command.word != expected_word {
            return Err(format!("wrong Zynq command word, expected 0x{expected_word:08x}").into());
        }
        let trace = FpgaCompletionTrace {
            before: self.readiness[index],
            after: self.completion,
        };
        let completion = trace.decode()?;
        if let Some(return_code) = command.return_code.filter(|value| *value != 0) {
            return Ok(Err(Fault::CommandReturn { return_code }));
        }
        Ok(completion.map_err(|fault| Fault::Completion { fault }))
    }
}

fn evaluate(capture: Capture) -> Result<Outcome, Box<dyn std::error::Error>> {
    if capture.schema_version != 1
        || capture.board_target != BOARD_TARGET
        || capture.hashboard != HASHBOARD
        || capture.stock_miner_sha256 != STOCK_MINER_SHA256
    {
        return Err(
            "expected schema 1 and the exact February H6HB70701 Zynq stock identity".into(),
        );
    }
    if capture.chain > 2 {
        return Err("S21+ Hydro chain slot must be 0, 1, or 2".into());
    }
    let pointer = match capture.register {
        Register::Local if capture.channel <= 3 => 0,
        Register::Remote if capture.channel == 1 => 1,
        _ => {
            return Err(
                "TMP451 local requires channel 0 through 3 and remote requires channel 1".into(),
            )
        }
    };
    // The stock map selector at 0x5b760 maps logical I²C word 12 to
    // physical word 12 or 13. Both stages must use the same mapping.
    let word_index = capture.mux.word_index;
    if !matches!(word_index, 12 | 13)
        || capture
            .sensor
            .as_ref()
            .is_some_and(|sensor| sensor.word_index != word_index)
    {
        return Err("Zynq mux and sensor must agree on physical I²C word 12 or 13".into());
    }
    // The stock setup at 0x1770c and 0x17ad4 supplies bus context zero
    // to 0x5cf5c. The mux slave carries chain identity. The TMP451
    // slave stays 0x4c, including reuse of its cached handle.
    let mux_word = 0x00e0_0000 | (u32::from(capture.chain) << 16) | (1 << capture.channel);
    let sensor_word = 0x039c_0000 | (pointer << 8);
    let mux = capture.mux.decode(mux_word)?;
    let sensor = capture
        .sensor
        .map(|value| value.decode(sensor_word))
        .transpose()?;
    if let Err(fault) = mux {
        // Stock may continue to the sensor even when the mux did not
        // complete a new cycle. Keep the earlier failure.
        return Ok(Outcome::Unavailable {
            stage: Stage::Mux,
            fault,
        });
    }
    Ok(match sensor {
        Some(Ok(raw)) => Outcome::Sample { raw },
        Some(Err(fault)) => Outcome::Unavailable {
            stage: Stage::Sensor,
            fault,
        },
        None => Outcome::Unavailable {
            stage: Stage::Sensor,
            fault: Fault::SensorTransferMissing,
        },
    })
}

async fn run() -> Result<(), Box<dyn std::error::Error>> {
    let mut input = Vec::new();
    tokio::io::stdin()
        .take(MAX_CAPTURE_BYTES + 1)
        .read_to_end(&mut input)
        .await?;
    if input.len() as u64 > MAX_CAPTURE_BYTES {
        return Err("Zynq sensor capture exceeds 64 KiB".into());
    }
    let outcome = evaluate(serde_json::from_slice(&input)?)?;
    let mut encoded = serde_json::to_vec(&outcome)?;
    encoded.push(b'\n');
    let mut stdout = tokio::io::stdout();
    stdout.write_all(&encoded).await?;
    stdout.flush().await?;
    Ok(())
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            let mut output = tokio::io::stderr();
            let _ = output.write_all(error.to_string().as_bytes()).await;
            let _ = output.write_all(b"\n").await;
            let _ = output.flush().await;
            ExitCode::from(1)
        }
    }
}

//! Replay a S21e Hydro sensor sweep or frame from a bounded JSON capture on stdin.

use std::process::ExitCode;

use dcentrald_hal::hydro_sensors::s21e_switch::fpga_completion::{
    CompletionFault, FpgaCompletionTrace,
};
use dcentrald_hal::hydro_sensors::s21e_switch::{
    S21eSweep, SensorSlot, SlotResult, SweepOrder, SwitchTransport, TemperatureRegister,
};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[path = "s21e_hydro_replay/frame.rs"]
mod frame;

const MAX_CAPTURE_BYTES: u64 = 256 * 1024;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Capture {
    schema_version: u32,
    board_target: String,
    hashboard: String,
    chain: u8,
    order: SweepOrder,
    events: Vec<Event>,
}

#[derive(Debug, Deserialize)]
#[serde(untagged, deny_unknown_fields)]
enum Reply {
    Byte(u8),
    Fault {
        error: CaptureFault,
    },
    Fpga {
        fpga_completion: FpgaCompletionTrace,
    },
}

#[derive(Debug, Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum CaptureFault {
    Nak,
    Timeout,
    ShortTransfer,
    Io,
}

#[derive(Debug, Serialize)]
#[serde(untagged)]
enum CaptureError {
    Recorded(CaptureFault),
    Fpga { fpga: CompletionFault },
    FpgaPreparation { fpga_preparation: CompletionFault },
}

#[derive(Debug, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
enum Event {
    Select {
        chain: u8,
        mask: u8,
        reply: Option<Reply>,
        fpga_command: Option<FpgaCommand>,
        fpga_write_completion: Option<FpgaCompletionTrace>,
    },
    Read {
        chain: u8,
        channel: u8,
        i2c_address: u8,
        register: u8,
        reply: Option<Reply>,
        fpga_command: Option<FpgaCommand>,
        fpga_prepare: Option<FpgaPreparation>,
    },
    Confirm {
        chain: u8,
        reply: Reply,
    },
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct FpgaCommand {
    word_index: u8,
    value: u32,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct FpgaPreparation {
    fpga_command: FpgaCommand,
    fpga_completion: FpgaCompletionTrace,
}

#[derive(Default, Serialize)]
struct FpgaSelectChecks {
    word_index: Option<u8>,
    checked: usize,
}

#[derive(Default, Serialize)]
struct FpgaSensorChecks {
    word_index: Option<u8>,
    preparations_checked: usize,
    reads_checked: usize,
}

impl FpgaSensorChecks {
    fn is_empty(&self) -> bool {
        self.word_index.is_none()
    }
}

// The FR-1.42 conditional monitor uses LM75A context 1 on channel 5
// and context 0 on channel 6 (0x1ad1c, 0x1ae28, 0x17954). TMP451
// uses one shared address (0x17dbc). The command builders at 0x67604
// and 0x67278 encode the context and register pointer in the FPGA word.
fn sensor_words(chain: u8, slot: SensorSlot) -> (Option<u32>, u32) {
    let address = match slot.register {
        TemperatureRegister::Lm75a => {
            let offset = if slot.channel == 5 { 4 } else { 0 };
            0x0090_0000 | ((u32::from(chain) + offset) << 16)
        }
        TemperatureRegister::Tmp451Local | TemperatureRegister::Tmp451Remote => 0x0094_0000,
    };
    let prepare = (slot.register == TemperatureRegister::Lm75a).then_some(0x0100_0100 | address);
    let read = 0x0308_0000 | address | (u32::from(slot.register.pointer()) << 8);
    (prepare, read)
}

#[derive(Default)]
struct ReplayBus {
    events: std::vec::IntoIter<Event>,
    mismatch: Option<String>,
    fpga_select: FpgaSelectChecks,
    fpga_sensors: FpgaSensorChecks,
    fpga_transfers_checked: usize,
}

impl ReplayBus {
    fn matches_word(&self, command: &FpgaCommand, expected: u32) -> bool {
        // FR-1.42 0x60d70 maps logical 0x0c to physical word 0x0c or
        // 0x0d. All captured commands in a sweep use the same map.
        let used_index = self.fpga_select.word_index.or(self.fpga_sensors.word_index);
        matches!(command.word_index, 0x0c | 0x0d)
            && used_index.is_none_or(|index| index == command.word_index)
            && command.value == expected
    }

    fn read_sensor(
        &mut self,
        chain: u8,
        slot: SensorSlot,
        command: Option<FpgaCommand>,
        prepare: Option<FpgaPreparation>,
        reply: Option<Reply>,
    ) -> Result<u8, Option<CaptureError>> {
        let (expected_prepare, expected_read) = sensor_words(chain, slot);
        if let Some(prepare) = prepare {
            let Some(expected_prepare) = expected_prepare else {
                return self.reject("FPGA sensor preparation is only defined for the LM75A");
            };
            if !self.matches_word(&prepare.fpga_command, expected_prepare) {
                return self.reject("FPGA sensor preparation word does not match the LM75A configuration or register map");
            }
            self.fpga_sensors.word_index = Some(prepare.fpga_command.word_index);
            self.fpga_sensors.preparations_checked += 1;
            match self.decode(prepare.fpga_completion, |fpga_preparation| {
                CaptureError::FpgaPreparation { fpga_preparation }
            }) {
                Ok(_) if command.is_none() => {
                    return self
                        .reject("successful FPGA preparation requires the sensor read command");
                }
                Ok(_) => {}
                Err(Some(_)) if command.is_some() || reply.is_some() => {
                    return self.reject("unexpected sensor read after failed FPGA preparation");
                }
                Err(error) => return Err(error),
            }
        }
        if let Some(command) = command {
            if !self.matches_word(&command, expected_read) {
                return self.reject("FPGA sensor read word does not match the FR-1.42 sensor context, register, or register map");
            }
            self.fpga_sensors.word_index = Some(command.word_index);
            self.fpga_sensors.reads_checked += 1;
        }
        match reply {
            Some(reply) => self.decode_reply(reply),
            None => self.reject("sensor read requires a reply"),
        }
    }

    fn take<R>(
        &mut self,
        expected: &'static str,
        matching: impl FnOnce(Event) -> Option<R>,
    ) -> Result<R, Option<CaptureError>> {
        if self.mismatch.is_some() {
            return Err(None);
        }
        match self.events.next().and_then(matching) {
            Some(event) => Ok(event),
            None => self.reject(expected),
        }
    }

    fn reject<R>(&mut self, detail: impl Into<String>) -> Result<R, Option<CaptureError>> {
        self.mismatch = Some(detail.into());
        Err(None)
    }

    fn decode(
        &mut self,
        trace: FpgaCompletionTrace,
        classify: impl FnOnce(CompletionFault) -> CaptureError,
    ) -> Result<u8, Option<CaptureError>> {
        match trace.decode() {
            Ok(result) => {
                self.fpga_transfers_checked += 1;
                result.map_err(|fault| Some(classify(fault)))
            }
            Err(error) => self.reject(error.to_string()),
        }
    }

    fn decode_reply(&mut self, reply: Reply) -> Result<u8, Option<CaptureError>> {
        match reply {
            Reply::Byte(value) => Ok(value),
            Reply::Fault { error } => Err(Some(CaptureError::Recorded(error))),
            Reply::Fpga { fpga_completion } => {
                self.decode(fpga_completion, |fpga| CaptureError::Fpga { fpga })
            }
        }
    }
}

impl SwitchTransport for ReplayBus {
    // A structural mismatch aborts the report. Only actual captured faults
    // can appear as error outcomes in a successful replay.
    type Error = Option<CaptureError>;

    fn select(&mut self, chain: u8, mask: u8) -> Result<u8, Self::Error> {
        let (reply, command, write) = self.take(
            "expected a select with the exact chain and one-bit mask",
            |event| match event {
                Event::Select {
                    chain: actual_chain,
                    mask: actual_mask,
                    reply,
                    fpga_command,
                    fpga_write_completion,
                } if (actual_chain, actual_mask) == (chain, mask) => {
                    Some((reply, fpga_command, fpga_write_completion))
                }
                _ => None,
            },
        )?;
        if write.is_some() && command.is_none() {
            return self.reject("FPGA select write completion requires its command word");
        }
        if let Some(command) = command {
            // 0x17a34, 0x6256c and 0x66f8c encode mux context and mask.
            let expected = 0x00e0_0000 | (u32::from(chain) << 16) | u32::from(mask);
            if !self.matches_word(&command, expected) {
                return self
                    .reject("FPGA select word does not match the FR-1.42 context or register map");
            }
            self.fpga_select.word_index = Some(command.word_index);
            self.fpga_select.checked += 1;
        }
        if let Some(write) = write {
            return match (
                self.decode(write, |fpga| CaptureError::Fpga { fpga }),
                reply,
            ) {
                (Ok(_), Some(reply @ Reply::Fpga { .. })) => self.decode_reply(reply),
                (Ok(_), _) => {
                    self.reject("completed FPGA select write requires a separate raw readback")
                }
                (Err(Some(_)), Some(_)) => {
                    self.reject("unexpected mux readback after a failed FPGA select write")
                }
                (Err(error), _) => Err(error),
            };
        }
        match reply {
            Some(Reply::Fpga { .. }) => {
                self.reject("raw mux readback requires an FPGA select write completion")
            }
            Some(reply) => self.decode_reply(reply),
            None => self.reject("select requires a reply"),
        }
    }

    fn read_register(&mut self, chain: u8, slot: SensorSlot) -> Result<u8, Self::Error> {
        let (command, prepare, reply) = self.take(
            "expected a read on the selected chain, channel, address and register",
            |event| match event {
                Event::Read {
                    chain: actual_chain,
                    channel,
                    i2c_address,
                    register,
                    reply,
                    fpga_command,
                    fpga_prepare,
                } if (actual_chain, channel, i2c_address, register)
                    == (
                        chain,
                        slot.channel,
                        slot.i2c_address,
                        slot.register.pointer(),
                    ) =>
                {
                    Some((fpga_command, fpga_prepare, reply))
                }
                _ => None,
            },
        )?;
        self.read_sensor(chain, slot, command, prepare, reply)
    }

    fn read_selection(&mut self, chain: u8) -> Result<u8, Self::Error> {
        let reply = self.take(
            "expected a confirmation on the selected chain",
            |event| match event {
                Event::Confirm {
                    chain: actual_chain,
                    reply,
                } if actual_chain == chain => Some(reply),
                _ => None,
            },
        )?;
        self.decode_reply(reply)
    }
}

#[derive(Serialize)]
struct Report {
    schema_version: u32,
    board_target: String,
    hashboard: String,
    chain: u8,
    order: SweepOrder,
    complete: bool,
    physical_binding_verified: bool,
    calibrated: bool,
    fpga_select: FpgaSelectChecks,
    #[serde(skip_serializing_if = "FpgaSensorChecks::is_empty")]
    fpga_sensors: FpgaSensorChecks,
    fpga_transfers_checked: usize,
    slots: Vec<SlotResult<Option<CaptureError>>>,
}

fn replay(capture: Capture) -> Result<Report, Box<dyn std::error::Error>> {
    if capture.schema_version != 1 {
        return Err("unsupported S21e capture schema".into());
    }
    let sweep = S21eSweep::new(
        &capture.board_target,
        &capture.hashboard,
        capture.chain,
        capture.order,
    )?;
    let mut bus = ReplayBus {
        events: capture.events.into_iter(),
        ..ReplayBus::default()
    };
    let slots = sweep.acquire(&mut bus);
    if let Some(detail) = bus.mismatch {
        return Err(detail.into());
    }
    if bus.events.len() != 0 {
        return Err("unexpected events after the sweep".into());
    }
    Ok(Report {
        schema_version: 1,
        board_target: capture.board_target,
        hashboard: capture.hashboard,
        chain: capture.chain,
        order: capture.order,
        complete: slots.iter().all(|slot| slot.outcome.is_ok()),
        physical_binding_verified: false,
        calibrated: false,
        fpga_select: bus.fpga_select,
        fpga_sensors: bus.fpga_sensors,
        fpga_transfers_checked: bus.fpga_transfers_checked,
        slots,
    })
}

async fn run() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args_os().skip(1);
    let frame_mode = match (args.next(), args.next()) {
        (None, None) => false,
        (Some(mode), None) if mode == "--frame" => true,
        _ => return Err("supply a capture on standard input".into()),
    };
    let limit = if frame_mode {
        frame::MAX_FRAME_BYTES
    } else {
        MAX_CAPTURE_BYTES
    };
    let mut raw = Vec::new();
    tokio::io::stdin()
        .take(limit + 1)
        .read_to_end(&mut raw)
        .await?;
    if raw.len() as u64 > limit {
        return Err(if frame_mode {
            "S21e frame exceeds 1 MiB"
        } else {
            "S21e capture exceeds 256 KiB"
        }
        .into());
    }
    let mut encoded = if frame_mode {
        frame::replay(&raw)?
    } else {
        serde_json::to_vec_pretty(&replay(serde_json::from_slice(&raw)?)?)?
    };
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
            eprintln!("S21e Hydro replay failed. {error}");
            ExitCode::from(2)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};

    fn select(reply: Value, write_polls: Value) -> (Result<u8, Option<CaptureError>>, ReplayBus) {
        let event = serde_json::from_value(json!({
            "op": "select",
            "chain": 0,
            "mask": 32,
            "fpga_command": { "word_index": 12, "value": 0x00e00020 },
            "fpga_write_completion": { "before": 0x80000020_u32, "after": write_polls },
            "reply": reply,
        }))
        .unwrap();
        let mut bus = ReplayBus {
            events: vec![event].into_iter(),
            ..ReplayBus::default()
        };
        (bus.select(0, 32), bus)
    }

    #[test]
    fn completed_select_write_requires_a_separate_raw_readback() {
        let done = 0x80000020_u32;
        let write = json!([0, done]);
        let (result, bus) = select(json!(32), write.clone());
        assert!(matches!(result, Err(None)));
        assert!(bus.mismatch.is_some());
        let readback = json!({ "fpga_completion": { "before": done, "after": [0, done] } });
        let (result, bus) = select(readback, write);
        assert!(matches!(result, Ok(32)));
        assert_eq!(bus.fpga_transfers_checked, 2);
    }

    #[test]
    fn stale_select_completion_cannot_authorize_a_readback() {
        let done = 0x80000020_u32;
        let (result, bus) = select(Value::Null, json!([done]));
        assert!(matches!(
            result,
            Err(Some(CaptureError::Fpga {
                fpga: CompletionFault::CompletionWithoutBusy
            }))
        ));
        assert!(bus.mismatch.is_none());
        let readback = json!({ "fpga_completion": { "before": done, "after": [0, done] } });
        let (result, bus) = select(readback, json!([done]));
        assert!(matches!(result, Err(None)));
        assert!(bus.mismatch.is_some());
    }
}

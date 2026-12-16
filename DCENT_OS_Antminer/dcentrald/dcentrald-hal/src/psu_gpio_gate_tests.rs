use super::*;
use std::collections::VecDeque;
use std::sync::Mutex;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum FakeOp {
    EnsureExported,
    ReadDirection,
    ReadValue,
    WriteDirection(String),
    WriteValue(bool),
    Unexport,
}

impl FakeOp {
    fn label(&self) -> String {
        match self {
            Self::EnsureExported => "export".into(),
            Self::ReadDirection => "read_direction".into(),
            Self::ReadValue => "read_value".into(),
            Self::WriteDirection(dir) => format!("direction:{dir}"),
            Self::WriteValue(high) => format!("value:{}", *high as u8),
            Self::Unexport => "unexport".into(),
        }
    }
}

#[derive(Debug)]
struct FakeGpioState {
    operations: Vec<FakeOp>,
    direction: String,
    value: bool,
    before: Vec<Option<bool>>,
    fail_on: Option<(FakeOp, usize)>,
    failed_index: Option<usize>,
    read_overrides: VecDeque<bool>,
}

#[derive(Debug)]
pub(super) struct FakeGpioIo {
    state: Mutex<FakeGpioState>,
}

impl FakeGpioIo {
    pub(super) fn inherited(direction: &str, value: bool) -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(FakeGpioState {
                operations: Vec::new(),
                direction: direction.to_string(),
                value,
                before: Vec::new(),
                fail_on: None,
                failed_index: None,
                read_overrides: VecDeque::new(),
            }),
        })
    }

    pub(super) fn fail_on(&self, op: FakeOp, skip: usize) {
        self.state.lock().unwrap().fail_on = Some((op, skip));
    }

    pub(super) fn override_next_read(&self, value: bool) {
        self.state.lock().unwrap().read_overrides.push_back(value);
    }

    pub(super) fn snapshot(&self) -> (Vec<FakeOp>, String, bool) {
        let state = self.state.lock().unwrap();
        (
            state.operations.clone(),
            state.direction.clone(),
            state.value,
        )
    }

    fn record(state: &mut FakeGpioState, operation: FakeOp) -> Result<()> {
        let call_index = state.operations.len();
        state
            .before
            .push((state.direction == "out").then_some(state.value));
        state.operations.push(operation.clone());
        if let Some((op, skip)) = &mut state.fail_on {
            if *op == operation
                || matches!((&*op, &operation),
                (FakeOp::WriteDirection(wanted), FakeOp::WriteDirection(_)) if wanted == "*")
            {
                if *skip == 0 {
                    state.fail_on = None;
                    state.failed_index = Some(call_index);
                    return Err(HalError::Gpio(format!(
                        "injected GPIO failure at call {call_index}"
                    )));
                }
                *skip -= 1;
            }
        }
        Ok(())
    }
}

impl GpioIo for FakeGpioIo {
    fn ensure_exported(&self, _gpio: u32) -> Result<ExportOutcome> {
        let mut state = self.state.lock().unwrap();
        Self::record(&mut state, FakeOp::EnsureExported)?;
        Ok(ExportOutcome::Existed)
    }

    fn read_direction(&self, _gpio: u32) -> Result<String> {
        let mut state = self.state.lock().unwrap();
        Self::record(&mut state, FakeOp::ReadDirection)?;
        Ok(state.direction.clone())
    }

    fn read_value(&self, _gpio: u32) -> Result<bool> {
        let mut state = self.state.lock().unwrap();
        Self::record(&mut state, FakeOp::ReadValue)?;
        Ok(state.read_overrides.pop_front().unwrap_or(state.value))
    }

    fn write_direction(&self, _gpio: u32, direction: &str) -> Result<()> {
        let mut state = self.state.lock().unwrap();
        Self::record(&mut state, FakeOp::WriteDirection(direction.to_string()))?;
        state.direction = if matches!(direction, "high" | "low") {
            "out".to_string()
        } else {
            direction.to_string()
        };
        if direction == "high" {
            state.value = true;
        } else if matches!(direction, "low" | "out") {
            state.value = false;
        }
        Ok(())
    }

    fn write_value(&self, _gpio: u32, high: bool) -> Result<()> {
        let mut state = self.state.lock().unwrap();
        Self::record(&mut state, FakeOp::WriteValue(high))?;
        state.value = high;
        Ok(())
    }

    fn unexport(&self, _gpio: u32) -> Result<()> {
        let mut state = self.state.lock().unwrap();
        Self::record(&mut state, FakeOp::Unexport)
    }
}

// The runner can extract the same records from --nocapture, or set
// WP15_GPIO_TRACE_DIR to collect one JSON file per case on either revision.
fn record_off_trace(
    io: &FakeGpioIo,
    active_low: bool,
    inherited: bool,
    start: usize,
    phase: &str,
    fault: &str,
    success: bool,
) -> bool {
    let state = io.state.lock().unwrap();
    let final_raw = (state.direction == "out").then_some(state.value);
    let mut samples = Vec::new();
    let mut driven = false;
    let off_direction = if active_low { "high" } else { "low" };
    let mut safe = success
        && state.operations.get(start) == Some(&FakeOp::WriteDirection(off_direction.into()));
    for (i, op) in state.operations.iter().enumerate().skip(start) {
        let raw = state.before.get(i + 1).copied().unwrap_or(final_raw);
        let ok = state.failed_index != Some(i);
        if ok && matches!(op, FakeOp::WriteDirection(_) | FakeOp::WriteValue(_)) {
            driven = true;
        }
        safe &= (!driven || raw == Some(active_low)) && *op != FakeOp::Unexport;
        samples.push(serde_json::json!({"op": op.label(), "ok": ok, "raw": raw.map(u8::from)}));
    }
    let polarity = if active_low {
        "active_low"
    } else {
        "active_high"
    };
    let record = serde_json::json!({
        "target": "am2-gpio907", "gpio": 907, "polarity": polarity,
        "inherited": {"direction": "out", "raw": u8::from(inherited), "active_low": 0},
        "phase": phase, "fault": fault, "samples": samples, "success": success,
    });
    println!("WP15_GPIO_TRACE {record}");
    if let Some(dir) = std::env::var_os("WP15_GPIO_TRACE_DIR") {
        let path = Path::new(&dir).join(format!("{phase}-{fault}-{polarity}.json"));
        fs::create_dir_all(dir).unwrap();
        fs::write(path, record.to_string()).unwrap();
    }
    // A known saved output needs one atomic restore. Terminal paths
    // (including an unreadable saved output) must finish by verifying it.
    let verified = (phase == "restore" && fault == "none")
        || state.operations.last() == Some(&FakeOp::ReadValue);
    safe && verified && driven && final_raw == Some(active_low)
}

#[test]
fn terminal_off_has_no_on_sample() {
    let mut safe = true;
    for active_low in [false, true] {
        let off = active_low;
        let on = !off;

        for (fault, injection) in [
            ("none", None),
            (
                "terminal_direction",
                Some(FakeOp::WriteDirection("*".into())),
            ),
            ("terminal_value", Some(FakeOp::WriteValue(off))),
            ("terminal_readback", Some(FakeOp::ReadValue)),
        ] {
            let io = FakeGpioIo::inherited("out", on);
            let mut gate =
                PsuGpioGate::assert_resolved_with_io(907, active_low, io.clone()).unwrap();
            let start = io.snapshot().0.len();
            let retry = injection.is_some();
            if let Some(op) = injection {
                io.fail_on(op, 0);
            }
            let result = gate.force_safe_off_verified();
            let expected = if retry {
                result.is_err() && gate.terminal_off_retry == Some(off)
            } else {
                result.is_ok_and(|r| r.gpio() == 907 && r.off_level() == off)
            };
            drop(gate);
            let phase = if retry { "drop_retry" } else { "terminal" };
            safe &= record_off_trace(&io, active_low, on, start, phase, fault, expected);
        }

        for fault in ["initial_direction", "on_write", "assert_readback"] {
            let io = FakeGpioIo::inherited("out", on);
            match fault {
                "initial_direction" => io.fail_on(FakeOp::WriteDirection("*".into()), 0),
                "on_write" => io.fail_on(FakeOp::WriteValue(on), 0),
                _ => {
                    io.override_next_read(on); // inherited value
                    io.override_next_read(off); // mismatched ON readback
                }
            }
            let rejected =
                PsuGpioGate::assert_resolved_with_io(907, active_low, io.clone()).is_err();
            // Rollback starts immediately after the failed assertion operation.
            let start = {
                let state = io.state.lock().unwrap();
                state
                    .failed_index
                    .or_else(|| {
                        state
                            .operations
                            .iter()
                            .enumerate()
                            .filter(|(_, op)| **op == FakeOp::ReadValue)
                            .nth(1)
                            .map(|(i, _)| i)
                    })
                    .unwrap()
                    + 1
            };
            safe &= record_off_trace(&io, active_low, on, start, "rollback", fault, rejected);
        }

        for fault in ["none", "inherited_read"] {
            let io = FakeGpioIo::inherited("out", off);
            if fault == "inherited_read" {
                io.fail_on(FakeOp::ReadValue, 0);
            }
            let mut gate =
                PsuGpioGate::assert_resolved_with_io(907, active_low, io.clone()).unwrap();
            let start = io.snapshot().0.len();
            let restored = gate.deassert().is_ok();
            drop(gate);
            safe &= record_off_trace(&io, active_low, off, start, "restore", fault, restored);
        }
    }
    assert!(safe);
}

#[test]
#[cfg(not(any(feature = "lab", feature = "sim-hal", feature = "recovery-tool")))]
fn release_gate_refuses_non_recipe_gpio_before_export() {
    // Even a perfectly plausible alias for 907 is outside the recipe. The
    // refusal below names the authorization check, independent of host DT.
    assert_eq!(
        gpio_from_dt_blob(b"foreign_alias\0", 907, "foreign_alias"),
        Some(907)
    );
    for spec in [
        "gpio:901",
        "901",
        "label:HB0_RESET",
        "label:foreign_alias",
        "unknown_label",
    ] {
        let io = FakeGpioIo::inherited("out", false);
        let result = PsuGpioGate::assert_with_io(Some(spec), io.clone());
        assert!(result.is_err());
        assert!(
            matches!(result, Err(HalError::Gpio(s)) if s.contains("outside the AM2 PWR_CONTROL recipe"))
        );
        assert!(io.snapshot().0.is_empty());
    }
    for invalid in ["label:", "gpio:abc"] {
        let io = FakeGpioIo::inherited("out", false);
        assert!(PsuGpioGate::assert_with_io(Some(invalid), io.clone()).is_err());
        assert!(io.snapshot().0.is_empty());
    }
}

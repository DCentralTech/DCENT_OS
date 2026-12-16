//! Classify captured status words from the FR-1.42 S21e FPGA I²C register.
//! The reference is the held stock ARM binary, especially 0x66bc0 and 0x66c30.

use serde::{Deserialize, Serialize};

// The stock loop tests the old counter against 600 after every unsuccessful
// poll, so it can read the register 601 times. This is a sample count, not
// a timing guarantee for a live transport.
const MAX_POLLS: usize = 601;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FpgaCompletionTrace {
    /// Status sampled immediately before issuing this command.
    pub before: u32,
    /// Ordered post-command samples. The capture may end early.
    pub after: Vec<u32>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CompletionFault {
    NotReady,
    UnexpectedStatus { word: u32 },
    CompletionWithoutBusy,
    Timeout,
    Incomplete,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum TraceError {
    #[error("FPGA completion trace exceeds 601 polls")]
    TooManyPolls,
    #[error("FPGA completion trace has polls after the transaction stopped")]
    PollsAfterStop,
}

impl FpgaCompletionTrace {
    /// Stock treats bit 31 as ready before a command, then accepts only
    /// state 10 as completion. An identical pre-existing 10 can survive
    /// an unsuccessful write, so require a fresh 00 before accepting 10.
    /// States 01 and 11 have no qualified completion interpretation here.
    pub fn decode(&self) -> Result<Result<u8, CompletionFault>, TraceError> {
        if self.after.len() > MAX_POLLS {
            return Err(TraceError::TooManyPolls);
        }
        if self.before >> 31 == 0 {
            return if self.after.is_empty() {
                Ok(Err(CompletionFault::NotReady))
            } else {
                Err(TraceError::PollsAfterStop)
            };
        }

        let mut saw_busy = false;
        let mut saw_uncorrelated_completion = false;
        for (index, &word) in self.after.iter().enumerate() {
            let terminal = match word >> 30 {
                0 => {
                    saw_busy = true;
                    continue;
                }
                2 if saw_busy => Ok(word as u8),
                2 => {
                    saw_uncorrelated_completion = true;
                    continue;
                }
                _ => Err(CompletionFault::UnexpectedStatus { word }),
            };
            if index + 1 != self.after.len() {
                return Err(TraceError::PollsAfterStop);
            }
            return Ok(terminal);
        }

        let fault = match (saw_busy, saw_uncorrelated_completion, self.after.len()) {
            (false, true, _) => CompletionFault::CompletionWithoutBusy,
            (_, _, MAX_POLLS) => CompletionFault::Timeout,
            _ => CompletionFault::Incomplete,
        };
        Ok(Err(fault))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn trace(before: u32, after: &[u32]) -> FpgaCompletionTrace {
        FpgaCompletionTrace {
            before,
            after: after.to_vec(),
        }
    }

    #[test]
    fn old_completion_cannot_supply_a_byte_after_a_new_write() {
        let stale = 0x8000_0020;
        assert_eq!(
            trace(stale, &[stale, stale]).decode(),
            Ok(Err(CompletionFault::CompletionWithoutBusy))
        );
        assert_eq!(
            trace(stale, &[stale, 0, 0x8000_00ff]).decode(),
            Ok(Ok(0xff))
        );
        assert_eq!(trace(stale, &[0x00e0_0020, stale]).decode(), Ok(Ok(0x20)));
        assert_eq!(
            trace(stale, &[stale, 0]).decode(),
            Ok(Err(CompletionFault::Incomplete))
        );
    }

    #[test]
    fn reserved_states_and_missing_completions_stay_distinct() {
        let ready = 0x8000_0000;
        assert_eq!(trace(0, &[]).decode(), Ok(Err(CompletionFault::NotReady)));
        assert_eq!(
            trace(0, &[0, ready]).decode(),
            Err(TraceError::PollsAfterStop)
        );
        for word in [0x4000_0012, 0xc000_0012] {
            assert_eq!(
                trace(ready, &[0, word]).decode(),
                Ok(Err(CompletionFault::UnexpectedStatus { word }))
            );
        }
        assert_eq!(
            trace(ready, &[0, 0]).decode(),
            Ok(Err(CompletionFault::Incomplete))
        );
    }

    #[test]
    fn bounds_and_terminal_order_are_enforced() {
        let ready = 0x8000_0000;
        let mut polls = vec![0; MAX_POLLS];
        assert_eq!(
            trace(ready, &polls).decode(),
            Ok(Err(CompletionFault::Timeout))
        );
        polls[MAX_POLLS - 1] = ready;
        assert_eq!(trace(ready, &polls).decode(), Ok(Ok(0)));
        polls.push(0);
        assert_eq!(trace(ready, &polls).decode(), Err(TraceError::TooManyPolls));
        assert_eq!(
            trace(ready, &[0, ready, 0]).decode(),
            Err(TraceError::PollsAfterStop)
        );
    }
}

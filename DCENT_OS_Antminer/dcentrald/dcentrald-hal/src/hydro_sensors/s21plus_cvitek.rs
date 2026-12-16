//! Offline TMP451 transfer contract for the February 2025 S21+ Hydro Cvitek.
//!
//! Source and reproduction:
//! s21plus-hydro-cvitek-sensors.md. All inputs are caller-owned records.

use serde::{Deserialize, Serialize};
use thiserror::Error;

pub const BOARD_TARGET: &str = "cv1835-s21plus-hydro";
pub const HASHBOARD: &str = "H6HB70701";
pub const STOCK_MINER_SHA256: &str =
    "d8813bc5ced4253e1f17bcd203299b93f81883d82f5ebafc7c42d175a2fb0c1b";

// The stock open helper at 0x60d84 selects /dev/i2c-0. The mux helpers
// at 0x1820c and 0x182a8 encode address 0x70 + chain and one channel bit.
// The TMP451 read at 0x185f0 uses 0x4c. The Linux helpers at 0x74214
// and 0x74474 use I2C_SLAVE with the seven-bit address.
const BUS: u8 = 0;
const I2C_SLAVE: u32 = 0x0703;
const FIRST_MUX: u8 = 0x70;
const TMP451_ADDRESS: u8 = 0x4c;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Tmp451Register {
    Local,
    Remote,
}

impl Tmp451Register {
    const fn pointer(self) -> u8 {
        match self {
            Self::Local => super::TMP451_LOCAL_TEMP_REGISTER,
            Self::Remote => 1,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum Request {
    SelectSlave { request: u32, address: u8 },
    WriteByte { byte: u8 },
    Read { length: u8 },
}

impl Request {
    const fn expected_return(self) -> i32 {
        match self {
            Self::SelectSlave { .. } => 0,
            Self::WriteByte { .. } | Self::Read { .. } => 1,
        }
    }
}

/// A raw Linux return value and an optional byte observed in the read buffer.
/// A failed read can leave that buffer unchanged.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Observation {
    pub request: Request,
    pub return_code: i32,
    pub read_byte: Option<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Stage {
    MuxSlave,
    MuxWrite,
    SensorPointerSlave,
    SensorPointerWrite,
    SensorReadSlave,
    SensorRead,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FailureKind {
    NegativeReturn,
    ShortTransfer,
    UnexpectedReturn,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum ReplayOutcome {
    Sample {
        raw: u8,
    },
    TransferFailed {
        stage: Stage,
        kind: FailureKind,
        return_code: i32,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum ReplayError {
    #[error("expected the exact cv1835-s21plus-hydro board target")]
    BoardTarget,
    #[error("expected the exact H6HB70701 hashboard")]
    Hashboard,
    #[error("expected the exact February 2025 Cvitek bmminer SHA-256")]
    StockMiner,
    #[error("expected the stock /dev/i2c-0 bus")]
    Bus,
    #[error("S21+ Hydro chain slot must be 0, 1, or 2")]
    Chain,
    #[error("TMP451 local requires channel 0 through 3 and remote requires channel 1")]
    Channel,
    #[error("unexpected operations after the stock transfer")]
    ExtraOperations,
    #[error("wrong request at {stage:?}, expected {expected:?}")]
    WrongRequest { stage: Stage, expected: Request },
    #[error("a byte was recorded outside the read stage at {stage:?}")]
    UnexpectedReadByte { stage: Stage },
    #[error("the completed sensor read is missing its raw byte")]
    MissingReadByte,
    #[error("capture ended before {stage:?} with no failed transfer")]
    IncompleteCapture { stage: Stage },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Tmp451Read {
    chain: u8,
    channel: u8,
    register: Tmp451Register,
}

impl Tmp451Read {
    pub fn new(
        board_target: &str,
        hashboard: &str,
        stock_miner_sha256: &str,
        bus: u8,
        chain: u8,
        channel: u8,
        register: Tmp451Register,
    ) -> Result<Self, ReplayError> {
        if board_target != BOARD_TARGET {
            return Err(ReplayError::BoardTarget);
        }
        if hashboard != HASHBOARD {
            return Err(ReplayError::Hashboard);
        }
        if stock_miner_sha256 != STOCK_MINER_SHA256 {
            return Err(ReplayError::StockMiner);
        }
        if bus != BUS {
            return Err(ReplayError::Bus);
        }
        if chain > 2 {
            return Err(ReplayError::Chain);
        }
        // The signed H6HB70701 declaration labels channel 4 LM75A,
        // even though the conditional monitor branch uses TMP451 there.
        // This read covers the intersection of the two inputs.
        let admitted = match register {
            Tmp451Register::Local => channel <= 3,
            Tmp451Register::Remote => channel == 1,
        };
        if !admitted {
            return Err(ReplayError::Channel);
        }
        Ok(Self {
            chain,
            channel,
            register,
        })
    }

    fn requests(self) -> [(Stage, Request); 6] {
        let mux = Request::SelectSlave {
            request: I2C_SLAVE,
            address: FIRST_MUX + self.chain,
        };
        let sensor = Request::SelectSlave {
            request: I2C_SLAVE,
            address: TMP451_ADDRESS,
        };
        [
            (Stage::MuxSlave, mux),
            (
                Stage::MuxWrite,
                Request::WriteByte {
                    byte: 1 << self.channel,
                },
            ),
            (Stage::SensorPointerSlave, sensor),
            (
                Stage::SensorPointerWrite,
                Request::WriteByte {
                    byte: self.register.pointer(),
                },
            ),
            (Stage::SensorReadSlave, sensor),
            (Stage::SensorRead, Request::Read { length: 1 }),
        ]
    }

    /// Replay one ordered transfer. A capture may end at the point of a
    /// recorded failure, or retain subsequent stock operations. Any such
    /// operations must still match their stage and cannot overwrite the
    /// first failure. No byte is produced before all six stages complete.
    pub fn replay(self, observations: &[Observation]) -> Result<ReplayOutcome, ReplayError> {
        let requests = self.requests();
        if observations.len() > requests.len() {
            return Err(ReplayError::ExtraOperations);
        }
        let mut entries = observations.iter();
        let mut mux_ioctl_failed = false;
        let mut outcome = None;
        for (stage, expected) in requests {
            // The stock Linux helper skips write() after a negative ioctl.
            // The outer mux selector swallows that return and can continue
            // at the sensor. Such a tail cannot restore a sample.
            if stage == Stage::MuxWrite && mux_ioctl_failed {
                continue;
            }
            let Some(observed) = entries.next() else {
                return outcome.ok_or(ReplayError::IncompleteCapture { stage });
            };
            if observed.request != expected {
                return Err(ReplayError::WrongRequest { stage, expected });
            }
            if stage != Stage::SensorRead && observed.read_byte.is_some() {
                return Err(ReplayError::UnexpectedReadByte { stage });
            }
            let expected_return = expected.expected_return();
            let return_code = observed.return_code;
            if return_code != expected_return {
                if stage == Stage::MuxSlave && return_code < 0 {
                    mux_ioctl_failed = true;
                }
                let kind = if return_code < 0 {
                    FailureKind::NegativeReturn
                } else if return_code < expected_return {
                    FailureKind::ShortTransfer
                } else {
                    FailureKind::UnexpectedReturn
                };
                outcome.get_or_insert(ReplayOutcome::TransferFailed {
                    stage,
                    kind,
                    return_code,
                });
            } else if stage == Stage::SensorRead {
                let raw = observed.read_byte.ok_or(ReplayError::MissingReadByte)?;
                outcome.get_or_insert(ReplayOutcome::Sample { raw });
            }
        }
        if entries.next().is_some() {
            return Err(ReplayError::ExtraOperations);
        }
        outcome.ok_or(ReplayError::MissingReadByte)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read() -> Tmp451Read {
        Tmp451Read::new(
            BOARD_TARGET,
            HASHBOARD,
            STOCK_MINER_SHA256,
            0,
            2,
            1,
            Tmp451Register::Remote,
        )
        .unwrap()
    }

    fn transfer(raw: u8) -> [Observation; 6] {
        [
            Observation {
                request: Request::SelectSlave {
                    request: 0x703,
                    address: 0x72,
                },
                return_code: 0,
                read_byte: None,
            },
            Observation {
                request: Request::WriteByte { byte: 0x02 },
                return_code: 1,
                read_byte: None,
            },
            Observation {
                request: Request::SelectSlave {
                    request: 0x703,
                    address: 0x4c,
                },
                return_code: 0,
                read_byte: None,
            },
            Observation {
                request: Request::WriteByte { byte: 0x01 },
                return_code: 1,
                read_byte: None,
            },
            Observation {
                request: Request::SelectSlave {
                    request: 0x703,
                    address: 0x4c,
                },
                return_code: 0,
                read_byte: None,
            },
            Observation {
                request: Request::Read { length: 1 },
                return_code: 1,
                read_byte: Some(raw),
            },
        ]
    }

    #[test]
    fn genuine_zero_and_all_other_raw_bytes_survive_exact_completion() {
        for raw in 0..=u8::MAX {
            assert_eq!(
                read().replay(&transfer(raw)),
                Ok(ReplayOutcome::Sample { raw })
            );
        }
    }

    #[test]
    fn all_negative_stages_keep_the_original_result_even_with_a_later_byte() {
        for (index, stage) in [
            Stage::MuxSlave,
            Stage::MuxWrite,
            Stage::SensorPointerSlave,
            Stage::SensorPointerWrite,
            Stage::SensorReadSlave,
            Stage::SensorRead,
        ]
        .into_iter()
        .enumerate()
        {
            let mut observations = transfer(0).to_vec();
            observations[index].return_code = -121;
            if index == 0 {
                observations.remove(1);
            }
            for trace in [&observations[..=index], &observations[..]] {
                assert_eq!(
                    read().replay(trace),
                    Ok(ReplayOutcome::TransferFailed {
                        stage,
                        kind: FailureKind::NegativeReturn,
                        return_code: -121,
                    })
                );
            }
        }
    }

    #[test]
    fn zero_count_writes_and_read_are_not_genuine_zero() {
        for (index, stage) in [
            (1, Stage::MuxWrite),
            (3, Stage::SensorPointerWrite),
            (5, Stage::SensorRead),
        ] {
            let mut observations = transfer(0);
            observations[index].return_code = 0;
            assert_eq!(
                read().replay(&observations),
                Ok(ReplayOutcome::TransferFailed {
                    stage,
                    kind: FailureKind::ShortTransfer,
                    return_code: 0,
                })
            );
        }
    }

    #[test]
    fn ioctl_does_not_treat_a_positive_result_as_completion() {
        let mut observations = transfer(0);
        observations[4].return_code = 1;
        assert_eq!(
            read().replay(&observations),
            Ok(ReplayOutcome::TransferFailed {
                stage: Stage::SensorReadSlave,
                kind: FailureKind::UnexpectedReturn,
                return_code: 1,
            })
        );
    }

    #[test]
    fn stale_byte_cannot_hide_missing_or_conflicting_operations() {
        let mut observations = transfer(0);
        assert_eq!(
            read().replay(&observations[..5]),
            Err(ReplayError::IncompleteCapture {
                stage: Stage::SensorRead
            })
        );
        observations[5].read_byte = None;
        assert_eq!(
            read().replay(&observations),
            Err(ReplayError::MissingReadByte)
        );
        observations[1].return_code = -1;
        observations[2].request = Request::SelectSlave {
            request: 0x703,
            address: 0x98,
        };
        assert!(matches!(
            read().replay(&observations),
            Err(ReplayError::WrongRequest {
                stage: Stage::SensorPointerSlave,
                ..
            })
        ));
    }

    #[test]
    fn exact_mux_mask_register_pointer_and_ioctl_are_checked() {
        let mut observations = transfer(0);
        for (index, wrong) in [
            (
                0,
                Request::SelectSlave {
                    request: 0x703,
                    address: 0x71,
                },
            ),
            (1, Request::WriteByte { byte: 0x06 }),
            (3, Request::WriteByte { byte: 0x00 }),
            (
                4,
                Request::SelectSlave {
                    request: 0x706,
                    address: 0x4c,
                },
            ),
            (5, Request::Read { length: 2 }),
        ] {
            let correct = observations[index].request;
            observations[index].request = wrong;
            assert!(matches!(
                read().replay(&observations),
                Err(ReplayError::WrongRequest { .. })
            ));
            observations[index].request = correct;
        }
    }

    #[test]
    fn exact_identity_and_supported_channels_are_bound() {
        use Tmp451Register::{Local, Remote};
        let make = |board, hashboard, digest, bus, chain, channel, register| {
            Tmp451Read::new(board, hashboard, digest, bus, chain, channel, register)
        };
        let exact = |chain, channel, register| {
            make(
                BOARD_TARGET,
                HASHBOARD,
                STOCK_MINER_SHA256,
                0,
                chain,
                channel,
                register,
            )
        };
        assert_eq!(
            make(
                "am2-s21plus-hydro",
                HASHBOARD,
                STOCK_MINER_SHA256,
                0,
                0,
                0,
                Local
            ),
            Err(ReplayError::BoardTarget)
        );
        assert_eq!(
            make(
                BOARD_TARGET,
                "H6HB70801",
                STOCK_MINER_SHA256,
                0,
                0,
                0,
                Local
            ),
            Err(ReplayError::Hashboard)
        );
        assert_eq!(
            make(BOARD_TARGET, HASHBOARD, "different", 0, 0, 0, Local),
            Err(ReplayError::StockMiner)
        );
        assert_eq!(
            make(BOARD_TARGET, HASHBOARD, STOCK_MINER_SHA256, 1, 0, 0, Local),
            Err(ReplayError::Bus)
        );
        assert_eq!(exact(3, 0, Local), Err(ReplayError::Chain));
        for channel in 0..=3 {
            assert!(exact(0, channel, Local).is_ok());
        }
        for channel in 4..=7 {
            assert_eq!(exact(0, channel, Local), Err(ReplayError::Channel));
        }
        assert_eq!(exact(0, 0, Remote), Err(ReplayError::Channel));
        assert!(exact(0, 1, Remote).is_ok());
    }
}

// SPDX-License-Identifier: GPL-3.0-only
//! CPU preparation of S23e work from a pool template and an enumerated inventory.
//! The captured FR-1.8 profile declares four boards with 80 chips apiece. Chain
//! selectors come from the caller's inventory; board position is not a selector.
//! This type has no transport, publication, slot-retirement or submit capability.

use crate::s23e_u2h_mining_work::{PreparedJob, QualificationError};
use dcentrald_stratum::types::JobTemplate;

const BOARD_COUNT: usize = 4;
const CHIPS_PER_BOARD: u16 = 80;
const STOCK_SHA: &str = "ae5c7ba7ad9fc676ed3440ce1e10db314fa9627c1d917e7d4fd3f229652458d1";

/// This FR-1.8 release has a single BMU member. The minerfs payload is a
/// separately hashed extent inside it. Inputs describe observations only.
#[derive(Clone, Copy)]
pub(crate) struct StockIdentity<'a> {
    pub(crate) board_target: &'a str,
    pub(crate) release: &'a str,
    pub(crate) package_sha256: &'a str,
    pub(crate) member_sha256: &'a str,
    pub(crate) minerfs_sha256: &'a str,
}

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub(crate) enum Profile {
    U2hb83601,
    U2hb83602,
}

impl Profile {
    fn from_manifest(
        stock: StockIdentity<'_>,
        profile: &str,
        topology_sha256: &str,
    ) -> Result<Self, WorkError> {
        if stock.board_target != "am2-s23e-u2h"
            || stock.release != "20260921"
            || stock.package_sha256 != STOCK_SHA
            || stock.member_sha256 != STOCK_SHA
            || stock.minerfs_sha256
                != "b0e514964b6f8642c5028990283e3bccabafe83e8b31ef0a6baceb5cbdcb995e"
        {
            return Err(WorkError::StockIdentity);
        }
        // Hashes of the two original FR-1.8 topology files in minerfs.
        match (profile, topology_sha256) {
            ("U2HB83601", "b766947ec4e27add208350fb1cae2aef07bddfbf9471df389a0c2cf1471976a5") => {
                Ok(Self::U2hb83601)
            }
            ("U2HB83602", "422a5724ab460c3db79a4fe67893181ae2aae0c1619713d9194905b646f3083f") => {
                Ok(Self::U2hb83602)
            }
            _ => Err(WorkError::ProfileIdentity),
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum WorkError {
    StockIdentity,
    ProfileIdentity,
    BoardCount,
    IdentityMismatch,
    ChipCount,
    InvalidSelector,
    RepeatedSelector,
    Job(QualificationError),
}

#[derive(Clone, Copy)]
pub(crate) struct EnumeratedChain {
    pub(crate) selector: u8,
    pub(crate) installed_profile: Profile,
    pub(crate) chips: u16,
}

/// Binds all four chain selectors once before accepting a pool job. Successful
/// construction is inventory consistency only. A caller must separately verify
/// signed image roles and acquire custody before interacting with peripherals.
#[derive(Debug)]
pub(crate) struct Inventory {
    selectors: [u8; BOARD_COUNT],
}

impl Inventory {
    pub(crate) fn bind(
        stock: StockIdentity<'_>,
        profile: &str,
        topology_sha256: &str,
        chains: &[EnumeratedChain],
    ) -> Result<Self, WorkError> {
        let expected = Profile::from_manifest(stock, profile, topology_sha256)?;
        let chains: &[EnumeratedChain; BOARD_COUNT] =
            chains.try_into().map_err(|_| WorkError::BoardCount)?;
        let mut seen = 0u16;
        for chain in chains {
            if chain.installed_profile != expected {
                return Err(WorkError::IdentityMismatch);
            }
            if chain.chips != CHIPS_PER_BOARD {
                return Err(WorkError::ChipCount);
            }
            let bit = 1u16
                .checked_shl(u32::from(chain.selector))
                .ok_or(WorkError::InvalidSelector)?;
            if seen & bit != 0 {
                return Err(WorkError::RepeatedSelector);
            }
            seen |= bit;
        }
        Ok(Self {
            selectors: chains.map(|chain| chain.selector),
        })
    }

    /// One global FPGA history index describes the broadcast. Preserve each
    /// exact selector on its immutable job so returns cannot migrate chains.
    pub(crate) fn prepare(
        &self,
        template: &JobTemplate,
        history_index: u16,
    ) -> Result<Vec<PreparedJob>, WorkError> {
        self.selectors
            .iter()
            .map(|&selector| {
                PreparedJob::from_pool_job(template, selector, history_index)
                    .map_err(WorkError::Job)
            })
            .collect()
    }
}

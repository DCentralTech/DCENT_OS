// SPDX-License-Identifier: GPL-3.0-only
//! Offline-checkable, transport-independent work preparation. The caller supplies the
//! installed product identity, independently observed chain identities and assigned
//! addresses, and three already allocated Stratum jobs. No bus/rail or submission API.
//! Stock source digest and member digest coincide for a non-merged BMU.

use dcentrald_stratum::{JobTemplate, MiningWork, WorkBuildError, WorkBuilder, WorkGeneration};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Controller {
    Zynq,
    Cv1835,
    Amlogic,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Medium {
    Water,
    Air,
    Immersion,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct StockIdentity<'a> {
    pub board_target: &'a str,
    pub controller: Controller,
    pub medium: Medium,
    pub stock_sha256: &'a str,
    pub member_sha256: &'a str,
}

pub(crate) struct ChainIdentity<'a, 'observation> {
    pub slot: u8,
    pub selector: &'a str,
    pub chip_id: u16,
    /// Chip addresses observed after assignment, in any arrival order.
    pub addresses: &'observation [u8],
}

struct StockProfile {
    identity: StockIdentity<'static>,
    selectors: &'static [&'static str],
    chip_id: u16,
    count: usize,
    interval: u8,
}

// The single-component immersion archives identify the selector in their signed
// headers. Their sealed payloads and the T21 AML member cannot bind the carrier
// transport to a live PSU or cooling supervisor.
const IMMERSION_BASE: &str = "ed69008ff01c5668374e38f0f607ca5e04a16fa8eb61bc840b04fbf1e35117ce";
const IMMERSION_XP: &str = "861bb50fab4e36c81c0fe4d3fdea671da5d2653604cf61a170b5e444f3d552a0";
const PENDING_IDENTITIES: &[(StockIdentity, Refusal)] = &[
    (
        StockIdentity {
            board_target: "amlogic-s21imm",
            controller: Controller::Amlogic,
            medium: Medium::Immersion,
            stock_sha256: IMMERSION_BASE,
            member_sha256: IMMERSION_BASE,
        },
        Refusal::ImmersionOwnerUnavailable,
    ),
    (
        StockIdentity {
            board_target: "amlogic-s21xpimm",
            controller: Controller::Amlogic,
            medium: Medium::Immersion,
            stock_sha256: IMMERSION_XP,
            member_sha256: IMMERSION_XP,
        },
        Refusal::ImmersionOwnerUnavailable,
    ),
    (
        StockIdentity {
            board_target: "am3-t21",
            controller: Controller::Amlogic,
            medium: Medium::Air,
            stock_sha256: "d08a617223c8916c717f1aa1474e116782726d5c4f9667bfd2c28a170dca9edd",
            member_sha256: "ed36895d79598ef9397daa05c1b70187070a3ef6ed1ab55cc75bce41e639a930",
        },
        Refusal::AmlT21OwnerUnavailable,
    ),
];

include!("carrier_profiles.rs");

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub(crate) enum Refusal {
    ImmersionOwnerUnavailable,
    AmlT21OwnerUnavailable,
    UnknownProductOrMember,
    MissingOrDuplicateSlot,
    SelectorMismatch,
    SiliconMismatch,
    AddressPopulationMismatch,
    StaleWork,
    DuplicateWork,
    MissingPoolWork,
}

#[derive(Debug)]
pub(crate) struct CarrierUnit<'a> {
    pub identity: StockIdentity<'a>,
    pub selector: &'a str,
}

impl<'a> CarrierUnit<'a> {
    pub fn resolve(
        identity: StockIdentity<'a>,
        chains: &[ChainIdentity<'a, '_>],
    ) -> Result<Self, Refusal> {
        if let Some((_, reason)) = PENDING_IDENTITIES
            .iter()
            .find(|(known, _)| *known == identity)
        {
            return Err(*reason);
        }
        let profile = STOCK_PROFILES
            .iter()
            .find(|profile| profile.identity == identity)
            .ok_or(Refusal::UnknownProductOrMember)?;
        if chains.len() != 3 {
            return Err(Refusal::MissingOrDuplicateSlot);
        }
        let selector = chains[0].selector;
        let mut slots = [false; 3];
        for chain in chains {
            let slot = slots
                .get_mut(usize::from(chain.slot))
                .ok_or(Refusal::MissingOrDuplicateSlot)?;
            if std::mem::replace(slot, true) {
                return Err(Refusal::MissingOrDuplicateSlot);
            }
            if chain.selector != selector || !profile.selectors.contains(&selector) {
                return Err(Refusal::SelectorMismatch);
            }
            if chain.chip_id != profile.chip_id {
                return Err(Refusal::SiliconMismatch);
            }
            if chain.addresses.len() != profile.count {
                return Err(Refusal::AddressPopulationMismatch);
            }
            let mut seen = [false; 256];
            for &addr in chain.addresses {
                let position = usize::from(addr / profile.interval);
                if addr % profile.interval != 0
                    || position >= profile.count
                    || std::mem::replace(&mut seen[position], true)
                {
                    return Err(Refusal::AddressPopulationMismatch);
                }
            }
        }
        Ok(Self { identity, selector })
    }

    /// Build one allocation per slot from a single ordinary V1 job. Extranonce2
    /// allocation and its exhaustion signal stay with the shared Stratum domain.
    /// If it rotates during construction, every temporary allocation is dropped.
    pub fn prepare_v1(
        &self,
        current: WorkGeneration,
        job: Option<&JobTemplate>,
    ) -> Result<ChainBatch<'_>, BatchError> {
        let job = job.ok_or(BatchError::Identity(Refusal::MissingPoolWork))?;
        if job.is_flush_only()
            || job.job_id.is_empty()
            || job.extranonce2_size == 0
            || job.merkle_root != [0; 32]
        {
            return Err(BatchError::Identity(Refusal::MissingPoolWork));
        }
        if current == WorkGeneration::UNTRACKED || job.work_generation != current {
            return Err(BatchError::Identity(Refusal::StaleWork));
        }
        let mut builder = WorkBuilder::new();
        builder.set_version_mask(job.version_mask);
        let mut allocate = || builder.next_work(job).map_err(BatchError::Allocation);
        let jobs = [allocate()?, allocate()?, allocate()?];
        self.assign(current, jobs).map_err(BatchError::Identity)
    }

    /// Assign the regular V1 work owner's three independently allocated templates to
    /// physical slots. A partial batch cannot escape. The transport must still hold
    /// its live power, thermal, image, fabric and crash-cut permissions at dispatch.
    pub fn assign(
        &self,
        current: WorkGeneration,
        jobs: [MiningWork; 3],
    ) -> Result<ChainBatch<'_>, Refusal> {
        if current == WorkGeneration::UNTRACKED
            || jobs
                .iter()
                .any(|job| job.job_id.is_empty() || job.extranonce2.is_empty())
        {
            return Err(Refusal::MissingPoolWork);
        }
        for (index, job) in jobs.iter().enumerate() {
            if job.work_generation != current || job.job_id != jobs[0].job_id {
                return Err(Refusal::StaleWork);
            }
            if jobs[..index].iter().any(|previous| {
                previous.extranonce2 == job.extranonce2 || previous.merkle_root == job.merkle_root
            }) {
                return Err(Refusal::DuplicateWork);
            }
        }
        Ok(ChainBatch {
            unit: self,
            generation: current,
            jobs,
        })
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum BatchError {
    Identity(Refusal),
    Allocation(WorkBuildError),
}

pub(crate) struct ChainBatch<'a> {
    pub unit: &'a CarrierUnit<'a>,
    generation: WorkGeneration,
    jobs: [MiningWork; 3],
}

impl ChainBatch<'_> {
    /// A replaced session/job cannot read a queued template from an earlier batch.
    pub fn work(&self, current: WorkGeneration, slot: u8) -> Option<&MiningWork> {
        if current != self.generation {
            return None;
        }
        self.jobs.get(usize::from(slot))
    }
}

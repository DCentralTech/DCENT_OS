// SPDX-License-Identifier: GPL-3.0-only
//! Work preparation for the three air products. The stock date and digest
//! identify the single AML member. A format-1 page supplies a plaintext SKU
//! only. Neither observation establishes the physical UART or PSU owner.
use dcentrald_api_types::deployed_eeprom::{decode_deployed_eeprom, DeployedIdentityProvenance};
use dcentrald_common::s19k_braiins_job::reverse_32bit_words;
use dcentrald_silicon_profiles::hashboard_catalog::hashboard_identity;
use dcentrald_stratum::{share_pipeline::MiningWork, WorkGeneration};

#[derive(Debug, PartialEq, Eq)]
pub enum PreparationError {
    StockMember,
    ChainCount,
    Slot,
    FactoryPage,
    BoardName,
    Enumeration,
    JobGeneration,
    AsicJobId,
}

#[derive(Clone, Copy)]
pub struct AirChain<'a> {
    pub slot: u8,
    pub factory_page: &'a [u8],
    pub chip_id: u16,
    pub observed_chips: u16,
}

/// Matched against the installed signed recipe by the admission owner.
/// Stock issuer and hardware wiring are independent evidence obligations.
#[derive(Debug)]
pub struct AirInventory {
    slots: [u8; 3],
}

impl AirInventory {
    pub fn bind(
        target: &str,
        date: &str,
        member_digest: &str,
        chains: &[AirChain<'_>],
    ) -> Result<Self, PreparationError> {
        // Exact issuers/dates/digests and product joins are indexed in M1
        // capture-index.json. FR-1.79 has no qualified Pro+ recipe here.
        let selector = match (target, date, member_digest) {
            (
                "amlogic-s21plus",
                "20250422",
                "d2a511bacb9ae8817706bd4ce9a2298b084f9d82b29495288e28b03cfa95a548",
            ) => "A3HB70701",
            (
                "amlogic-s21plusplus",
                "20260630",
                "c0ab12a69d15de5cc4f1743d6aca946806f0a209e88ca660954e0440d02abfeb",
            ) => "A3HB70705",
            (
                "amlogic-s21proplus",
                "20260814",
                "e60fbd13e9c40e2a649a2667ef1ac3aaf98c2e96d8a4213671590fafe3a474ed",
            )
            | (
                "amlogic-s21proplus",
                "20261109",
                "fd73468963458ee99d5bcdef62a6783f3533e33dbf05acaf6efb5f9d0bc9645d",
            ) => "A3HB70606",
            _ => return Err(PreparationError::StockMember),
        };
        let geometry = hashboard_identity(selector).ok_or(PreparationError::BoardName)?;
        let chains: &[AirChain<'_>; 3] = chains
            .try_into()
            .map_err(|_| PreparationError::ChainCount)?;
        let mut seen = [false; 3];
        for chain in chains {
            let slot = seen
                .get_mut(usize::from(chain.slot))
                .ok_or(PreparationError::Slot)?;
            if *slot {
                return Err(PreparationError::Slot);
            }
            *slot = true;
            let page = decode_deployed_eeprom(chain.factory_page)
                .map_err(|_| PreparationError::FactoryPage)?;
            if page.provenance != DeployedIdentityProvenance::Format1PlaintextName
                || page.board_name != selector
            {
                return Err(PreparationError::BoardName);
            }
            if chain.chip_id != 0x1370
                || geometry.chip_name != "BM1370"
                || chain.observed_chips != geometry.chips_per_chain
            {
                return Err(PreparationError::Enumeration);
            }
        }
        Ok(Self {
            slots: chains.map(|c| c.slot),
        })
    }

    /// Build the serial owner's full-header body once for a chain-tagged
    /// broadcast. The caller's queued-work, thermal and session fences still
    /// control emission. This method performs no I/O and owns no submit loop.
    pub fn prepare(
        &self,
        job_id: u8,
        work: &MiningWork,
        current: WorkGeneration,
    ) -> Result<([u8; 3], [u8; 84]), PreparationError> {
        if current == WorkGeneration::UNTRACKED
            || current != work.work_generation
            || work.job_id.is_empty()
        {
            return Err(PreparationError::JobGeneration);
        }
        // BM1370 normal allocator advances by 24 modulo 128.
        if job_id >= 128 || job_id % 8 != 0 {
            return Err(PreparationError::AsicJobId);
        }
        Ok((
            self.slots,
            full_header_body(
                job_id,
                work.version,
                work.nbits,
                work.ntime,
                &work.merkle_root,
                &work.prev_block_hash,
            ),
        ))
    }
}

/// First-party BM1362/BM1368/BM1370 serial full-header body. Framing and
/// CRC belong to the downstream serial transport; S19 XP overrides byte 1.
pub fn full_header_body(
    id: u8,
    version: u32,
    nbits: u32,
    ntime: u32,
    merkle: &[u8; 32],
    previous: &[u8; 32],
) -> [u8; 84] {
    let mut body = [0; 84];
    body[..4].copy_from_slice(&[0x21, 0x56, id, 1]);
    body[8..12].copy_from_slice(&nbits.to_le_bytes());
    body[12..16].copy_from_slice(&ntime.to_le_bytes());
    body[16..48].copy_from_slice(&reverse_32bit_words(merkle));
    body[48..80].copy_from_slice(&reverse_32bit_words(previous));
    body[80..84].copy_from_slice(&version.to_le_bytes());
    body
}

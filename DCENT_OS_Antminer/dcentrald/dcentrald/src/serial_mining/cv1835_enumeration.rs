// SPDX-License-Identifier: GPL-3.0-only
//! Validate a complete, post-assignment ChipAddress transcript for one CV trial.
//! The transport supplies the slot and receive epoch for each frame. These tags
//! are absent on the wire. Its owner must fence/drain the prior window, bind its
//! descriptors to slots, and bound capture time/bytes before calling this code.
use dcentrald_asic::serial_chip_address::{
    parse_serial_chip_address_body, SerialChipAddressResponseError,
};
use dcentrald_common::AsicProtocolIdentity;
use std::num::NonZeroU64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReceiveWindow {
    pub slot: u8,
    pub epoch: NonZeroU64,
}

pub struct Response<'a> {
    pub window: ReceiveWindow,
    pub wire: &'a [u8],
}

#[derive(Debug, PartialEq, Eq)]
pub enum EnumerationError {
    UnknownProduct,
    InvalidSlot,
    WrongWindow,
    Population { expected: u8, received: usize },
    Preamble,
    Response(SerialChipAddressResponseError),
    WrongChip,
    UnexpectedAddress(u8),
    DuplicateAddress(u8),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JobProtocol {
    Bm1362,
    Bm1366K,
    Bm1366Xp,
    Bm1368,
    Bm1370,
}

impl JobProtocol {
    pub const fn chip(self) -> AsicProtocolIdentity {
        match self {
            Self::Bm1362 => AsicProtocolIdentity::Bm1362,
            Self::Bm1366K | Self::Bm1366Xp => AsicProtocolIdentity::Bm1366,
            Self::Bm1368 => AsicProtocolIdentity::Bm1368,
            Self::Bm1370 => AsicProtocolIdentity::Bm1370,
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
struct Profile {
    family: &'static str,
    selectors: &'static [&'static str],
    parent: &'static str,
    protocol: JobProtocol,
    population: u8,
    spacing: u8,
}

#[derive(Debug, PartialEq, Eq)]
struct ComponentProfile {
    target: &'static str,
    controller: &'static str,
    selectors: &'static [&'static str],
    parent: &'static str,
    member: &'static str,
    profile: Profile,
}

const J_PARENT: &str = "47ae203e33fe04baa22ae5ba6218878d60e111afdec7d7213c4206cebd6d20f5";
// Exact stock topol.conf geometry for all 12 M1 selectors. The FR-1.28 CV k
// tables use spacing 2. The mixed XP secondary has no independent topology in
// the held XP parent.
const PROFILES: &[Profile] = &[
    Profile {
        family: "cv1835-s19jpro",
        selectors: &["BHB42601", "BHB42621", "BHB42641"],
        parent: J_PARENT,
        protocol: JobProtocol::Bm1362,
        population: 126,
        spacing: 2,
    },
    Profile {
        family: "cv1835-s19jpro-nopic",
        selectors: &["BHB42603", "BHB42631", "BHB42651"],
        parent: J_PARENT,
        protocol: JobProtocol::Bm1362,
        population: 126,
        spacing: 2,
    },
    Profile {
        family: "cv1835-s19jpro-plus-nopic",
        selectors: &["BHB42612"],
        parent: "269e131528c342f93dd44989ec9b2fe4ad3b4cf2af3935067179b867c9d8b5f8",
        protocol: JobProtocol::Bm1362,
        population: 120,
        spacing: 2,
    },
    Profile {
        family: "cv1835-s19kpro-nopic",
        selectors: &["BHB56902", "BHB56903", "BHB56907"],
        parent: "46c6f682e7f0a88a65d5be239409583fdb6d6df59d2e2a92a81e50ce47d56c1c",
        protocol: JobProtocol::Bm1366K,
        population: 77,
        spacing: 2,
    },
    Profile {
        family: "cv1835-s19xp",
        selectors: &["BHB56801"],
        parent: "caf79ed9bfea49ac166b8752c18beb13bf11798838fccf8d3bb60c102279a0c2",
        protocol: JobProtocol::Bm1366Xp,
        population: 110,
        spacing: 2,
    },
    Profile {
        family: "cv1835-s19jxp",
        selectors: &["BHB56804"],
        parent: "5e27809fabb9a687d1da4c53132d0dd017f63e8b29e822c834f3b24b851a5427",
        protocol: JobProtocol::Bm1366Xp,
        population: 110,
        spacing: 2,
    },
];

// Held M2 component targets: T21 (BM1368, 108 chips, spacing 2) and S21+ Hydro
// (BM1370, 95 chips, spacing 1). Verified strictly through `ComponentIdentity`
// (target + controller + selector + parent + member); never collapsed onto
// `verify_assigned_responses`.
const COMPONENT_PROFILES: &[ComponentProfile] = &[
    ComponentProfile {
        target: "cv1835-t21",
        controller: "CVCtrl_BHB6870X",
        selectors: &["BHB68701", "BHB68703", "BHB68705"],
        parent: "d08a617223c8916c717f1aa1474e116782726d5c4f9667bfd2c28a170dca9edd",
        member: "0798c01c102f594c1d58060f80adf285f37c726a8bf1522bfcb1a4bf0a92bbc5",
        profile: Profile {
            family: "cv1835-t21",
            selectors: &["BHB68701", "BHB68703", "BHB68705"],
            parent: "d08a617223c8916c717f1aa1474e116782726d5c4f9667bfd2c28a170dca9edd",
            protocol: JobProtocol::Bm1368,
            population: 108,
            spacing: 2,
        },
    },
    ComponentProfile {
        target: "cv1835-s21plus-hydro",
        controller: "CVCtrl_H6HB70701",
        selectors: &["H6HB70701"],
        parent: "9a8e5c90639c48ffbfc723f9423d81ba4c24031ee9366de130214977b3fd0e1e",
        member: "de227bebfb81974d26dc6e111674b143b0e1eb0f114389a3282d458b4d47769e",
        profile: Profile {
            family: "cv1835-s21plus-hydro",
            selectors: &["H6HB70701"],
            parent: "9a8e5c90639c48ffbfc723f9423d81ba4c24031ee9366de130214977b3fd0e1e",
            protocol: JobProtocol::Bm1370,
            population: 95,
            spacing: 1,
        },
    },
];

/// Return `(protocol, population, spacing)` for any exact M1 selector target.
pub fn m1_selector_geometry(board_target: &str) -> Option<(JobProtocol, u8, u8)> {
    let (family, suffix) = board_target.rsplit_once('-')?;
    if !suffix
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
    {
        return None;
    }
    let profile = PROFILES.iter().find(|p| {
        p.family == family
            && p.selectors
                .iter()
                .any(|s| s.eq_ignore_ascii_case(suffix))
    })?;
    Some((profile.protocol, profile.population, profile.spacing))
}

/// Return `(protocol, population, spacing)` for an M2 component target
/// (`cv1835-t21` or `cv1835-s21plus-hydro`).
pub fn component_target_geometry(board_target: &str) -> Option<(JobProtocol, u8, u8)> {
    let entry = COMPONENT_PROFILES
        .iter()
        .find(|c| c.target == board_target)?;
    Some((
        entry.profile.protocol,
        entry.profile.population,
        entry.profile.spacing,
    ))
}

/// This is transcript evidence only. Slot presence and the authentication of
/// the observed parent/selector are independent inputs from the owner.
#[derive(Debug, PartialEq, Eq)]
pub struct Enumeration<'a> {
    target: &'a str,
    window: ReceiveWindow,
    profile: &'static Profile,
}

impl Enumeration<'_> {
    pub fn target(&self) -> &str {
        self.target
    }
    pub fn window(&self) -> ReceiveWindow {
        self.window
    }
    pub fn protocol(&self) -> JobProtocol {
        self.profile.protocol
    }
    pub fn population(&self) -> u8 {
        self.profile.population
    }
    pub fn spacing(&self) -> u8 {
        self.profile.spacing
    }
}

pub fn verify_assigned_responses<'a>(
    target: &'a str,
    observed_parent: &str,
    observed_selector: &str,
    window: ReceiveWindow,
    responses: &[Response<'_>],
) -> Result<Enumeration<'a>, EnumerationError> {
    let (family, suffix) = target
        .rsplit_once('-')
        .ok_or(EnumerationError::UnknownProduct)?;
    let profile = PROFILES
        .iter()
        .find(|p| {
            p.family == family
                && p.parent == observed_parent
                && p.selectors.contains(&observed_selector)
                && suffix
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
                && suffix.eq_ignore_ascii_case(observed_selector)
        })
        .ok_or(EnumerationError::UnknownProduct)?;
    verify_population(
        window,
        responses,
        profile.protocol.chip(),
        profile.population,
        profile.spacing,
    )?;
    Ok(Enumeration {
        target,
        window,
        profile,
    })
}

/// Exact independent observations used to select a held controller component.
#[derive(Clone, Copy)]
pub struct ComponentIdentity<'a> {
    pub target: &'a str,
    pub controller: &'a str,
    pub selector: &'a str,
    pub parent: &'a str,
    pub member: &'a str,
}

/// Verify assigned ChipAddress responses for held M2 components (`cv1835-t21`
/// 108x BM1368 and `cv1835-s21plus-hydro` 95x BM1370) and mint a typed
/// [`Enumeration`] receipt bound to `source.target` and `window`.
///
/// Electrical cutoff, cooling, and loader admission remain independent gates
/// enforced by the caller before energizing hashboards.
pub fn verify_component_enumeration<'a>(
    source: ComponentIdentity<'a>,
    window: ReceiveWindow,
    responses: &[Response<'_>],
) -> Result<Enumeration<'a>, EnumerationError> {
    let entry = COMPONENT_PROFILES
        .iter()
        .find(|c| {
            c.target == source.target
                && c.controller == source.controller
                && c.selectors.contains(&source.selector)
                && c.parent == source.parent
                && c.member == source.member
        })
        .ok_or(EnumerationError::UnknownProduct)?;
    verify_population(
        window,
        responses,
        entry.profile.protocol.chip(),
        entry.profile.population,
        entry.profile.spacing,
    )?;
    Ok(Enumeration {
        target: source.target,
        window,
        profile: &entry.profile,
    })
}

/// Check the assigned register responses for a single observed transport endpoint.
pub fn verify_component_population(
    source: ComponentIdentity<'_>,
    window: ReceiveWindow,
    responses: &[Response<'_>],
) -> Result<(), EnumerationError> {
    verify_component_enumeration(source, window, responses).map(|_| ())
}

fn verify_population(
    window: ReceiveWindow,
    responses: &[Response<'_>],
    chip: AsicProtocolIdentity,
    population: u8,
    spacing: u8,
) -> Result<(), EnumerationError> {
    if window.slot >= 4 {
        return Err(EnumerationError::InvalidSlot);
    }
    if responses.len() != usize::from(population) {
        return Err(EnumerationError::Population {
            expected: population,
            received: responses.len(),
        });
    }
    // All possible raw addresses fit in this fixed array. A complete set of N
    // distinct members in [0, N) proves every assigned index answered once.
    let mut seen = [false; 256];
    for response in responses {
        if window != response.window {
            return Err(EnumerationError::WrongWindow);
        }
        let body = response
            .wire
            .strip_prefix(&[0xaa, 0x55])
            .ok_or(EnumerationError::Preamble)?;
        let observation =
            parse_serial_chip_address_body(body).map_err(EnumerationError::Response)?;
        if observation.identity() != chip {
            return Err(EnumerationError::WrongChip);
        }
        let address = observation.responder_address();
        let index = address / spacing;
        if address % spacing != 0 || index >= population {
            return Err(EnumerationError::UnexpectedAddress(address));
        }
        if std::mem::replace(&mut seen[usize::from(index)], true) {
            return Err(EnumerationError::DuplicateAddress(address));
        }
    }
    Ok(())
}

//! Run-local custody at the two XIL cold-start relay sites. These GPIOs share
//! the PSU SMBus pins. A declared fixed rail alone cannot exclude a smart
//! owner. This check does not select a recipe or identify a physical PSU.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RelayTopology {
    DeclaredLoki,
    VerifiedLegacyLoki,
}

impl RelayTopology {
    /// A signed recipe and a fixed-rail declaration do not detect a smart
    /// supply on the shared pins. The existing independently verified legacy
    /// unit remains admissible. A seed-free route needs a separate observation.
    pub(crate) fn from_observations(
        declared_loki: Option<bool>,
        observed_fixed: Option<bool>,
        verified_legacy: impl FnOnce() -> bool,
    ) -> Result<Self, &'static str> {
        if observed_fixed == Some(false) || declared_loki == Some(false) {
            return Err("XIL cold relay refuses a crossed or smart supply");
        }
        if observed_fixed == Some(true) && declared_loki == Some(true) {
            return Ok(Self::DeclaredLoki);
        }
        if !verified_legacy() {
            return Err("XIL cold relay lacks independent PSU topology");
        }
        Ok(Self::VerifiedLegacyLoki)
    }

    pub(crate) fn with_bus<T>(
        self,
        retained_gpio907: bool,
        smart_owner: bool,
        smart_probe_excluded: bool,
        write: impl FnOnce() -> T,
    ) -> Result<T, &'static str> {
        if !retained_gpio907 || smart_owner || !smart_probe_excluded {
            return Err("XIL relay requires exclusive dumb-PSU bus custody");
        }
        Ok(write())
    }
}

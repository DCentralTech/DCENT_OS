//! SV1 submit policy for an identified job on the active connection.
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Endpoint {
    pub host: String,
    pub port: u16,
}

#[derive(Debug, Copy, Clone)]
pub struct JobVersion {
    pub base: u32,
    pub mask: u32,
    pub legacy_xor: bool,
}

impl JobVersion {
    pub fn field(self, actual: u32) -> Result<Option<String>, &'static str> {
        const BIP320_MASK: u32 = 0x1fff_e000;
        if self.mask & !BIP320_MASK != 0 {
            return Err("version mask contains reserved header bits");
        }
        let delta = self.base ^ actual;
        if delta & !self.mask != 0 {
            return Err("version changed outside the pool's negotiated mask");
        }
        if self.legacy_xor {
            Ok((delta != 0).then(|| format!("{delta:08x}")))
        } else {
            Ok((self.mask != 0).then(|| format!("{:08x}", actual & self.mask)))
        }
    }
}

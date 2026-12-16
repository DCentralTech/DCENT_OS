//! ESP-MQTT can reconnect its C client without returning from the worker loop.
//! A disconnected instance must be replaced so retained discovery is replayed.
use std::sync::atomic::{AtomicU8, Ordering};

const WAITING: u8 = 0;
const ONLINE: u8 = 1;
const LOST: u8 = 2;

#[derive(Default)]
pub struct Connection {
    phase: AtomicU8,
}

impl Connection {
    pub fn connected(&self) {
        // A late CONNACK cannot resurrect a retired client.
        let _ = self.phase.compare_exchange(WAITING, ONLINE, Ordering::AcqRel, Ordering::Acquire);
    }

    pub fn disconnected(&self) {
        self.phase.store(LOST, Ordering::Release);
    }

    pub fn ready(&self) -> Result<bool, &'static str> {
        match self.phase.load(Ordering::Acquire) {
            ONLINE => Ok(true),
            WAITING => Ok(false),
            _ => Err("MQTT session disconnected"),
        }
    }
}

/// Hardware supplies exactly six octets. A failed or blank eFuse read has no
/// identity to which Home Assistant can safely associate retained records.
pub fn usable_mac(mac: &[u8; 6]) -> bool {
    *mac != [0; 6] && *mac != [0xff; 6]
}

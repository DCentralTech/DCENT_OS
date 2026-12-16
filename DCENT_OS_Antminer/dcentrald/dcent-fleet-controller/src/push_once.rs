//! Durable controller-local delivery receipts for signed v1 pushes.
//!
//! An ID identifies one operation against one selected device. The journal holds
//! hashes and a response status only. Losing an acknowledgement or crashing after
//! reserving an operation leaves its result unknown. Only the reservation winner
//! can send the POST. Keep this directory on a durable local filesystem that
//! supports hard links and directory fsync; deleting a receipt ends its guarantee.

use crate::{egress::EgressGuard, push::push_to_device, DeviceRecord, FleetError, SignedConfigPush};
use sha2::{Digest, Sha256};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Delivery {
    /// The device returned this HTTP status. The v1 apply contract acknowledges with 200.
    Response(u16),
    /// Reserved before delivery; a miss, in-flight request and lost reply are indistinguishable.
    Unconfirmed,
}

static NEXT_TEMP: AtomicU64 = AtomicU64::new(0);

/// Write and flush before atomically publishing the immutable record without replacing a winner.
fn publish(path: &Path, name: &str, bytes: &[u8]) -> io::Result<bool> {
    let (mut file, temp) = loop {
        let seq = NEXT_TEMP.fetch_add(1, Ordering::Relaxed);
        let temp = path.join(format!(".push-{}-{seq}.tmp", std::process::id()));
        match OpenOptions::new().create_new(true).write(true).open(&temp) {
            Ok(file) => break (file, temp),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(error),
        }
    };
    let result = (|| {
        file.write_all(bytes)?;
        file.sync_all()?;
        match fs::hard_link(&temp, path.join(name)) {
            Ok(()) => {
                File::open(path)?.sync_all()?;
                Ok(true)
            }
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => Ok(false),
            Err(error) => Err(error),
        }
    })();
    drop(file);
    fs::remove_file(temp)?;
    result
}

pub(crate) fn deliver(
    journal: &Path,
    operation: &str,
    device: &DeviceRecord,
    envelope: &SignedConfigPush,
    guard: &EgressGuard,
) -> Result<Delivery, FleetError> {
    if operation.is_empty() || operation.len() > 128 || !operation.is_ascii() {
        return Err(FleetError::Config("expected a bounded nonempty ASCII config operation ID".into()));
    }
    // Bind the signed bytes, logical device and enrollment identity. Never journal the payload.
    let binding = serde_json::to_vec(&(&device.device_id, &device.board_target, &device.cert_serial, envelope))?;
    let binding = format!("{:x}", Sha256::digest(binding));
    let id = format!("{:x}", Sha256::digest(operation.as_bytes()));
    let intent = format!("{id}.intent");
    let response = format!("{id}.response");
    if !publish(journal, &intent, binding.as_bytes())? {
        if fs::read(journal.join(intent))? != binding.as_bytes() {
            return Err(FleetError::Config("config operation ID already bound to another intent".into()));
        }
        return match fs::read_to_string(journal.join(response)) {
            Ok(value) => value.parse::<u16>().ok().filter(|s| (100..600).contains(s))
                .map(Delivery::Response)
                .ok_or_else(|| FleetError::Config("invalid config delivery receipt".into())),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Delivery::Unconfirmed),
            Err(error) => Err(error.into()),
        };
    }
    let outcome = push_to_device(guard, device, envelope);
    if outcome.status == 0 {
        return Ok(Delivery::Unconfirmed);
    }
    if !publish(journal, &response, outcome.status.to_string().as_bytes())? {
        return Err(FleetError::Config("unexpected preexisting config response".into()));
    }
    Ok(Delivery::Response(outcome.status))
}

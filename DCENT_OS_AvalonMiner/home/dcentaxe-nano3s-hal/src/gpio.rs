// SPDX-License-Identifier: GPL-3.0-or-later
//
// sysfs GPIO read/write helpers for K230 Linux (`/sys/class/gpio`).

use std::path::Path;

use crate::HalError;

const GPIO_ROOT: &str = "/sys/class/gpio";

/// Probe whether a given sysfs GPIO line is exported and readable.
pub fn line_present(line: u32) -> Result<bool, HalError> {
    let path = format!("{GPIO_ROOT}/gpio{line}/value");
    Ok(Path::new(&path).exists())
}

/// Read a sysfs GPIO line value (`false` = 0, `true` = 1) under `root`.
pub fn read_value_at(root: &Path, line: u32) -> Result<bool, HalError> {
    let path = root.join(format!("gpio{line}")).join("value");
    let raw = match std::fs::read_to_string(&path) {
        Ok(s) => s,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(HalError::SysfsMissing(path.display().to_string()));
        }
        Err(e) => return Err(HalError::Io(e)),
    };
    match raw.trim() {
        "0" => Ok(false),
        "1" => Ok(true),
        other => Err(HalError::SensorFault(format!(
            "unexpected GPIO value {other:?} in {}",
            path.display()
        ))),
    }
}

/// Write a sysfs GPIO value (`0` or `1`) and verify readback.
pub fn write_value_with_readback_at(root: &Path, line: u32, high: bool) -> Result<(), HalError> {
    let path = root.join(format!("gpio{line}")).join("value");
    if !path.exists() {
        return Err(HalError::SysfsMissing(path.display().to_string()));
    }
    std::fs::write(&path, if high { "1\n" } else { "0\n" })?;
    let observed = read_value_at(root, line)?;
    if observed != high {
        return Err(HalError::SensorFault(format!(
            "GPIO{line} readback mismatch: wrote {high}, read {observed}"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sysfs_gpio_read_and_write_readback_work() {
        let dir = std::env::temp_dir().join(format!(
            "dcentaxe-nano3s-hal-gpio-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let g = dir.join("gpio29");
        std::fs::create_dir_all(&g).unwrap();
        std::fs::write(g.join("value"), "0\n").unwrap();

        assert!(!read_value_at(&dir, 29).unwrap());
        write_value_with_readback_at(&dir, 29, true).unwrap();
        assert!(read_value_at(&dir, 29).unwrap());
        std::fs::remove_dir_all(&dir).ok();
    }
}

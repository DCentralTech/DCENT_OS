// SPDX-License-Identifier: GPL-3.0-or-later
//
// /dev/i2c-* Linux I2C bus driver for K230 (INA226 + HUSB238A telemetry).

use crate::HalError;

/// Injectable 7-bit I2C register bus trait for INA226 and HUSB238A drivers.
pub trait I2cBus {
    fn read_reg_u8(&mut self, addr: u8, reg: u8) -> Result<u8, HalError>;
    fn read_reg_u16_be(&mut self, addr: u8, reg: u8) -> Result<u16, HalError>;
    fn write_reg_u8(&mut self, addr: u8, reg: u8, val: u8) -> Result<(), HalError>;
}

/// Real Linux `/dev/i2c-N` character device driver using `I2C_SLAVE` ioctl.
#[cfg(unix)]
#[derive(Debug)]
pub struct LinuxI2cBus {
    file: std::fs::File,
    path: String,
    active_addr: Option<u8>,
}

#[cfg(unix)]
impl LinuxI2cBus {
    /// Linux `I2C_SLAVE` ioctl number (`<linux/i2c-dev.h>`).
    const I2C_SLAVE: libc::c_ulong = 0x0703;

    pub fn open(dev_path: &str) -> Result<Self, HalError> {
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(dev_path)
            .map_err(|e| {
                if e.kind() == std::io::ErrorKind::NotFound {
                    HalError::SysfsMissing(dev_path.to_string())
                } else {
                    HalError::Io(e)
                }
            })?;
        Ok(Self {
            file,
            path: dev_path.to_string(),
            active_addr: None,
        })
    }

    pub fn path(&self) -> &str {
        &self.path
    }

    fn select_slave(&mut self, addr: u8) -> Result<(), HalError> {
        if addr > 0x7F {
            return Err(HalError::InvalidArgument(format!(
                "I2C 7-bit address 0x{addr:02x} out of range"
            )));
        }
        if self.active_addr == Some(addr) {
            return Ok(());
        }
        use std::os::fd::AsRawFd;
        // SAFETY: `self.file` is an open `/dev/i2c-N` fd and `I2C_SLAVE` takes a 7-bit address.
        #[allow(clippy::unnecessary_cast)]
        let rc = unsafe {
            libc::ioctl(
                self.file.as_raw_fd(),
                Self::I2C_SLAVE as _,
                addr as libc::c_ulong,
            )
        };
        if rc < 0 {
            return Err(HalError::Io(std::io::Error::last_os_error()));
        }
        self.active_addr = Some(addr);
        Ok(())
    }
}

#[cfg(unix)]
impl I2cBus for LinuxI2cBus {
    fn read_reg_u8(&mut self, addr: u8, reg: u8) -> Result<u8, HalError> {
        use std::io::{Read, Write};
        self.select_slave(addr)?;
        self.file.write_all(&[reg])?;
        let mut buf = [0u8; 1];
        self.file.read_exact(&mut buf)?;
        Ok(buf[0])
    }

    fn read_reg_u16_be(&mut self, addr: u8, reg: u8) -> Result<u16, HalError> {
        use std::io::{Read, Write};
        self.select_slave(addr)?;
        self.file.write_all(&[reg])?;
        let mut buf = [0u8; 2];
        self.file.read_exact(&mut buf)?;
        Ok(u16::from_be_bytes(buf))
    }

    fn write_reg_u8(&mut self, addr: u8, reg: u8, val: u8) -> Result<(), HalError> {
        use std::io::Write;
        self.select_slave(addr)?;
        self.file.write_all(&[reg, val])?;
        Ok(())
    }
}

/// Returns the list of `/dev/i2c-N` devices available on the host.
pub fn list_buses() -> Result<Vec<String>, HalError> {
    let mut out = Vec::new();
    let entries = match std::fs::read_dir("/dev") {
        Ok(d) => d,
        Err(_) => return Ok(out),
    };
    for e in entries.flatten() {
        if let Some(name) = e.file_name().to_str() {
            if name.starts_with("i2c-") {
                out.push(format!("/dev/{}", name));
            }
        }
    }
    Ok(out)
}

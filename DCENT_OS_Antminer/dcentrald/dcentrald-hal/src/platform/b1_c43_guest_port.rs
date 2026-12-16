//! Fixed local peripheral endpoint for the separately built x86-64 debug guest.
//! Production builds have no model selector, path or fallback.
#[cfg(not(all(target_os = "linux", target_arch = "x86_64", debug_assertions)))]
compile_error!("b1-c43-guest requires a Linux x86-64 debug build");
#[cfg(any(feature = "lab", feature = "sim-hal"))]
compile_error!("the C43 signed guest requires normal runtime image admission");

use std::io::{Read, Write};
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::os::unix::net::UnixStream;
use std::time::Duration;

pub const ENDPOINT: &str = "/run/dcentos/b1-c43-model.sock";
pub const READ: u32 = 1;
pub const WRITE: u32 = 2;
pub const XADC: u32 = 3;
pub const WD_TIMEOUT: u32 = 4;
pub const WD_KICK: u32 = 5;
pub const WD_CLOSE: u32 = 6;
pub const WD_OPEN: u32 = 7;

pub fn transaction(operation: u32, address: u32, value: u32) -> Result<u32, String> {
    fn exchange(operation: u32, address: u32, value: u32) -> std::io::Result<u32> {
        let parent = std::fs::symlink_metadata("/run/dcentos")?;
        let endpoint = std::fs::symlink_metadata(ENDPOINT)?;
        if !parent.is_dir() || parent.uid() != 0 || parent.mode() & 0o022 != 0
            || !endpoint.file_type().is_socket() || endpoint.uid() != 0 || endpoint.mode() & 0o077 != 0
        {
            return Err(std::io::Error::other("unprotected C43 guest endpoint"));
        }
        let mut stream = UnixStream::connect(ENDPOINT)?;
        let timeout = Some(Duration::from_secs(2));
        stream.set_read_timeout(timeout)?;
        stream.set_write_timeout(timeout)?;
        let mut request = [0u8; 12];
        for (field, word) in request.chunks_exact_mut(4).zip([operation, address, value]) {
            field.copy_from_slice(&word.to_le_bytes());
        }
        stream.write_all(&request)?;
        let mut reply = [0u8; 8];
        stream.read_exact(&mut reply)?;
        if reply[..4] != [0u8; 4] {
            return Err(std::io::Error::other("C43 guest peripheral refused transaction"));
        }
        Ok(u32::from_le_bytes(reply[4..].try_into().unwrap()))
    }
    exchange(operation, address, value).map_err(|error| error.to_string())
}

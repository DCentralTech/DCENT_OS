//! Immutable packaging identity retained in the daemon's read-only ELF section.
//!
//! Layout v1 (196 bytes): profile[32] NUL-padded; layout u8; flags u8;
//! version length u8; reserved zero u8; Ed25519 public key[32];
//! version[128] NUL-padded. Flags: 1=common lab capability (including dependency
//! sim/recovery union), 2=daemon sim-hal, 4=reserved recovery, 8=missing OTA key,
//! 16=invalid OTA key/version, 32=OTA pin is the bounded rotation list
//! ("current,previous"; key[32] then holds the CURRENT, first key).
//! Packaging requires flags == 0 or flags == 32.

const PROFILE: &[u8] = b"dcentos-build-identity/v1";
const VERSION: &[u8] = env!("CARGO_PKG_VERSION").as_bytes();

const fn nibble(value: u8) -> Option<u8> {
    match value {
        b'0'..=b'9' => Some(value - b'0'),
        b'a'..=b'f' => Some(value - b'a' + 10),
        b'A'..=b'F' => Some(value - b'A' + 10),
        _ => None,
    }
}

/// S22-1 (ADV-OTA-1 producer close): the OTA pin may be a BOUNDED ORDERED
/// KEY LIST — comma-separated, each entry trimmed, 1..=2 entries, none empty
/// — the compile-time mirror of the device-side law
/// `split_bounded_key_hex_list` (dcentrald-api/src/ota_signature.rs). Every
/// entry must decode to exactly 32 bytes; the FIRST entry (the registry's
/// current key, the list order is the try order) is the key the identity
/// stores. ASCII-whitespace trim is deliberately stricter than the device's
/// `str::trim`: a pin the device would only accept after Unicode-whitespace
/// trimming marks this build invalid here — the producer fails closed on
/// shape drift, never looser than the device parse law.
const fn parse_ota_pin(raw: &[u8]) -> Option<([u8; 32], bool)> {
    let mut entry_bounds: [(usize, usize); 2] = [(0, 0), (0, 0)];
    let mut entries = 0usize;
    let mut start = 0usize;
    let mut index = 0usize;
    while index <= raw.len() {
        if index == raw.len() || raw[index] == b',' {
            let mut low = start;
            let mut high = index;
            while low < high && matches!(raw[low], b' ' | b'\t' | b'\n' | b'\r') {
                low += 1;
            }
            while high > low && matches!(raw[high - 1], b' ' | b'\t' | b'\n' | b'\r') {
                high -= 1;
            }
            if low == high || entries == 2 {
                return None; // empty entry, or list bounded at current+previous
            }
            entry_bounds[entries] = (low, high);
            entries += 1;
            start = index + 1;
        }
        index += 1;
    }
    let mut key = [0u8; 32];
    let mut entry = 0usize;
    while entry < entries {
        let (low, high) = entry_bounds[entry];
        if high - low != 64 {
            return None; // every listed key is a raw 32-byte Ed25519 key
        }
        let mut offset = 0usize;
        while offset < 32 {
            match (nibble(raw[low + offset * 2]), nibble(raw[low + offset * 2 + 1])) {
                (Some(high_bits), Some(low_bits)) => {
                    if entry == 0 {
                        key[offset] = (high_bits << 4) | low_bits;
                    }
                }
                _ => return None, // non-hex entry: invalid pin, fail closed
            }
            offset += 1;
        }
        entry += 1;
    }
    Some((key, entries == 2))
}

const fn identity() -> [u8; 196] {
    let mut bytes = [0u8; 196];
    let mut index = 0;
    while index < PROFILE.len() {
        bytes[index] = PROFILE[index];
        index += 1;
    }
    bytes[32] = 1;
    if dcentrald_common::lab_env::compiled() {
        bytes[33] |= 1;
    }
    if cfg!(feature = "sim-hal") {
        bytes[33] |= 2;
    }
    if VERSION.is_empty() || VERSION.len() > 128 {
        bytes[33] |= 16;
    } else {
        bytes[34] = VERSION.len() as u8;
        index = 0;
        while index < VERSION.len() {
            if VERSION[index] < 0x21 || VERSION[index] > 0x7e {
                bytes[33] |= 16;
            }
            bytes[68 + index] = VERSION[index];
            index += 1;
        }
    }
    match option_env!("DCENT_OTA_PUBLIC_KEY_HEX") {
        None => bytes[33] |= 8,
        Some(pin) => match parse_ota_pin(pin.as_bytes()) {
            None => bytes[33] |= 16,
            Some((key, rotation_list)) => {
                if rotation_list {
                    bytes[33] |= 32;
                }
                let mut offset = 0;
                while offset < 32 {
                    bytes[36 + offset] = key[offset];
                    offset += 1;
                }
            }
        },
    }
    bytes
}

#[used]
#[link_section = ".dcent.runtime"]
static BUILD_IDENTITY: [u8; 196] = identity();

// Separate compiled packaging-compatibility declaration. Ordinary runtime v1
// version/key/flags remain unchanged. This does not claim execution or rails.
#[used]
#[link_section = ".dcent.sd_idle"]
static NATIVE_S19J_SD_IDLE_CONTRACT: [u8; 31] = *b"dcentos-native-s19j-sd-idle/v1\0";

/// Called by main so LTO and section garbage collection retain the inline data.
pub fn retain() {
    std::hint::black_box(&BUILD_IDENTITY);
    std::hint::black_box(&NATIVE_S19J_SD_IDLE_CONTRACT);
}

/// Optional immutable active-image identity file populated by the OS image
/// builder / WP-30 staged release tooling.
const ACTIVE_IMAGE_IDENTITY_PATH: &str = "/etc/dcentos-image-sha256";

/// Compute the lowercase 64-hex SHA-256 digest of a byte stream (streamed in
/// fixed 8 KiB chunks so embedded targets never buffer the full ELF in RAM).
pub fn sha256_hex_from_reader<R: std::io::Read>(mut reader: R) -> std::io::Result<String> {
    use sha2::{Digest, Sha256};

    let mut hasher = Sha256::new();
    let mut buf = [0u8; 8192];
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let digest = hasher.finalize();
    let mut out = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{byte:02x}");
    }
    Ok(out)
}

/// Stream the running `dcentrald` executable (`/proc/self/exe`, falling back to
/// `std::env::current_exe()`) and return its SHA-256 digest.
pub fn current_daemon_elf_sha256() -> std::io::Result<String> {
    let exe_path = if std::path::Path::new("/proc/self/exe").exists() {
        std::path::PathBuf::from("/proc/self/exe")
    } else {
        std::env::current_exe()?
    };
    let file = std::fs::File::open(exe_path)?;
    sha256_hex_from_reader(file)
}

/// Read an optional active-image SHA-256 digest from disk if present and valid.
fn read_optional_image_sha256(path: &std::path::Path) -> Option<String> {
    let raw = std::fs::read_to_string(path).ok()?;
    let token = raw.split_whitespace().next()?.trim();
    if dcentrald_autotuner::is_valid_sha256_hex(token) {
        Some(token.to_ascii_lowercase())
    } else {
        None
    }
}

/// Resolve the immutable runtime firmware identity for Autotuner State v2 (WP-38).
///
/// Explicitly scoped as `"daemon_elf_sha256"` (or `"daemon_elf_plus_image_sha256"`
/// when paired with the active OS image digest at `/etc/dcentos-image-sha256`).
/// Returns `None` if the running executable cannot be read and hashed — never
/// fabricates an identity from a version string alone.
pub fn current_runtime_firmware_identity() -> Option<dcentrald_autotuner::AutotunerFirmwareIdentity>
{
    let elf_sha = current_daemon_elf_sha256().ok()?;
    let version = Some(env!("CARGO_PKG_VERSION").to_string());
    let identity = match read_optional_image_sha256(std::path::Path::new(
        ACTIVE_IMAGE_IDENTITY_PATH,
    )) {
        Some(image_sha) => dcentrald_autotuner::AutotunerFirmwareIdentity::daemon_elf_with_image(
            elf_sha, image_sha, version,
        ),
        None => dcentrald_autotuner::AutotunerFirmwareIdentity::daemon_elf(elf_sha, version),
    };
    identity.is_valid().then_some(identity)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn runtime_build_identity_matches_compiled_inputs() {
        retain();
        assert_eq!(&BUILD_IDENTITY[..PROFILE.len()], PROFILE);
        assert_eq!(BUILD_IDENTITY[32], 1);
        assert_eq!(
            BUILD_IDENTITY[33] & 1 != 0,
            dcentrald_common::lab_env::compiled()
        );
        assert_eq!(BUILD_IDENTITY[33] & 2 != 0, cfg!(feature = "sim-hal"));
        assert_eq!(
            BUILD_IDENTITY[33] & 8 != 0,
            option_env!("DCENT_OTA_PUBLIC_KEY_HEX").is_none()
        );
        assert_eq!(
            &BUILD_IDENTITY[68..68 + BUILD_IDENTITY[34] as usize],
            VERSION
        );
        // S22-1: the pin shape law mirrored at test time. A single 64-hex
        // pin must store its 32 bytes with no list flag; the bounded
        // rotation list "current,previous" must store the CURRENT (first)
        // key with the list flag; any other shape must raise the invalid
        // bit instead of ever producing a packaging-eligible identity.
        if let Some(pin) = option_env!("DCENT_OTA_PUBLIC_KEY_HEX") {
            let entries: Vec<&str> = pin.split(',').map(str::trim).collect();
            let shape_ok = (1..=2).contains(&entries.len())
                && entries
                    .iter()
                    .all(|entry| entry.len() == 64 && entry.bytes().all(|byte| byte.is_ascii_hexdigit()));
            assert_eq!(BUILD_IDENTITY[33] & 16 != 0, !shape_ok, "pin shape: {pin}");
            assert_eq!(BUILD_IDENTITY[33] & 32 != 0, shape_ok && entries.len() == 2);
            if shape_ok {
                let current = hex_simulate(entries[0]);
                assert_eq!(&BUILD_IDENTITY[36..68], &current[..]);
            }
        }
    }

    fn hex_simulate(entry: &str) -> [u8; 32] {
        let mut key = [0u8; 32];
        for (offset, byte) in key.iter_mut().enumerate() {
            let high = (entry.as_bytes()[offset * 2] as char).to_digit(16).unwrap();
            let low = (entry.as_bytes()[offset * 2 + 1] as char).to_digit(16).unwrap();
            *byte = ((high << 4) | low) as u8;
        }
        key
    }

    #[test]
    fn runtime_firmware_identity_streams_running_binary_digest() {
        let id = current_runtime_firmware_identity()
            .expect("running test binary must produce a valid daemon_elf_sha256 identity");
        assert!(id.is_valid());
        assert!(
            id.scope == "daemon_elf_sha256" || id.scope == "daemon_elf_plus_image_sha256"
        );
        assert_eq!(id.daemon_elf_sha256.len(), 64);
        assert_eq!(id.package_version.as_deref(), Some(env!("CARGO_PKG_VERSION")));

        // Distinct binary bytes produce distinct cryptographic identities.
        let d1 = sha256_hex_from_reader(&b"dcentrald-build-A"[..]).unwrap();
        let d2 = sha256_hex_from_reader(&b"dcentrald-build-B"[..]).unwrap();
        assert_ne!(d1, d2);
        let id1 = dcentrald_autotuner::AutotunerFirmwareIdentity::daemon_elf(d1, Some("0.11.0".into()));
        let id2 = dcentrald_autotuner::AutotunerFirmwareIdentity::daemon_elf(d2, Some("0.11.0".into()));
        assert!(!id1.matches_running(&id2));
    }
}

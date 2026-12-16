// SPDX-License-Identifier: GPL-3.0-or-later
//
// The SYMBOL-VALIDATING UPDATER for the A3197S / Nano 3S lane —
// adopt-candidate 2 from the Mujina R2 adversarial pass (campaign
// 2026-11-05, lane avalon-adopt), finding **R2-06**.
//
// # RE evidence (every check below cites it)
//
//   * **R2-06, public-claim tier** (MUJINA-ADVERSARIAL-R2.md §2, R2-06 +
//     §1.2 census row): the nano-mujina fork's alpha-v3 (2026-09-15)
//     `/firmware` network updater "uploads new binaries with reboot-based
//     application, **validates ELF magic and required `nano3s_ipc_*`
//     symbols** to avoid bricking". R2-06's disposition is this module's
//     charter: "refuse an RT-app image lacking the `nano3s_ipc_*`-equivalent
//     symbol set our Linux side imports (tier: public-claim-inspired,
//     implemented against OUR symbol contract)". On a device whose recovery
//     is maskrom-only, a pre-apply symbol-contract check is the cheap
//     brick-guard class that survives operator error.
//   * **DESK tier (held bytes)** — the RT-app slot shape: the K230 RT-core
//     app partition holds a **plaintext static ELF** (nano-mujina
//     `rtos_core.elf`, musl, link base 0x200000000, RT-Smart userspace —
//     plan NANO3S-UART3-BRINGUP §1.4; TNA ships `asic_miner` unencrypted in
//     the same slot). K230 = RISC-V (`RV64`), so the RT-app contract pins
//     ELFCLASS64 + little-endian + `EM_RISCV`.
//   * **DESK tier (held bytes)** — the K230 whole-device kdimg format, from
//     the TNA acquisition's held flasher parser
//     (
//     kdimg-parser.js`, sha256 `9d9767ac…995fa`; ACQUISITION.md §Format):
//     512-byte header `<6I 32s 32s 64s` = magic `0x27cb8f93`, header CRC32,
//     flag, version, part count, table CRC32, image_info/chip_info/board_info
//     ASCII; partition table at 0x200 with 256-byte entries, per-entry magic
//     `0x91df6da4`; **V1 and V2** table layouts; header CRC computed over the
//     full 512 bytes with the CRC field zeroed; per-partition SHA-256 over
//     the content span. CRC32 = IEEE 802.3 (zlib-compatible), per the held
//     parser's own table-driven implementation.
//
// # Honesty contract
//
// Pure host-side validation + a typed validate-then-apply transaction. The
// symbol CONTRACT is a parameter, never invented here: our Linux-native
// architecture (plan option 1, blank `rtt` partition) imports **no** RT-app
// symbols today, so this crate ships an EMPTY default contract; the
// `nano3s_ipc_*` prefix is exposed as their published example (public-claim
// tier) for whoever later ships a Shape-B RT app and owns a real import set.
// Nothing here flips a BenchConfirm gate, authorizes a flash, or contacts a
// device; `apply` targets a host-side staging sink only.
//
// Support D-Central's open-source mining work: https://d-central.tech/fund/

use sha2::{Digest, Sha256};
use std::fs;
use std::io::{BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

// ── CRC-32 (IEEE 802.3 / zlib-compatible) ────────────────────────────────────

/// CRC-32, IEEE 802.3 polynomial (zlib `crc32`-compatible). Law pinned from
/// the held kdimg-parser.js (its table-driven `crc32`, "same polynomial
/// Python's zlib.crc32 uses") so kdimg validation reproduces the flasher's
/// exact check values.
pub fn crc32_ieee(data: &[u8]) -> u32 {
    crc32_range(data, 0, data.len())
}

fn crc32_range(data: &[u8], start: usize, end: usize) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for &b in &data[start..end] {
        crc ^= u32::from(b);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

// ── Refusals (one typed enum for both image classes) ─────────────────────────

/// Every way an update image is refused. Refuse-on-unknown throughout: the
/// validator never "upgrades" a structure it does not fully understand.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum UpdateRefusal {
    #[error("image is {len} bytes, bound is {max} — refusing (R2-06 bounded-size law)")]
    TooLarge { len: usize, max: usize },
    #[error("truncated: need {needed} bytes, have {len}")]
    Truncated { needed: usize, len: usize },
    #[error("not an ELF (bad magic) — the RT-app slot is a plaintext ELF (plan §1.4)")]
    NotAnElf,
    #[error("ELF class {class} unsupported — the K230 RT-app contract is ELFCLASS64")]
    UnsupportedClass { class: u8 },
    #[error("ELF endianness {data} unsupported — the K230 RT-app contract is little-endian")]
    UnsupportedEndian { data: u8 },
    #[error("e_machine {machine:#06x} unsupported — the K230 RT-app contract is EM_RISCV (243)")]
    UnsupportedMachine { machine: u16 },
    #[error("ELF structure unsupported: {reason} (refuse-on-unknown)")]
    UnsupportedElf { reason: &'static str },
    #[error("ELF malformed: {reason}")]
    MalformedElf { reason: &'static str },
    #[error(
        "required symbol(s) missing from the image: {missing:?} — refuse before apply \
         (R2-06: the pre-apply symbol contract; missing symbols = a bricked RT slot)"
    )]
    MissingSymbols { missing: Vec<String> },
    #[error("bad kdimg header magic {magic:#010x}, expected 0x27cb8f93 (ACQUISITION.md §Format)")]
    BadKdimgMagic { magic: u32 },
    #[error("kdimg header CRC32 mismatch: stored {stored:#010x}, computed {computed:#010x}")]
    BadKdimgHeaderCrc { stored: u32, computed: u32 },
    #[error(
        "unknown kdimg version {version} — only the observed V1/V2 table layouts are admitted"
    )]
    UnknownKdimgVersion { version: u32 },
    #[error(
        "kdimg partition-table CRC32 mismatch: stored {stored:#010x}, computed {computed:#010x}"
    )]
    BadKdimgTableCrc { stored: u32, computed: u32 },
    #[error("kdimg partition entry {index}: bad magic {magic:#010x}, expected 0x91df6da4")]
    BadKdimgPartMagic { index: usize, magic: u32 },
    #[error("kdimg partition {name:?}: content [{content_offset}, +{content_size}) extends past the image ({len} bytes)")]
    KdimgContentOutOfBounds {
        name: String,
        content_offset: u32,
        content_size: u32,
        len: usize,
    },
    #[error(
        "kdimg partition {name:?}: SHA-256 mismatch (stored {stored}, computed {computed}) — refuse"
    )]
    KdimgPartitionShaMismatch {
        name: String,
        stored: String,
        computed: String,
    },
    #[error(
        "insufficient UBIFS space: available {available_bytes} bytes < required {required_bytes} bytes"
    )]
    InsufficientUbifsSpace {
        available_bytes: u64,
        required_bytes: u64,
    },
    #[error("missing Ed25519 release signature — refusing unverified OTA image")]
    MissingSignature,
    #[error("Ed25519 signature verification failed: {reason}")]
    SignatureInvalid { reason: String },
    #[error("I/O error during update validation: {reason}")]
    Io { reason: String },
}

// ── RT-app ELF validation (R2-06 shape) ──────────────────────────────────────

/// The pre-apply symbol contract (R2-06: "implemented against OUR symbol
/// contract"). `max_image_bytes` is the bounded-size law; `required_symbols`
/// is the exact set the host side imports — an image is refused unless EVERY
/// name is present as a DEFINED symbol (st_shndx != SHN_UNDEF).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RtAppContract {
    pub max_image_bytes: usize,
    pub required_symbols: &'static [&'static str],
}

impl RtAppContract {
    /// OUR contract today: our Linux-native image ships a blank `rtt`
    /// partition (plan §1.4/§1.5 — no RT app, no imports), so the default
    /// requires nothing and only bounds the size (32 MiB — OUR bound; the
    /// record pins no RT-app size, only that the slot holds a plaintext
    /// static ELF). Deliberately empty: a symbol set is never invented here.
    pub const OUR_BLANK_RT_ARCHITECTURE: Self = Self {
        max_image_bytes: 32 * 1024 * 1024,
        required_symbols: &[],
    };

    /// THEIR published example (public-claim tier, alpha-v3 release notes):
    /// the `nano3s_ipc_*` IPC-symbol family the fork's updater requires
    /// before applying. Exposed for reference + tests of a Shape-B future
    /// contract; WE import none of these today.
    pub const MUJINA_EXAMPLE_SYMBOL_PREFIX: &'static str = "nano3s_ipc_";
}

// ELF64 constants (SysV ABI): offsets in the 64-byte header / 64-byte section
// header / 24-byte Elf64_Sym.
const ELF_MAGIC: [u8; 4] = [0x7F, b'E', b'L', b'F'];
const EI_CLASS: usize = 4;
const EI_DATA: usize = 5;
const ELFCLASS64: u8 = 2;
const ELFDATA2LSB: u8 = 1;
const EM_RISCV: u16 = 243;
const EHZ_E_SHOFF: usize = 40;
const EHZ_E_SHNUM: usize = 60;
const SHZ_SH_NAME: usize = 0;
const SHZ_SH_TYPE: usize = 4;
const SHZ_SH_OFFSET: usize = 24;
const SHZ_SH_SIZE: usize = 32;
const SHZ_SH_LINK: usize = 40;
const SHT_SYMTAB: u32 = 2;
const SHT_DYNSYM: u32 = 11;
const SHN_UNDEF: u16 = 0;
const SYM_SZ: usize = 24;
const SYM_ST_NAME: usize = 0;
const SYM_ST_SHNDX: usize = 6;
const SHDR_SZ: usize = 64;
const EHSZ: usize = 64;

fn u16le(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([b[off], b[off + 1]])
}
fn u32le(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}
fn u64le(b: &[u8], off: usize) -> u64 {
    u64::from_le_bytes(b[off..off + 8].try_into().expect("8 bytes"))
}

/// A VALIDATED RT-app image — the typestate token `apply` accepts. There is
/// no public constructor from raw bytes: the only path in is
/// `validate_rt_app_elf`, so an unvalidated blob cannot reach a sink in safe
/// Rust.
#[derive(Debug, Clone)]
pub struct ValidatedRtApp {
    bytes: Vec<u8>,
    /// Number of DEFINED symbols found (diagnostic receipt field).
    pub defined_symbols: usize,
    /// The contract this image was validated against (receipt).
    pub contract: RtAppContract,
}

impl ValidatedRtApp {
    /// The validated bytes (identical to the input — validation never
    /// mutates).
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
}

/// Validate an RT-app-shaped blob under `contract`:
/// 1. bounded size (R2-06 bounded-size law),
/// 2. ELF magic + ELFCLASS64 + little-endian + `EM_RISCV` (the K230 RT-app
///    slot shape, plan §1.4),
/// 3. every required symbol present as a DEFINED symbol in `.symtab`/
///    `.dynsym` (the R2-06 pre-apply symbol contract).
/// Refuses on anything unknown or malformed — never a partial pass.
pub fn validate_rt_app_elf(
    bytes: &[u8],
    contract: &RtAppContract,
) -> Result<ValidatedRtApp, UpdateRefusal> {
    validate_rt_app_elf_owned(bytes.to_vec(), contract)
}

fn validate_rt_app_elf_header_bytes(
    hdr: &[u8],
    total_len: usize,
    contract: &RtAppContract,
) -> Result<(usize, usize), UpdateRefusal> {
    if total_len > contract.max_image_bytes {
        return Err(UpdateRefusal::TooLarge {
            len: total_len,
            max: contract.max_image_bytes,
        });
    }
    if hdr.len() < EHSZ || total_len < EHSZ {
        return Err(UpdateRefusal::Truncated {
            needed: EHSZ,
            len: total_len,
        });
    }
    if hdr[..4] != ELF_MAGIC {
        return Err(UpdateRefusal::NotAnElf);
    }
    if hdr[EI_CLASS] != ELFCLASS64 {
        return Err(UpdateRefusal::UnsupportedClass {
            class: hdr[EI_CLASS],
        });
    }
    if hdr[EI_DATA] != ELFDATA2LSB {
        return Err(UpdateRefusal::UnsupportedEndian {
            data: hdr[EI_DATA],
        });
    }
    let machine = u16le(hdr, 18);
    if machine != EM_RISCV {
        return Err(UpdateRefusal::UnsupportedMachine { machine });
    }
    let shoff = u64le(hdr, EHZ_E_SHOFF) as usize;
    let shnum = u16le(hdr, EHZ_E_SHNUM) as usize;
    if shoff != 0 && shnum == 0xFFFF {
        return Err(UpdateRefusal::UnsupportedElf {
            reason: "extended e_shnum (0xffff) not admitted",
        });
    }
    Ok((shoff, shnum))
}

/// Zero-clone internal validator taking ownership of `bytes` directly (avoids
/// duplicating up to 32 MiB of ELF payload on RAM-constrained 112 MiB K230D).
fn validate_rt_app_elf_owned(
    bytes: Vec<u8>,
    contract: &RtAppContract,
) -> Result<ValidatedRtApp, UpdateRefusal> {
    let (shoff, shnum) = validate_rt_app_elf_header_bytes(&bytes, bytes.len(), contract)?;
    let mut defined: Vec<String> = Vec::new();
    if shoff == 0 {
        // A sectionless ELF is structurally legal, but carries no symbols:
        // any non-empty contract must refuse (a missing symbol = a bricked
        // RT slot — R2-06's whole point).
        if contract.required_symbols.is_empty() {
            return Ok(ValidatedRtApp {
                bytes,
                defined_symbols: 0,
                contract: *contract,
            });
        }
        return Err(UpdateRefusal::MissingSymbols {
            missing: contract
                .required_symbols
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
        });
    }
    let table_end = shoff
        .checked_add(
            shnum
                .checked_mul(SHDR_SZ)
                .ok_or(UpdateRefusal::MalformedElf {
                    reason: "section table size overflows",
                })?,
        )
        .ok_or(UpdateRefusal::MalformedElf {
            reason: "section table end overflows",
        })?;
    if table_end > bytes.len() {
        return Err(UpdateRefusal::Truncated {
            needed: table_end,
            len: bytes.len(),
        });
    }

    for si in 0..shnum {
        let sh = shoff + si * SHDR_SZ;
        let sh_type = u32le(&bytes, sh + SHZ_SH_TYPE);
        if sh_type != SHT_SYMTAB && sh_type != SHT_DYNSYM {
            continue;
        }
        let link = u32le(&bytes, sh + SHZ_SH_LINK) as usize;
        if link >= shnum {
            return Err(UpdateRefusal::MalformedElf {
                reason: "symtab sh_link out of range",
            });
        }
        let strtab_hdr = shoff + link * SHDR_SZ;
        let str_off = u64le(&bytes, strtab_hdr + SHZ_SH_OFFSET) as usize;
        let str_sz = u64le(&bytes, strtab_hdr + SHZ_SH_SIZE) as usize;
        let str_end = str_off
            .checked_add(str_sz)
            .ok_or(UpdateRefusal::MalformedElf {
                reason: "strtab span overflows",
            })?;
        if str_end > bytes.len() || str_sz == 0 {
            return Err(UpdateRefusal::MalformedElf {
                reason: "strtab span out of bounds",
            });
        }
        let sym_off = u64le(&bytes, sh + SHZ_SH_OFFSET) as usize;
        let sym_sz = u64le(&bytes, sh + SHZ_SH_SIZE) as usize;
        if sym_sz % SYM_SZ != 0 {
            return Err(UpdateRefusal::MalformedElf {
                reason: "symtab size not a multiple of Elf64_Sym",
            });
        }
        let sym_end = sym_off
            .checked_add(sym_sz)
            .ok_or(UpdateRefusal::MalformedElf {
                reason: "symtab span overflows",
            })?;
        if sym_end > bytes.len() {
            return Err(UpdateRefusal::MalformedElf {
                reason: "symtab span out of bounds",
            });
        }
        for k in 0..sym_sz / SYM_SZ {
            let sym = sym_off + k * SYM_SZ;
            let st_shndx = u16le(&bytes, sym + SYM_ST_SHNDX);
            let st_name = u32le(&bytes, sym + SYM_ST_NAME) as usize;
            if st_shndx == SHN_UNDEF || st_name == 0 {
                continue;
            }
            // Name: NUL-terminated inside the strtab span, else malformed.
            let name_start = str_off
                .checked_add(st_name)
                .ok_or(UpdateRefusal::MalformedElf {
                    reason: "st_name overflows",
                })?;
            if name_start >= str_end {
                return Err(UpdateRefusal::MalformedElf {
                    reason: "st_name outside strtab",
                });
            }
            let nul = bytes[name_start..str_end]
                .iter()
                .position(|&b| b == 0)
                .ok_or(UpdateRefusal::MalformedElf {
                    reason: "symbol name not NUL-terminated",
                })?;
            defined
                .push(String::from_utf8_lossy(&bytes[name_start..name_start + nul]).into_owned());
        }
    }

    let missing: Vec<String> = contract
        .required_symbols
        .iter()
        .filter(|s| !defined.iter().any(|d| d == *s))
        .map(|s| (*s).to_string())
        .collect();
    if !missing.is_empty() {
        return Err(UpdateRefusal::MissingSymbols { missing });
    }
    Ok(ValidatedRtApp {
        bytes,
        defined_symbols: defined.len(),
        contract: *contract,
    })
}

// ── K230 kdimg validation (held-parser law) ──────────────────────────────────

/// kdimg header magic (ACQUISITION.md §Format / kdimg-parser.js:17).
pub const KDIMG_HEADER_MAGIC: u32 = 0x27CB_8F93;
/// kdimg partition-entry magic (kdimg-parser.js:18).
pub const KDIMG_PART_MAGIC: u32 = 0x91DF_6DA4;
/// Fixed kdimg header size (parser `KDIMG_HEADER_SIZE`; partition table at
/// 0x200).
pub const KDIMG_HEADER_SIZE: usize = 512;
/// Fixed kdimg partition-entry size (parser `PART_STRUCT_SIZE`).
pub const KDIMG_PART_ENTRY_SIZE: usize = 256;
/// Default kdimg size bound. Their released whole-device image is 123 MB
/// (`nano-mujina-alpha-v3.kdimg`, MUJINA-ADVERSARIAL-R2 §1.2); the held TNA
/// kdimg is 44,466,176 B (ACQUISITION.md). 128 MiB admits both with headroom
/// and refuses anything larger before parsing (bounded-size law, ours).
pub const KDIMG_MAX_BYTES: usize = 128 * 1024 * 1024;

/// One validated kdimg partition entry (the parsed, verified view).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KdimgPartition {
    pub name: String,
    pub nand_offset: u32,
    pub part_size: u32,
    pub content_offset: u32,
    pub content_size: u32,
}

/// A VALIDATED kdimg — header magic + header CRC32 + version + table CRC32 +
/// per-entry magic + per-partition SHA-256 all verified (the full law of the
/// held parser, applied eagerly). Typestate token for `apply`.
#[derive(Debug, Clone)]
pub struct ValidatedKdimg {
    bytes: Vec<u8>,
    pub version: u32,
    pub image_info: String,
    pub chip_info: String,
    pub board_info: String,
    pub partitions: Vec<KdimgPartition>,
}

impl ValidatedKdimg {
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
}

fn ascii_field(bytes: &[u8], span: std::ops::Range<usize>) -> String {
    let end = bytes[span.clone()]
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(span.len());
    String::from_utf8_lossy(&bytes[span.start..span.start + end]).into_owned()
}

fn hex32(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Validate a K230 whole-device kdimg under the held flasher parser's exact
/// law: bounded size; magic `0x27cb8f93`; header CRC32 (full 512 bytes with
/// the CRC field zeroed); version admitted only for the observed V1/V2 table
/// layouts (refuse-on-unknown); partition-table CRC32; per-entry magic
/// `0x91df6da4`; every partition's content span in bounds and SHA-256
/// verified against the entry's stored digest.
pub fn validate_kdimg(bytes: &[u8]) -> Result<ValidatedKdimg, UpdateRefusal> {
    if bytes.len() > KDIMG_MAX_BYTES {
        return Err(UpdateRefusal::TooLarge {
            len: bytes.len(),
            max: KDIMG_MAX_BYTES,
        });
    }
    if bytes.len() < KDIMG_HEADER_SIZE {
        return Err(UpdateRefusal::Truncated {
            needed: KDIMG_HEADER_SIZE,
            len: bytes.len(),
        });
    }
    let magic = u32le(bytes, 0);
    if magic != KDIMG_HEADER_MAGIC {
        return Err(UpdateRefusal::BadKdimgMagic { magic });
    }
    let stored_hdr_crc = u32le(bytes, 4);
    let _flag = u32le(bytes, 8); // reserved: the held parser reads but does not gate on it
    let version = u32le(bytes, 12);
    if version != 1 && version != 2 {
        return Err(UpdateRefusal::UnknownKdimgVersion { version });
    }
    let part_num = u32le(bytes, 16) as usize;
    let stored_tbl_crc = u32le(bytes, 20);
    let image_info = ascii_field(bytes, 24..56);
    let chip_info = ascii_field(bytes, 56..88);
    let board_info = ascii_field(bytes, 88..152);

    // Header CRC32: zero the field, CRC the full 512 bytes (parser lines
    // 108-116).
    let mut hdr = bytes[..KDIMG_HEADER_SIZE].to_vec();
    hdr[4..8].fill(0);
    let computed_hdr_crc = crc32_ieee(&hdr);
    if computed_hdr_crc != stored_hdr_crc {
        return Err(UpdateRefusal::BadKdimgHeaderCrc {
            stored: stored_hdr_crc,
            computed: computed_hdr_crc,
        });
    }

    // Partition table at 0x200, `part_num` × 256-byte entries, table CRC32
    // over the exact span (parser lines 118-130).
    let table_start = KDIMG_HEADER_SIZE;
    let table_end = table_start + part_num * KDIMG_PART_ENTRY_SIZE;
    if table_end > bytes.len() {
        return Err(UpdateRefusal::Truncated {
            needed: table_end,
            len: bytes.len(),
        });
    }
    let computed_tbl_crc = crc32_range(bytes, table_start, table_end);
    if computed_tbl_crc != stored_tbl_crc {
        return Err(UpdateRefusal::BadKdimgTableCrc {
            stored: stored_tbl_crc,
            computed: computed_tbl_crc,
        });
    }

    let mut partitions = Vec::with_capacity(part_num);
    for i in 0..part_num {
        let base = table_start + i * KDIMG_PART_ENTRY_SIZE;
        let part_magic = u32le(bytes, base);
        if part_magic != KDIMG_PART_MAGIC {
            return Err(UpdateRefusal::BadKdimgPartMagic {
                index: i,
                magic: part_magic,
            });
        }
        // V1 "<8I 32s 32s": flag u32 @0x14, content_offset @0x18,
        // content_size @0x1C, sha256 @0x20, name @0x40.
        // V2 "<5I 4x Q I I 32s 32s": flag u64 @0x18, content_offset @0x20,
        // content_size @0x24, sha256 @0x28, name @0x48. (parser lines
        // 147-165.)
        let (content_offset, content_size, sha_off, name_off) = if version >= 2 {
            (
                u32le(bytes, base + 0x20),
                u32le(bytes, base + 0x24),
                0x28,
                0x48,
            )
        } else {
            (
                u32le(bytes, base + 0x18),
                u32le(bytes, base + 0x1C),
                0x20,
                0x40,
            )
        };
        let name = ascii_field(bytes, base + name_off..base + name_off + 32);
        let content_end = content_offset as usize + content_size as usize;
        if content_end > bytes.len() {
            return Err(UpdateRefusal::KdimgContentOutOfBounds {
                name,
                content_offset,
                content_size,
                len: bytes.len(),
            });
        }
        // Per-partition SHA-256 over the content span (parser readPartData,
        // lines 195-212 — applied eagerly here, not lazily).
        let computed_sha = hex32(&Sha256::digest(
            &bytes[content_offset as usize..content_end],
        ));
        let stored_sha = hex32(&bytes[base + sha_off..base + sha_off + 32]);
        if computed_sha != stored_sha {
            return Err(UpdateRefusal::KdimgPartitionShaMismatch {
                name: name.clone(),
                stored: stored_sha,
                computed: computed_sha,
            });
        }
        partitions.push(KdimgPartition {
            name,
            nand_offset: u32le(bytes, base + 0x04),
            part_size: u32le(bytes, base + 0x08),
            content_offset,
            content_size,
        });
    }

    Ok(ValidatedKdimg {
        bytes: bytes.to_vec(),
        version,
        image_info,
        chip_info,
        board_info,
        partitions,
    })
}

// ── The validate-then-apply transaction ──────────────────────────────────────

/// Host-side staging sink for an apply. The real 3S flash path (a later,
/// separately authorized lane) implements this over the KBURN rail; tests
/// use `MemorySink`. The reboot-based activation the competitor record
/// describes (alpha-v3, "reboot-based application") is `activate` — here a
/// host-side state change, never a device action.
pub trait StagingSink {
    /// Stage the validated bytes (must be the full image).
    fn stage(&mut self, bytes: &[u8]) -> Result<(), String>;
    /// Activate the staged image (host-side state change only).
    fn activate(&mut self) -> Result<(), String>;
}

/// Pure in-memory sink (test/receipt double).
#[derive(Debug, Default, Clone)]
pub struct MemorySink {
    pub staged: Option<Vec<u8>>,
    pub activations: usize,
}

impl MemorySink {
    pub fn new() -> Self {
        Self::default()
    }
}

impl StagingSink for MemorySink {
    fn stage(&mut self, bytes: &[u8]) -> Result<(), String> {
        self.staged = Some(bytes.to_vec());
        Ok(())
    }
    fn activate(&mut self) -> Result<(), String> {
        if self.staged.is_some() {
            self.activations += 1;
            Ok(())
        } else {
            Err("activate before stage".into())
        }
    }
}

/// Receipt for a completed apply.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ApplyReceipt {
    pub bytes_staged: usize,
}

/// Errors from the apply half (validation failures already happened at the
/// type level — only sink failures remain).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ApplyError {
    #[error("staging failed: {0}")]
    Stage(String),
    #[error("activation failed: {0}")]
    Activate(String),
}

/// A validated image of either class (the typestate boundary: `apply_*`
/// accepts ONLY these, never raw bytes).
pub trait ValidatedImage {
    fn validated_bytes(&self) -> &[u8];
    fn receipt_summary(&self) -> String;
}

impl ValidatedImage for ValidatedRtApp {
    fn validated_bytes(&self) -> &[u8] {
        &self.bytes
    }
    fn receipt_summary(&self) -> String {
        format!(
            "rt-app ELF: {} bytes, {} defined symbols, contract requires {:?}",
            self.bytes.len(),
            self.defined_symbols,
            self.contract.required_symbols
        )
    }
}

impl ValidatedImage for ValidatedKdimg {
    fn validated_bytes(&self) -> &[u8] {
        &self.bytes
    }
    fn receipt_summary(&self) -> String {
        format!(
            "kdimg v{}: {} bytes, {} partitions ({})",
            self.version,
            self.bytes.len(),
            self.partitions.len(),
            self.partitions
                .iter()
                .map(|p| p.name.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        )
    }
}

/// Apply a VALIDATED image: stage, then activate (verify-then-commit order;
/// the R2 §3.3 law the competitor script lacks). The signature makes an
/// unvalidated blob unrepresentable:
///
/// ```compile_fail
/// /// Raw bytes cannot be applied — only a `ValidatedImage` can.
/// let mut sink = dcent_avalon_a3197s::updater::MemorySink::new();
/// let raw: Vec<u8> = vec![0x7f, b'E', b'L', b'F'];
/// // No validate step: must not compile.
/// dcent_avalon_a3197s::updater::apply_validated(&raw, &mut sink).unwrap();
/// ```
pub fn apply_validated(
    image: &dyn ValidatedImage,
    sink: &mut dyn StagingSink,
) -> Result<ApplyReceipt, ApplyError> {
    let bytes = image.validated_bytes();
    sink.stage(bytes).map_err(ApplyError::Stage)?;
    sink.activate().map_err(ApplyError::Activate)?;
    Ok(ApplyReceipt {
        bytes_staged: bytes.len(),
    })
}

// ── 409 Conflict Upload Lock + Streaming Chunk-Boundary ELF Validator ───────
// ── + UBIFS Space-Reclaim & Tmpfs Log-Cap (IxTech v5.0.8/v5.3.0 parity+) ────

/// HTTP status code returned when a concurrent OTA upload is already active.
pub const HTTP_STATUS_CONFLICT: u16 = 409;
/// Default log-file cap on UBIFS / tmpfs before in-place truncation (512 KiB).
pub const DEFAULT_LOG_CAP_BYTES: usize = 512 * 1024;
/// Stale staging suffixes purged before checking UBIFS free space.
pub const STALE_STAGE_SUFFIXES: [&str; 2] = [".new", ".stage.tmp"];

/// Errors returned by `OtaUploadLock::try_acquire`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum OtaLockError {
    #[error("409 Conflict: OTA upload already in progress")]
    Conflict409,
}

impl OtaLockError {
    pub const fn http_status(self) -> u16 {
        match self {
            Self::Conflict409 => HTTP_STATUS_CONFLICT,
        }
    }
}

/// Process-wide non-blocking atomic upload lock rejecting concurrent OTA
/// uploads with HTTP `409 Conflict`.
#[derive(Debug, Default)]
pub struct OtaUploadLock {
    in_flight: AtomicBool,
}

impl OtaUploadLock {
    pub const fn new() -> Self {
        Self {
            in_flight: AtomicBool::new(false),
        }
    }

    /// Try to acquire exclusive OTA upload custody. Fails immediately with
    /// `OtaLockError::Conflict409` if another upload is already running.
    pub fn try_acquire(&self) -> Result<OtaUploadGuard<'_>, OtaLockError> {
        self.in_flight
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .map(|_| OtaUploadGuard { lock: self })
            .map_err(|_| OtaLockError::Conflict409)
    }

    pub fn is_locked(&self) -> bool {
        self.in_flight.load(Ordering::Acquire)
    }
}

/// RAII guard holding `OtaUploadLock`; automatically releases on drop (including
/// validation refusal or unwind).
#[derive(Debug)]
pub struct OtaUploadGuard<'a> {
    lock: &'a OtaUploadLock,
}

impl Drop for OtaUploadGuard<'_> {
    fn drop(&mut self) {
        self.lock.in_flight.store(false, Ordering::Release);
    }
}

/// Streaming chunk-boundary RT-app ELF + symbol-contract validator.
///
/// Enforces fail-fast header validation across arbitrary HTTP chunk splits
/// (rejecting bad magic as soon as 4 bytes arrive, and wrong ELF class /
/// endianness / EM_RISCV / extended shnum as soon as 64 bytes arrive) before
/// buffering megabytes on a low-RAM K230 device, then performs full symbol-table
/// verification on `finish()`.
#[derive(Debug, Clone)]
pub struct StreamingRtAppValidator {
    contract: RtAppContract,
    buf: Vec<u8>,
    magic_checked: bool,
    header_checked: bool,
}

impl StreamingRtAppValidator {
    pub fn new(contract: RtAppContract) -> Self {
        Self {
            contract,
            buf: Vec::new(),
            magic_checked: false,
            header_checked: false,
        }
    }

    /// Total bytes buffered so far.
    pub fn bytes_received(&self) -> usize {
        self.buf.len()
    }

    /// Feed the next arbitrary-length upload chunk. Fails closed immediately on
    /// oversize or header-boundary violations.
    pub fn push_chunk(&mut self, chunk: &[u8]) -> Result<(), UpdateRefusal> {
        let next_len = self.buf.len().saturating_add(chunk.len());
        if next_len > self.contract.max_image_bytes {
            return Err(UpdateRefusal::TooLarge {
                len: next_len,
                max: self.contract.max_image_bytes,
            });
        }
        self.buf.extend_from_slice(chunk);

        if !self.magic_checked && self.buf.len() >= 4 {
            if self.buf[..4] != ELF_MAGIC {
                return Err(UpdateRefusal::NotAnElf);
            }
            self.magic_checked = true;
        }
        if !self.header_checked && self.buf.len() >= EHSZ {
            if self.buf[EI_CLASS] != ELFCLASS64 {
                return Err(UpdateRefusal::UnsupportedClass {
                    class: self.buf[EI_CLASS],
                });
            }
            if self.buf[EI_DATA] != ELFDATA2LSB {
                return Err(UpdateRefusal::UnsupportedEndian {
                    data: self.buf[EI_DATA],
                });
            }
            let machine = u16le(&self.buf, 18);
            if machine != EM_RISCV {
                return Err(UpdateRefusal::UnsupportedMachine { machine });
            }
            let shnum = u16le(&self.buf, EHZ_E_SHNUM);
            if shnum == 0xFFFF {
                return Err(UpdateRefusal::UnsupportedElf {
                    reason: "extended e_shnum (0xffff) not admitted",
                });
            }
            self.header_checked = true;
        }
        Ok(())
    }

    /// Complete streaming validation and verify the full section/symbol table
    /// against `RtAppContract`, moving `self.buf` directly into `ValidatedRtApp`
    /// with zero duplicate allocation.
    pub fn finish(self) -> Result<ValidatedRtApp, UpdateRefusal> {
        validate_rt_app_elf_owned(self.buf, &self.contract)
    }
}

// ── File-backed streaming ELF validator (zero 32 MiB RAM load on K230D) ─────

const MAX_ELF_SECTION_TABLE_BYTES: usize = 1024 * 1024;
const MAX_ELF_SYMBOL_TABLE_BYTES: usize = 4 * 1024 * 1024;
const MAX_ELF_STRING_TABLE_BYTES: usize = 4 * 1024 * 1024;

/// A validated RT-app ELF staged directly on disk (UBIFS/tmpfs) with its
/// SHA-256 digest and symbol verification receipt — never requires holding
/// the entire 32 MiB ELF payload in RAM.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedStagedRtApp {
    path: PathBuf,
    pub bytes_len: usize,
    pub sha256: [u8; 32],
    pub defined_symbols: usize,
    pub contract: RtAppContract,
}

impl ValidatedStagedRtApp {
    pub fn path(&self) -> &Path {
        &self.path
    }
}

/// File-backed streaming ELF validator for RAM-constrained 112 MiB K230D
/// devices: streams HTTP upload chunks directly to `stage_path`, checks ELF
/// magic and 64-byte header fail-fast on chunk boundaries, computes a
/// streaming SHA-256 digest, and validates `.symtab`/`.dynsym`/`.strtab` via
/// bounded seeks without loading the payload into RAM. Automatically deletes
/// the partial staging file if dropped before `finish()` succeeds.
pub struct StreamingFileRtAppValidator {
    contract: RtAppContract,
    stage_path: PathBuf,
    writer: Option<BufWriter<fs::File>>,
    hasher: Sha256,
    header_buf: [u8; EHSZ],
    header_filled: usize,
    bytes_received: usize,
    magic_checked: bool,
    header_checked: bool,
    finalized: bool,
}

impl StreamingFileRtAppValidator {
    pub fn create(contract: RtAppContract, stage_path: PathBuf) -> std::io::Result<Self> {
        if let Some(parent) = stage_path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        let file = fs::File::create(&stage_path)?;
        Ok(Self {
            contract,
            stage_path,
            writer: Some(BufWriter::new(file)),
            hasher: Sha256::new(),
            header_buf: [0u8; EHSZ],
            header_filled: 0,
            bytes_received: 0,
            magic_checked: false,
            header_checked: false,
            finalized: false,
        })
    }

    pub fn bytes_received(&self) -> usize {
        self.bytes_received
    }

    pub fn stage_path(&self) -> &Path {
        &self.stage_path
    }

    pub fn push_chunk(&mut self, chunk: &[u8]) -> Result<(), UpdateRefusal> {
        let next_len = self.bytes_received.saturating_add(chunk.len());
        if next_len > self.contract.max_image_bytes {
            return Err(UpdateRefusal::TooLarge {
                len: next_len,
                max: self.contract.max_image_bytes,
            });
        }
        if self.header_filled < EHSZ {
            let take = (EHSZ - self.header_filled).min(chunk.len());
            self.header_buf[self.header_filled..self.header_filled + take]
                .copy_from_slice(&chunk[..take]);
            self.header_filled += take;
        }
        if !self.magic_checked && self.header_filled >= 4 {
            if self.header_buf[..4] != ELF_MAGIC {
                return Err(UpdateRefusal::NotAnElf);
            }
            self.magic_checked = true;
        }
        if !self.header_checked && self.header_filled >= EHSZ {
            validate_rt_app_elf_header_bytes(&self.header_buf, next_len, &self.contract)?;
            self.header_checked = true;
        }
        if let Some(writer) = self.writer.as_mut() {
            writer.write_all(chunk).map_err(|e| UpdateRefusal::Io {
                reason: format!("write staging chunk: {e}"),
            })?;
        }
        self.hasher.update(chunk);
        self.bytes_received = next_len;
        Ok(())
    }

    pub fn finish(mut self) -> Result<ValidatedStagedRtApp, UpdateRefusal> {
        if let Some(mut writer) = self.writer.take() {
            writer.flush().map_err(|e| UpdateRefusal::Io {
                reason: format!("flush staging file: {e}"),
            })?;
            writer
                .into_inner()
                .map_err(|e| UpdateRefusal::Io {
                    reason: format!("unwrap staging writer: {e}"),
                })?
                .sync_all()
                .map_err(|e| UpdateRefusal::Io {
                    reason: format!("sync staging file: {e}"),
                })?;
        }
        let total_len = self.bytes_received;
        let (shoff, shnum) =
            validate_rt_app_elf_header_bytes(&self.header_buf[..self.header_filled], total_len, &self.contract)?;
        let sha256: [u8; 32] = self.hasher.clone().finalize().into();

        if shoff == 0 {
            if self.contract.required_symbols.is_empty() {
                self.finalized = true;
                return Ok(ValidatedStagedRtApp {
                    path: self.stage_path.clone(),
                    bytes_len: total_len,
                    sha256,
                    defined_symbols: 0,
                    contract: self.contract,
                });
            }
            return Err(UpdateRefusal::MissingSymbols {
                missing: self
                    .contract
                    .required_symbols
                    .iter()
                    .map(|s| (*s).to_string())
                    .collect(),
            });
        }

        let table_sz = shnum
            .checked_mul(SHDR_SZ)
            .ok_or(UpdateRefusal::MalformedElf {
                reason: "section table size overflows",
            })?;
        if table_sz > MAX_ELF_SECTION_TABLE_BYTES {
            return Err(UpdateRefusal::UnsupportedElf {
                reason: "section header table exceeds streaming bound",
            });
        }
        let table_end = shoff
            .checked_add(table_sz)
            .ok_or(UpdateRefusal::MalformedElf {
                reason: "section table end overflows",
            })?;
        if table_end > total_len {
            return Err(UpdateRefusal::Truncated {
                needed: table_end,
                len: total_len,
            });
        }

        let mut f = fs::File::open(&self.stage_path).map_err(|e| UpdateRefusal::Io {
            reason: format!("reopen staging file: {e}"),
        })?;
        let mut shdrs = vec![0u8; table_sz];
        f.seek(SeekFrom::Start(shoff as u64))
            .map_err(|e| UpdateRefusal::Io {
                reason: format!("seek section table: {e}"),
            })?;
        f.read_exact(&mut shdrs).map_err(|e| UpdateRefusal::Io {
            reason: format!("read section table: {e}"),
        })?;

        let mut defined: Vec<String> = Vec::new();
        for si in 0..shnum {
            let sh = si * SHDR_SZ;
            let sh_type = u32le(&shdrs, sh + SHZ_SH_TYPE);
            if sh_type != SHT_SYMTAB && sh_type != SHT_DYNSYM {
                continue;
            }
            let link = u32le(&shdrs, sh + SHZ_SH_LINK) as usize;
            if link >= shnum {
                return Err(UpdateRefusal::MalformedElf {
                    reason: "symtab sh_link out of range",
                });
            }
            let strtab_hdr = link * SHDR_SZ;
            let str_off = u64le(&shdrs, strtab_hdr + SHZ_SH_OFFSET) as usize;
            let str_sz = u64le(&shdrs, strtab_hdr + SHZ_SH_SIZE) as usize;
            if str_sz > MAX_ELF_STRING_TABLE_BYTES {
                return Err(UpdateRefusal::UnsupportedElf {
                    reason: "strtab exceeds streaming bound",
                });
            }
            let str_end = str_off
                .checked_add(str_sz)
                .ok_or(UpdateRefusal::MalformedElf {
                    reason: "strtab span overflows",
                })?;
            if str_end > total_len || str_sz == 0 {
                return Err(UpdateRefusal::MalformedElf {
                    reason: "strtab span out of bounds",
                });
            }
            let sym_off = u64le(&shdrs, sh + SHZ_SH_OFFSET) as usize;
            let sym_sz = u64le(&shdrs, sh + SHZ_SH_SIZE) as usize;
            if sym_sz > MAX_ELF_SYMBOL_TABLE_BYTES {
                return Err(UpdateRefusal::UnsupportedElf {
                    reason: "symtab exceeds streaming bound",
                });
            }
            if sym_sz % SYM_SZ != 0 {
                return Err(UpdateRefusal::MalformedElf {
                    reason: "symtab size not a multiple of Elf64_Sym",
                });
            }
            let sym_end = sym_off
                .checked_add(sym_sz)
                .ok_or(UpdateRefusal::MalformedElf {
                    reason: "symtab span overflows",
                })?;
            if sym_end > total_len {
                return Err(UpdateRefusal::MalformedElf {
                    reason: "symtab span out of bounds",
                });
            }

            let mut strtab = vec![0u8; str_sz];
            f.seek(SeekFrom::Start(str_off as u64))
                .map_err(|e| UpdateRefusal::Io {
                    reason: format!("seek strtab: {e}"),
                })?;
            f.read_exact(&mut strtab).map_err(|e| UpdateRefusal::Io {
                reason: format!("read strtab: {e}"),
            })?;

            let mut symtab = vec![0u8; sym_sz];
            f.seek(SeekFrom::Start(sym_off as u64))
                .map_err(|e| UpdateRefusal::Io {
                    reason: format!("seek symtab: {e}"),
                })?;
            f.read_exact(&mut symtab).map_err(|e| UpdateRefusal::Io {
                reason: format!("read symtab: {e}"),
            })?;

            for k in 0..sym_sz / SYM_SZ {
                let sym = k * SYM_SZ;
                let st_shndx = u16le(&symtab, sym + SYM_ST_SHNDX);
                let st_name = u32le(&symtab, sym + SYM_ST_NAME) as usize;
                if st_shndx == SHN_UNDEF || st_name == 0 {
                    continue;
                }
                if st_name >= strtab.len() {
                    return Err(UpdateRefusal::MalformedElf {
                        reason: "st_name outside strtab",
                    });
                }
                let nul = strtab[st_name..]
                    .iter()
                    .position(|&b| b == 0)
                    .ok_or(UpdateRefusal::MalformedElf {
                        reason: "symbol name not NUL-terminated",
                    })?;
                defined.push(
                    String::from_utf8_lossy(&strtab[st_name..st_name + nul]).into_owned(),
                );
            }
        }

        let missing: Vec<String> = self
            .contract
            .required_symbols
            .iter()
            .filter(|s| !defined.iter().any(|d| d == *s))
            .map(|s| (*s).to_string())
            .collect();
        if !missing.is_empty() {
            return Err(UpdateRefusal::MissingSymbols { missing });
        }

        self.finalized = true;
        Ok(ValidatedStagedRtApp {
            path: self.stage_path.clone(),
            bytes_len: total_len,
            sha256,
            defined_symbols: defined.len(),
            contract: self.contract,
        })
    }
}

impl Drop for StreamingFileRtAppValidator {
    fn drop(&mut self) {
        if !self.finalized {
            self.writer = None;
            let _ = fs::remove_file(&self.stage_path);
        }
    }
}

// ── Ed25519 Signature Verification Hook (fail-closed default) ───────────────

/// RFC 8032 Ed25519 public key length (32 bytes).
pub const ED25519_PUBLIC_KEY_LEN: usize = 32;
/// RFC 8032 Ed25519 signature length (64 bytes).
pub const ED25519_SIGNATURE_LEN: usize = 64;

/// Detached Ed25519 signature envelope over an OTA image's SHA-256 digest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ed25519SignatureEnvelope {
    pub key_id: String,
    pub public_key: [u8; ED25519_PUBLIC_KEY_LEN],
    pub signature: [u8; ED25519_SIGNATURE_LEN],
}

/// Pluggable Ed25519 release-signature verifier hook.
/// Production builds inject a real Ed25519 verifier pinned to DCENT release
/// public keys; the default (`FailClosedSignatureVerifier`) refuses every
/// upload until real signing keys are provisioned.
pub trait SignatureVerifier {
    fn verify_ed25519(
        &self,
        payload_sha256: &[u8; 32],
        envelope: &Ed25519SignatureEnvelope,
    ) -> Result<(), String>;
}

/// Default fail-closed signature verifier: refuses all OTA images until
/// release Ed25519 public keys and verifier backend are provisioned.
#[derive(Debug, Default, Clone, Copy)]
pub struct FailClosedSignatureVerifier;

impl SignatureVerifier for FailClosedSignatureVerifier {
    fn verify_ed25519(
        &self,
        _payload_sha256: &[u8; 32],
        envelope: &Ed25519SignatureEnvelope,
    ) -> Result<(), String> {
        Err(format!(
            "Ed25519 release verifier not provisioned for key_id {:?}",
            envelope.key_id
        ))
    }
}

/// Verify an optional detached Ed25519 signature over `payload_sha256`.
pub fn verify_image_signature(
    payload_sha256: &[u8; 32],
    envelope: Option<&Ed25519SignatureEnvelope>,
    verifier: &dyn SignatureVerifier,
) -> Result<(), UpdateRefusal> {
    let env = envelope.ok_or(UpdateRefusal::MissingSignature)?;
    verifier
        .verify_ed25519(payload_sha256, env)
        .map_err(|reason| UpdateRefusal::SignatureInvalid { reason })
}

/// Validate an in-memory RT-app ELF AND verify its Ed25519 signature hook.
pub fn validate_signed_rt_app_elf(
    bytes: &[u8],
    contract: &RtAppContract,
    envelope: Option<&Ed25519SignatureEnvelope>,
    verifier: &dyn SignatureVerifier,
) -> Result<ValidatedRtApp, UpdateRefusal> {
    let validated = validate_rt_app_elf(bytes, contract)?;
    let digest: [u8; 32] = Sha256::digest(validated.bytes()).into();
    verify_image_signature(&digest, envelope, verifier)?;
    Ok(validated)
}

/// Verify the Ed25519 signature hook on a file-staged `ValidatedStagedRtApp`,
/// deleting the staged file if verification fails.
pub fn verify_signed_staged_rt_app(
    staged: ValidatedStagedRtApp,
    envelope: Option<&Ed25519SignatureEnvelope>,
    verifier: &dyn SignatureVerifier,
) -> Result<ValidatedStagedRtApp, UpdateRefusal> {
    if let Err(e) = verify_image_signature(&staged.sha256, envelope, verifier) {
        let _ = fs::remove_file(&staged.path);
        return Err(e);
    }
    Ok(staged)
}

// ── Atomic UBIFS / MTD Staging Sink + Locked OTA Upload Pipeline ────────────

/// Real atomic file-based staging sink for UBIFS / mounted partitions:
/// writes to `<target>.stage.tmp`, flushes and `sync_all()`s the temp file,
/// and atomically renames into `target_path` on `activate()` (plus parent
/// directory fsync on Unix). Refuses raw `/dev/mtd*` device paths so raw NAND
/// flashes stay behind the qualified C/Yocto slot-selection boundary.
#[derive(Debug, Clone)]
pub struct AtomicFileStagingSink {
    target_path: PathBuf,
    tmp_path: PathBuf,
    staged_len: Option<usize>,
    staged_sha256: Option<[u8; 32]>,
    pub activations: usize,
}

impl AtomicFileStagingSink {
    pub fn new(target_path: PathBuf) -> Result<Self, String> {
        let s = target_path.to_string_lossy();
        if s.starts_with("/dev/mtd") || s.starts_with("/dev/ubi") {
            return Err(format!(
                "refusing raw character/MTD device path {s}: use qualified slot-selection flasher"
            ));
        }
        let tmp_path = {
            let mut os = target_path.as_os_str().to_os_string();
            os.push(".stage.tmp");
            PathBuf::from(os)
        };
        Ok(Self {
            target_path,
            tmp_path,
            staged_len: None,
            staged_sha256: None,
            activations: 0,
        })
    }

    pub fn target_path(&self) -> &Path {
        &self.target_path
    }

    pub fn staged_sha256(&self) -> Option<[u8; 32]> {
        self.staged_sha256
    }

    /// Stage a file-validated `ValidatedStagedRtApp` via bounded 8 KiB streaming
    /// copy + SHA-256 re-verification (never loads payload into RAM).
    pub fn stage_validated_file(&mut self, staged: &ValidatedStagedRtApp) -> Result<(), String> {
        if let Some(parent) = self.tmp_path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).map_err(|e| format!("create stage parent: {e}"))?;
            }
        }
        let copy_res = (|| -> Result<([u8; 32], usize), String> {
            let mut src = fs::File::open(staged.path())
                .map_err(|e| format!("open staged source: {e}"))?;
            let mut dst = fs::File::create(&self.tmp_path)
                .map_err(|e| format!("create stage tmp: {e}"))?;
            let mut hasher = Sha256::new();
            let mut buf = [0u8; 8192];
            let mut total = 0usize;
            loop {
                let n = src
                    .read(&mut buf)
                    .map_err(|e| format!("read staged source: {e}"))?;
                if n == 0 {
                    break;
                }
                dst.write_all(&buf[..n])
                    .map_err(|e| format!("write stage tmp: {e}"))?;
                hasher.update(&buf[..n]);
                total += n;
            }
            dst.sync_all()
                .map_err(|e| format!("sync stage tmp: {e}"))?;
            let digest: [u8; 32] = hasher.finalize().into();
            if digest != staged.sha256 {
                return Err("staged file SHA-256 changed between validate and stage".into());
            }
            Ok((digest, total))
        })();
        match copy_res {
            Ok((digest, total)) => {
                self.staged_sha256 = Some(digest);
                self.staged_len = Some(total);
                Ok(())
            }
            Err(e) => {
                let _ = fs::remove_file(&self.tmp_path);
                Err(e)
            }
        }
    }
}

impl StagingSink for AtomicFileStagingSink {
    fn stage(&mut self, bytes: &[u8]) -> Result<(), String> {
        if let Some(parent) = self.tmp_path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).map_err(|e| format!("create stage parent: {e}"))?;
            }
        }
        let write_res = (|| -> Result<(), String> {
            let mut f = fs::File::create(&self.tmp_path)
                .map_err(|e| format!("create {}: {e}", self.tmp_path.display()))?;
            f.write_all(bytes)
                .map_err(|e| format!("write {}: {e}", self.tmp_path.display()))?;
            f.sync_all()
                .map_err(|e| format!("sync {}: {e}", self.tmp_path.display()))?;
            Ok(())
        })();
        if let Err(e) = write_res {
            let _ = fs::remove_file(&self.tmp_path);
            return Err(e);
        }
        self.staged_len = Some(bytes.len());
        self.staged_sha256 = Some(Sha256::digest(bytes).into());
        Ok(())
    }

    fn activate(&mut self) -> Result<(), String> {
        if self.staged_len.is_none() || !self.tmp_path.is_file() {
            return Err("activate before stage".into());
        }
        fs::rename(&self.tmp_path, &self.target_path).map_err(|e| {
            let _ = fs::remove_file(&self.tmp_path);
            format!(
                "atomic rename {} -> {}: {e}",
                self.tmp_path.display(),
                self.target_path.display()
            )
        })?;
        #[cfg(unix)]
        if let Some(parent) = self.target_path.parent() {
            if !parent.as_os_str().is_empty() {
                if let Ok(dir) = fs::File::open(parent) {
                    let _ = dir.sync_all();
                }
            }
        }
        self.activations += 1;
        Ok(())
    }
}

/// Errors returned by the integrated locked OTA upload pipeline.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum OtaUploadError {
    #[error("{0}")]
    Lock(#[from] OtaLockError),
    #[error("{0}")]
    Refusal(#[from] UpdateRefusal),
    #[error("{0}")]
    Apply(#[from] ApplyError),
    #[error("OTA upload I/O failed: {0}")]
    Io(String),
}

impl OtaUploadError {
    /// Canonical HTTP status code for the OTA upload endpoint.
    pub fn http_status(&self) -> u16 {
        match self {
            Self::Lock(e) => e.http_status(),
            Self::Refusal(UpdateRefusal::TooLarge { .. }) => 413,
            Self::Refusal(UpdateRefusal::MissingSignature | UpdateRefusal::SignatureInvalid { .. }) => {
                403
            }
            Self::Refusal(UpdateRefusal::InsufficientUbifsSpace { .. }) => 507,
            Self::Refusal(_) => 422,
            Self::Apply(_) | Self::Io(_) => 500,
        }
    }
}

/// Receipt returned by a completed locked streaming OTA upload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OtaUploadReceipt {
    pub bytes_staged: usize,
    pub sha256: [u8; 32],
    pub defined_symbols: usize,
    pub target_path: PathBuf,
}

/// End-to-end locked streaming RT-app OTA pipeline:
/// 1. Acquires `OtaUploadLock` (immediate `409 Conflict` if another upload is active).
/// 2. Streams upload chunks directly into `StreamingFileRtAppValidator` (zero 32 MiB RAM copy).
/// 3. Validates ELF header + symbol contract + Ed25519 signature hook.
/// 4. Atomically stages + activates via `AtomicFileStagingSink` and cleans up the upload temp file.
pub fn run_locked_rt_app_upload<'a, I>(
    lock: &OtaUploadLock,
    contract: RtAppContract,
    upload_tmp_path: PathBuf,
    chunks: I,
    envelope: Option<&Ed25519SignatureEnvelope>,
    verifier: &dyn SignatureVerifier,
    sink: &mut AtomicFileStagingSink,
) -> Result<OtaUploadReceipt, OtaUploadError>
where
    I: IntoIterator<Item = &'a [u8]>,
{
    let _guard = lock.try_acquire()?;
    let mut validator = StreamingFileRtAppValidator::create(contract, upload_tmp_path)
        .map_err(|e| OtaUploadError::Io(e.to_string()))?;
    for chunk in chunks {
        validator.push_chunk(chunk)?;
    }
    let staged = validator.finish()?;
    let verified = verify_signed_staged_rt_app(staged, envelope, verifier)?;
    let stage_res = sink
        .stage_validated_file(&verified)
        .map_err(ApplyError::Stage);
    let _ = fs::remove_file(verified.path());
    stage_res?;
    sink.activate().map_err(ApplyError::Activate)?;
    Ok(OtaUploadReceipt {
        bytes_staged: verified.bytes_len,
        sha256: verified.sha256,
        defined_symbols: verified.defined_symbols,
        target_path: sink.target_path().to_path_buf(),
    })
}

/// Accounting receipt from UBIFS pre-OTA space reclamation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct UbifsReclaimReceipt {
    pub stale_files_removed: usize,
    pub logs_truncated: usize,
    pub bytes_reclaimed: u64,
}

/// Purge stale `*.new` / `*.stage.tmp` OTA staging files from `stage_dir` and
/// truncate oversized log files (e.g., `ipc6.log`) exceeding `max_log_bytes`
/// in place to reclaim UBIFS erase blocks before staging a new image.
pub fn reclaim_ubifs_space(
    stage_dir: &Path,
    log_files: &[&Path],
    max_log_bytes: usize,
) -> std::io::Result<UbifsReclaimReceipt> {
    let mut receipt = UbifsReclaimReceipt::default();

    if stage_dir.is_dir() {
        for entry in fs::read_dir(stage_dir)? {
            let entry = entry?;
            let path = entry.path();
            if !path.is_file() {
                continue;
            }
            let name = entry.file_name();
            let name_str = name.to_string_lossy();
            if STALE_STAGE_SUFFIXES.iter().any(|s| name_str.ends_with(s)) {
                let len = entry.metadata()?.len();
                fs::remove_file(&path)?;
                receipt.stale_files_removed += 1;
                receipt.bytes_reclaimed = receipt.bytes_reclaimed.saturating_add(len);
            }
        }
    }

    for &log_path in log_files {
        let reclaimed = enforce_tmpfs_log_cap(log_path, max_log_bytes)?;
        if reclaimed > 0 {
            receipt.logs_truncated += 1;
            receipt.bytes_reclaimed = receipt.bytes_reclaimed.saturating_add(reclaimed);
        }
    }

    Ok(receipt)
}

/// Cap a log file (on UBIFS or `/tmp` tmpfs) to `max_bytes` in place, retaining
/// the newest `max_bytes / 2` tail bytes when the file exceeds `max_bytes`.
///
/// Uses `SeekFrom::End(-keep)` + a bounded 8 KiB streaming copy into a sibling
/// temp file + `sync_all()` + atomic `fs::rename()`, so peak RAM usage stays
/// O(1) (8 KiB) regardless of log size on 112 MiB K230D hardware.
/// Returns the number of bytes reclaimed (0 if missing or already within cap).
pub fn enforce_tmpfs_log_cap(log_path: &Path, max_bytes: usize) -> std::io::Result<u64> {
    if !log_path.is_file() {
        return Ok(0);
    }
    let meta = fs::metadata(log_path)?;
    let len = meta.len();
    if len <= max_bytes as u64 {
        return Ok(0);
    }
    let keep = ((max_bytes / 2) as u64).min(len);
    let tmp_path = {
        let mut s = log_path.as_os_str().to_os_string();
        s.push(".cap.tmp");
        PathBuf::from(s)
    };
    let copy_res = (|| -> std::io::Result<u64> {
        let mut dst = fs::File::create(&tmp_path)?;
        let mut copied = 0u64;
        if keep > 0 {
            let mut src = fs::File::open(log_path)?;
            if let Ok(neg_keep) = i64::try_from(keep) {
                src.seek(SeekFrom::End(-neg_keep))?;
            } else {
                src.seek(SeekFrom::Start(len.saturating_sub(keep)))?;
            }
            let mut buf = [0u8; 8192];
            while copied < keep {
                let ask = usize::try_from((keep - copied).min(buf.len() as u64)).unwrap_or(buf.len());
                let n = src.read(&mut buf[..ask])?;
                if n == 0 {
                    break;
                }
                dst.write_all(&buf[..n])?;
                copied = copied.saturating_add(n as u64);
            }
        }
        dst.sync_all()?;
        Ok(copied)
    })();
    let copied = match copy_res {
        Ok(c) => c,
        Err(e) => {
            let _ = fs::remove_file(&tmp_path);
            return Err(e);
        }
    };
    if let Err(e) = fs::rename(&tmp_path, log_path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }
    Ok(len.saturating_sub(copied))
}

/// Fail-closed UBIFS free-space check prior to staging an OTA payload.
pub fn check_ubifs_headroom(
    available_bytes: u64,
    image_bytes: u64,
    reserve_bytes: u64,
) -> Result<(), UpdateRefusal> {
    let required_bytes = image_bytes.saturating_add(reserve_bytes);
    if available_bytes < required_bytes {
        return Err(UpdateRefusal::InsufficientUbifsSpace {
            available_bytes,
            required_bytes,
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    // ── synthetic ELF builder (test-only; ELF64 LSB RISCV with one symtab) ──

    fn push_u16(v: &mut Vec<u8>, x: u16) {
        v.extend_from_slice(&x.to_le_bytes());
    }
    fn push_u32(v: &mut Vec<u8>, x: u32) {
        v.extend_from_slice(&x.to_le_bytes());
    }
    fn push_u64(v: &mut Vec<u8>, x: u64) {
        v.extend_from_slice(&x.to_le_bytes());
    }

    /// Minimal ELF64-LSB-RISCV: 64-byte header, then 3 section headers
    /// (NULL / SYMTAB / STRTAB), then the symtab + strtab payloads. The
    /// strtab carries `symbols` as DEFINED (st_shndx == 1) symbols.
    fn build_riscv_elf(symbols: &[&str]) -> Vec<u8> {
        // strtab payload (leading NUL so st_name == 0 is the null name).
        let mut strtab = vec![0u8];
        let mut name_offs = Vec::new();
        for s in symbols {
            name_offs.push(strtab.len() as u32);
            strtab.extend_from_slice(s.as_bytes());
            strtab.push(0);
        }
        // symtab payload: the null symbol + one defined symbol per name.
        let mut symtab = Vec::new();
        push_u32(&mut symtab, 0); // st_name
        symtab.extend_from_slice(&[0, 0]); // st_info, st_other
        push_u16(&mut symtab, SHN_UNDEF); // st_shndx (undefined)
        push_u64(&mut symtab, 0); // st_value
        push_u64(&mut symtab, 0); // st_size
        for &off in &name_offs {
            push_u32(&mut symtab, off);
            symtab.extend_from_slice(&[0x10, 0]); // st_info (GLOBAL|FUNC), st_other
            push_u16(&mut symtab, 1); // defined: section 1
            push_u64(&mut symtab, 0x2000_0000); // K230-RT-app-class address
            push_u64(&mut symtab, 8); // st_size
        }
        let symtab_off: u64 = 64 + 3 * 64;
        let strtab_off: u64 = symtab_off + symtab.len() as u64;

        let mut b = Vec::new();
        // e_ident
        b.extend_from_slice(&ELF_MAGIC);
        b.push(ELFCLASS64);
        b.push(ELFDATA2LSB);
        b.push(1); // EI_VERSION
        b.extend_from_slice(&[0; 9]);
        push_u16(&mut b, 2); // e_type = ET_EXEC
        push_u16(&mut b, EM_RISCV);
        push_u32(&mut b, 1); // e_version
        push_u64(&mut b, 0x2000_0000); // e_entry (RT-app link-base class)
        push_u64(&mut b, 0); // e_phoff
        push_u64(&mut b, 64); // e_shoff
        push_u32(&mut b, 0); // e_flags
        push_u16(&mut b, 64); // e_ehsize
        push_u16(&mut b, 0); // e_phentsize
        push_u16(&mut b, 0); // e_phnum
        push_u16(&mut b, 64); // e_shentsize
        push_u16(&mut b, 3); // e_shnum
        push_u16(&mut b, 0); // e_shstrndx
                             // shdr[0] NULL
        b.extend_from_slice(&[0u8; 64]);
        // shdr[1] SYMTAB (sh_link = 2 -> strtab, sh_entsize = 24)
        push_u32(&mut b, 1); // sh_name
        push_u32(&mut b, SHT_SYMTAB);
        push_u64(&mut b, 0); // sh_flags
        push_u64(&mut b, 0); // sh_addr
        push_u64(&mut b, symtab_off);
        push_u64(&mut b, symtab.len() as u64);
        push_u32(&mut b, 2); // sh_link
        push_u32(&mut b, 0); // sh_info
        push_u64(&mut b, 0); // sh_addralign
        push_u64(&mut b, 24); // sh_entsize
                              // shdr[2] STRTAB
        push_u32(&mut b, 1);
        push_u32(&mut b, 3); // SHT_STRTAB
        push_u64(&mut b, 0);
        push_u64(&mut b, 0);
        push_u64(&mut b, strtab_off);
        push_u64(&mut b, strtab.len() as u64);
        push_u32(&mut b, 0);
        push_u32(&mut b, 0);
        push_u64(&mut b, 0);
        push_u64(&mut b, 0);
        debug_assert_eq!(b.len(), 64 + 3 * 64);
        b.extend_from_slice(&symtab);
        b.extend_from_slice(&strtab);
        b
    }

    #[test]
    fn elf_with_the_full_contract_passes_and_applies() {
        let contract = RtAppContract {
            max_image_bytes: 1024 * 1024,
            required_symbols: &["nano3s_ipc_init", "nano3s_ipc_poll"],
        };
        let elf = build_riscv_elf(&["nano3s_ipc_init", "nano3s_ipc_poll", "other_sym"]);
        let v = validate_rt_app_elf(&elf, &contract).expect("valid");
        assert_eq!(v.defined_symbols, 3);
        // The typestate apply works on the validated image.
        let mut sink = MemorySink::new();
        let receipt = apply_validated(&v, &mut sink).expect("apply");
        assert_eq!(receipt.bytes_staged, elf.len());
        assert_eq!(sink.staged.as_deref(), Some(&elf[..]));
        assert_eq!(sink.activations, 1);
    }

    #[test]
    fn elf_missing_a_required_symbol_is_refused_before_apply() {
        // R2-06's core: the symbol contract is checked BEFORE any apply —
        // a missing symbol names itself in the refusal.
        let contract = RtAppContract {
            max_image_bytes: 1024 * 1024,
            required_symbols: &["nano3s_ipc_init", "nano3s_ipc_MISSING"],
        };
        let elf = build_riscv_elf(&["nano3s_ipc_init"]);
        let err = validate_rt_app_elf(&elf, &contract).expect_err("must refuse");
        match err {
            UpdateRefusal::MissingSymbols { missing } => {
                assert_eq!(missing, ["nano3s_ipc_MISSING"]);
            }
            other => panic!("expected MissingSymbols, got {other:?}"),
        }
    }

    #[test]
    fn an_undefined_import_does_not_satisfy_the_contract() {
        // A symbol present only as an UNDEFINED import (st_shndx == 0) is not
        // an export: requiring it must refuse (at runtime the host's import
        // would dangle — exactly the brick R2-06 guards).
        let mut elf = build_riscv_elf(&["nano3s_ipc_init"]);
        let symtab_off = 64 + 3 * 64;
        let sym1 = symtab_off + 24; // the first non-null symbol
        elf[sym1 + SYM_ST_SHNDX..sym1 + SYM_ST_SHNDX + 2].copy_from_slice(&SHN_UNDEF.to_le_bytes());
        let contract = RtAppContract {
            max_image_bytes: 1024 * 1024,
            required_symbols: &["nano3s_ipc_init"],
        };
        assert!(matches!(
            validate_rt_app_elf(&elf, &contract),
            Err(UpdateRefusal::MissingSymbols { missing }) if missing == ["nano3s_ipc_init"]
        ));
        // Sanity: the untouched build (defined) passes the same contract.
        assert!(validate_rt_app_elf(&build_riscv_elf(&["nano3s_ipc_init"]), &contract).is_ok());
    }

    #[test]
    fn elf_shape_refusals_are_each_typed() {
        let good = build_riscv_elf(&[]);
        // oversize
        let tiny_max = RtAppContract {
            max_image_bytes: 8,
            required_symbols: &[],
        };
        assert!(matches!(
            validate_rt_app_elf(&good, &tiny_max),
            Err(UpdateRefusal::TooLarge { .. })
        ));
        // truncated
        assert!(matches!(
            validate_rt_app_elf(&good[..32], &RtAppContract::OUR_BLANK_RT_ARCHITECTURE),
            Err(UpdateRefusal::Truncated { .. })
        ));
        // not an ELF
        let mut not_elf = good.clone();
        not_elf[0] = 0x00;
        assert!(matches!(
            validate_rt_app_elf(&not_elf, &RtAppContract::OUR_BLANK_RT_ARCHITECTURE),
            Err(UpdateRefusal::NotAnElf)
        ));
        // wrong class
        let mut c32 = good.clone();
        c32[EI_CLASS] = 1; // ELFCLASS32
        assert!(matches!(
            validate_rt_app_elf(&c32, &RtAppContract::OUR_BLANK_RT_ARCHITECTURE),
            Err(UpdateRefusal::UnsupportedClass { class: 1 })
        ));
        // big-endian
        let mut be = good.clone();
        be[EI_DATA] = 2; // ELFDATA2MSB
        assert!(matches!(
            validate_rt_app_elf(&be, &RtAppContract::OUR_BLANK_RT_ARCHITECTURE),
            Err(UpdateRefusal::UnsupportedEndian { data: 2 })
        ));
        // wrong machine (e.g. x86-64)
        let mut x86 = good.clone();
        x86[18] = 0x3E;
        x86[19] = 0x00;
        assert!(matches!(
            validate_rt_app_elf(&x86, &RtAppContract::OUR_BLANK_RT_ARCHITECTURE),
            Err(UpdateRefusal::UnsupportedMachine { machine: 0x3E })
        ));
        // extended shnum refused
        let mut ext = good.clone();
        ext[EHZ_E_SHNUM] = 0xFF;
        ext[EHZ_E_SHNUM + 1] = 0xFF;
        assert!(matches!(
            validate_rt_app_elf(&ext, &RtAppContract::OUR_BLANK_RT_ARCHITECTURE),
            Err(UpdateRefusal::UnsupportedElf { .. })
        ));
    }

    #[test]
    fn a_sectionless_elf_admits_only_an_empty_contract() {
        // Header-only ELF (e_shoff = 0): structurally legal, carries no
        // symbols — an empty contract admits it, any requirement refuses.
        let mut sectionless = build_riscv_elf(&[]);
        sectionless.truncate(EHSZ);
        sectionless[EHZ_E_SHOFF..EHZ_E_SHOFF + 8].fill(0);
        sectionless[EHZ_E_SHNUM..EHZ_E_SHNUM + 2].fill(0);
        assert!(
            validate_rt_app_elf(&sectionless, &RtAppContract::OUR_BLANK_RT_ARCHITECTURE).is_ok()
        );
        let demanding = RtAppContract {
            max_image_bytes: 1024 * 1024,
            required_symbols: &["nano3s_ipc_init"],
        };
        assert!(matches!(
            validate_rt_app_elf(&sectionless, &demanding),
            Err(UpdateRefusal::MissingSymbols { .. })
        ));
    }

    // ── kdimg ──────────────────────────────────────────────────────────────

    /// Build a minimal but LAW-ABIDING kdimg (v1) with one partition whose
    /// content SHA-256 is computed over real bytes.
    fn build_kdimg(version: u32, content: &[u8], part_name: &str) -> Vec<u8> {
        use sha2::{Digest, Sha256};
        let content_off = KDIMG_HEADER_SIZE + KDIMG_PART_ENTRY_SIZE;
        let mut full = vec![0u8; KDIMG_HEADER_SIZE];
        full.extend_from_slice(&[0u8; KDIMG_PART_ENTRY_SIZE]);
        full.extend_from_slice(content);
        // header fields
        full[0..4].copy_from_slice(&KDIMG_HEADER_MAGIC.to_le_bytes());
        full[8..12].copy_from_slice(&0u32.to_le_bytes()); // flag
        full[12..16].copy_from_slice(&version.to_le_bytes());
        full[16..20].copy_from_slice(&1u32.to_le_bytes()); // one partition
        full[24..30].copy_from_slice(b"v1.1.0");
        full[56..60].copy_from_slice(b"K230");
        full[88..98].copy_from_slice(b"K230_nano3");
        // partition entry
        let e = KDIMG_HEADER_SIZE;
        full[e..e + 4].copy_from_slice(&KDIMG_PART_MAGIC.to_le_bytes());
        full[e + 0x04..e + 0x08].copy_from_slice(&0u32.to_le_bytes()); // nand offset
        full[e + 0x08..e + 0x0C].copy_from_slice(&(content.len() as u32).to_le_bytes()); // part size
        let (co_field, cs_field, sha_field, name_field) = if version >= 2 {
            (0x20usize, 0x24usize, 0x28usize, 0x48usize)
        } else {
            (0x18, 0x1C, 0x20, 0x40)
        };
        full[e + co_field..e + co_field + 4].copy_from_slice(&(content_off as u32).to_le_bytes());
        full[e + cs_field..e + cs_field + 4].copy_from_slice(&(content.len() as u32).to_le_bytes());
        let sha = Sha256::digest(content);
        full[e + sha_field..e + sha_field + 32].copy_from_slice(&sha);
        let name_bytes = part_name.as_bytes();
        full[e + name_field as usize..e + name_field as usize + name_bytes.len()]
            .copy_from_slice(name_bytes);
        // CRCs last (header CRC with its own field zeroed)
        let tbl_crc = crc32_range(
            &full,
            KDIMG_HEADER_SIZE,
            KDIMG_HEADER_SIZE + KDIMG_PART_ENTRY_SIZE,
        );
        full[20..24].copy_from_slice(&tbl_crc.to_le_bytes());
        let mut hdr = full[..KDIMG_HEADER_SIZE].to_vec();
        hdr[4..8].fill(0);
        let hdr_crc = crc32_ieee(&hdr);
        full[4..8].copy_from_slice(&hdr_crc.to_le_bytes());
        full
    }

    #[test]
    fn a_law_abiding_kdimg_validates_and_applies() {
        let kd = build_kdimg(1, b"hello partition", "rootfs_ubi");
        let v = validate_kdimg(&kd).expect("valid");
        assert_eq!(v.version, 1);
        assert_eq!(v.image_info, "v1.1.0");
        assert_eq!(v.chip_info, "K230");
        assert_eq!(v.board_info, "K230_nano3");
        assert_eq!(v.partitions.len(), 1);
        assert_eq!(v.partitions[0].name, "rootfs_ubi");
        let mut sink = MemorySink::new();
        let receipt = apply_validated(&v, &mut sink).expect("apply");
        assert_eq!(receipt.bytes_staged, kd.len());
        // V2 layout validates too (the other observed table format).
        let kd2 = build_kdimg(2, b"v2 partition", "linux");
        assert_eq!(validate_kdimg(&kd2).expect("v2 valid").version, 2);
    }

    #[test]
    fn kdimg_refusals_are_each_typed() {
        let kd = build_kdimg(1, b"content-bytes", "app");
        // bad header magic
        let mut bad = kd.clone();
        bad[0] ^= 0xFF;
        assert!(matches!(
            validate_kdimg(&bad),
            Err(UpdateRefusal::BadKdimgMagic { .. })
        ));
        // header CRC mismatch
        let mut bad = kd.clone();
        bad[100] ^= 0x01; // inside header, breaks header CRC
        assert!(matches!(
            validate_kdimg(&bad),
            Err(UpdateRefusal::BadKdimgHeaderCrc { .. })
        ));
        // unknown version (3 = future format — refuse-on-unknown)
        let mut v3 = kd.clone();
        v3[12..16].copy_from_slice(&3u32.to_le_bytes());
        // (CRCs now stale — UnknownKdimgVersion must fire BEFORE the CRC
        // checks? No: order is magic -> version -> CRC. Verify order below.)
        assert!(matches!(
            validate_kdimg(&v3),
            Err(UpdateRefusal::UnknownKdimgVersion { version: 3 })
        ));
        // table CRC mismatch
        let mut bad = kd.clone();
        bad[KDIMG_HEADER_SIZE + 40] ^= 0x01; // inside the entry, outside sha/name use? breaks table CRC
        assert!(matches!(
            validate_kdimg(&bad),
            Err(UpdateRefusal::BadKdimgTableCrc { .. })
        ));
        // bad partition-entry magic (re-CRC the tables so only the entry
        // magic is wrong)
        let mut bad = kd.clone();
        bad[KDIMG_HEADER_SIZE] ^= 0x55;
        let tbl = crc32_range(
            &bad,
            KDIMG_HEADER_SIZE,
            KDIMG_HEADER_SIZE + KDIMG_PART_ENTRY_SIZE,
        );
        bad[20..24].copy_from_slice(&tbl.to_le_bytes());
        let mut hdr = bad[..KDIMG_HEADER_SIZE].to_vec();
        hdr[4..8].fill(0);
        let hc = crc32_ieee(&hdr);
        bad[4..8].copy_from_slice(&hc.to_le_bytes());
        assert!(matches!(
            validate_kdimg(&bad),
            Err(UpdateRefusal::BadKdimgPartMagic { index: 0, .. })
        ));
        // content SHA mismatch: re-CRC tables after corrupting content
        let mut bad = kd.clone();
        let last = bad.len() - 1;
        bad[last] ^= 0x01;
        assert!(matches!(
            validate_kdimg(&bad),
            Err(UpdateRefusal::KdimgPartitionShaMismatch { .. })
        ));
        // truncated
        assert!(matches!(
            validate_kdimg(&kd[..100]),
            Err(UpdateRefusal::Truncated { .. })
        ));
    }

    // ── CRC-32 law ─────────────────────────────────────────────────────────

    #[test]
    fn crc32_ieee_matches_the_zlib_check_value() {
        // The canonical IEEE 802.3 check value (zlib.crc32(b"123456789") =
        // 0xCBF43926) — pins the law the kdimg parser shares.
        assert_eq!(crc32_ieee(b"123456789"), 0xCBF4_3926);
        assert_eq!(crc32_ieee(b""), 0);
    }

    #[test]
    fn ota_upload_lock_rejects_concurrent_upload_with_409_and_releases_on_drop() {
        let lock = OtaUploadLock::new();
        assert!(!lock.is_locked());
        {
            let _guard = lock.try_acquire().expect("first acquire succeeds");
            assert!(lock.is_locked());
            let err = lock.try_acquire().expect_err("second must 409");
            assert_eq!(err, OtaLockError::Conflict409);
            assert_eq!(err.http_status(), 409);
        }
        assert!(!lock.is_locked());
        assert!(lock.try_acquire().is_ok(), "re-acquire after drop succeeds");
    }

    #[test]
    fn streaming_validator_handles_arbitrary_chunk_boundaries_and_fails_fast() {
        let contract = RtAppContract {
            max_image_bytes: 64 * 1024,
            required_symbols: &["nano3s_ipc_init", "nano3s_ipc_poll"],
        };
        let elf = build_riscv_elf(&["nano3s_ipc_init", "nano3s_ipc_poll"]);

        // Feed across tiny odd chunk sizes (splitting magic, header, and symbol names).
        for chunk_sz in [1usize, 3, 7, 19, 64] {
            let mut v = StreamingRtAppValidator::new(contract);
            for chunk in elf.chunks(chunk_sz) {
                v.push_chunk(chunk).expect("valid chunk");
            }
            assert_eq!(v.bytes_received(), elf.len());
            let validated = v.finish().expect("streaming validate succeeds");
            assert_eq!(validated.bytes(), &elf[..]);
            assert_eq!(validated.defined_symbols, 2);
        }

        // Fail fast on bad magic as soon as 4 bytes arrive (2 + 2 split).
        let mut bad_magic = StreamingRtAppValidator::new(contract);
        bad_magic.push_chunk(&[0x00, b'E']).unwrap();
        assert!(matches!(
            bad_magic.push_chunk(&[b'L', b'F']),
            Err(UpdateRefusal::NotAnElf)
        ));

        // Fail fast on wrong machine as soon as 64-byte header completes.
        let mut wrong_arch = elf.clone();
        wrong_arch[18] = 0x3E; // x86-64
        wrong_arch[19] = 0x00;
        let mut v_arch = StreamingRtAppValidator::new(contract);
        assert!(matches!(
            v_arch.push_chunk(&wrong_arch[..EHSZ]),
            Err(UpdateRefusal::UnsupportedMachine { machine: 0x3E })
        ));

        // Fail fast on oversize BEFORE buffering.
        let tiny = RtAppContract {
            max_image_bytes: 32,
            required_symbols: &[],
        };
        let mut v_big = StreamingRtAppValidator::new(tiny);
        assert!(matches!(
            v_big.push_chunk(&elf),
            Err(UpdateRefusal::TooLarge { .. })
        ));
        assert_eq!(v_big.bytes_received(), 0);
    }

    #[test]
    fn ubifs_space_reclaim_and_tmpfs_log_cap_enforce_flash_hygiene() {
        let dir = std::env::temp_dir().join(format!(
            "dcent-a3197s-ubifs-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let stale_new = dir.join("app.bin.new");
        let stale_tmp = dir.join("rootfs.stage.tmp");
        let keep_file = dir.join("active.bin");
        let big_log = dir.join("ipc6.log");
        fs::write(&stale_new, vec![0xAAu8; 4096]).unwrap();
        fs::write(&stale_tmp, vec![0xBBu8; 2048]).unwrap();
        fs::write(&keep_file, b"keep-me").unwrap();
        fs::write(&big_log, vec![b'L'; 1024]).unwrap();

        let receipt = reclaim_ubifs_space(&dir, &[big_log.as_path()], 512).unwrap();
        assert_eq!(receipt.stale_files_removed, 2);
        assert_eq!(receipt.logs_truncated, 1);
        assert_eq!(receipt.bytes_reclaimed, 4096 + 2048 + 768);
        assert!(!stale_new.exists());
        assert!(!stale_tmp.exists());
        assert!(keep_file.exists());
        assert_eq!(fs::metadata(&big_log).unwrap().len(), 256);

        // Headroom check fails closed when UBIFS free space is tight.
        assert!(check_ubifs_headroom(10 * 1024, 8 * 1024, 2 * 1024).is_ok());
        assert!(matches!(
            check_ubifs_headroom(9 * 1024, 8 * 1024, 2 * 1024),
            Err(UpdateRefusal::InsufficientUbifsSpace {
                available_bytes: 9216,
                required_bytes: 10240
            })
        ));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn enforce_tmpfs_log_cap_preserves_exact_tail_via_seek_without_full_read() {
        let dir = std::env::temp_dir().join(format!(
            "dcent-a3197s-logcap-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let log_path = dir.join("ipc6.log");
        let mut payload = vec![b'A'; 10_000];
        payload.extend_from_slice(&vec![b'Z'; 512]);
        fs::write(&log_path, &payload).unwrap();

        let reclaimed = enforce_tmpfs_log_cap(&log_path, 1024).unwrap();
        assert_eq!(reclaimed, 10_000);
        let after = fs::read(&log_path).unwrap();
        assert_eq!(after.len(), 512);
        assert!(after.iter().all(|&b| b == b'Z'));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn streaming_file_validator_signature_hook_atomic_sink_and_409_lock_pipeline() {
        struct AcceptingTestVerifier {
            expected_key_id: &'static str,
        }
        impl SignatureVerifier for AcceptingTestVerifier {
            fn verify_ed25519(
                &self,
                payload_sha256: &[u8; 32],
                envelope: &Ed25519SignatureEnvelope,
            ) -> Result<(), String> {
                if envelope.key_id != self.expected_key_id {
                    return Err("wrong key_id".into());
                }
                if &envelope.signature[..32] != payload_sha256 {
                    return Err("signature digest mismatch".into());
                }
                Ok(())
            }
        }

        let dir = std::env::temp_dir().join(format!(
            "dcent-a3197s-ota-pipeline-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let contract = RtAppContract {
            max_image_bytes: 64 * 1024,
            required_symbols: &["nano3s_ipc_init", "nano3s_ipc_poll"],
        };
        let elf = build_riscv_elf(&["nano3s_ipc_init", "nano3s_ipc_poll"]);
        let digest: [u8; 32] = Sha256::digest(&elf).into();
        let mut sig = [0u8; ED25519_SIGNATURE_LEN];
        sig[..32].copy_from_slice(&digest);
        let envelope = Ed25519SignatureEnvelope {
            key_id: "dcent-release-test-key".into(),
            public_key: [0x11; ED25519_PUBLIC_KEY_LEN],
            signature: sig,
        };

        // Raw MTD device path is refused by AtomicFileStagingSink.
        assert!(AtomicFileStagingSink::new(PathBuf::from("/dev/mtd5")).is_err());

        let target = dir.join("rtos_core.elf");
        let upload_tmp = dir.join("upload.stage.tmp");
        let lock = OtaUploadLock::new();
        let mut sink = AtomicFileStagingSink::new(target.clone()).unwrap();

        // 1. Default FailClosedSignatureVerifier refuses upload (403).
        let err = run_locked_rt_app_upload(
            &lock,
            contract,
            upload_tmp.clone(),
            elf.chunks(17),
            Some(&envelope),
            &FailClosedSignatureVerifier,
            &mut sink,
        )
        .expect_err("default verifier must fail closed");
        assert_eq!(err.http_status(), 403);
        assert!(!target.exists());
        assert!(!upload_tmp.exists(), "temp upload cleaned up on refusal");

        // 2. Concurrent lock held -> immediate 409 Conflict.
        {
            let _held = lock.try_acquire().unwrap();
            let err409 = run_locked_rt_app_upload(
                &lock,
                contract,
                upload_tmp.clone(),
                elf.chunks(17),
                Some(&envelope),
                &AcceptingTestVerifier {
                    expected_key_id: "dcent-release-test-key",
                },
                &mut sink,
            )
            .expect_err("must 409 while locked");
            assert_eq!(err409.http_status(), 409);
        }

        // 3. Valid streaming upload + valid signature -> atomic activate on disk.
        let receipt = run_locked_rt_app_upload(
            &lock,
            contract,
            upload_tmp.clone(),
            elf.chunks(13),
            Some(&envelope),
            &AcceptingTestVerifier {
                expected_key_id: "dcent-release-test-key",
            },
            &mut sink,
        )
        .expect("locked streaming upload succeeds");
        assert_eq!(receipt.bytes_staged, elf.len());
        assert_eq!(receipt.sha256, digest);
        assert_eq!(receipt.defined_symbols, 2);
        assert_eq!(sink.activations, 1);
        assert_eq!(fs::read(&target).unwrap(), elf);
        assert!(!upload_tmp.exists());

        let _ = fs::remove_dir_all(&dir);
    }
}

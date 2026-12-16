//! DATUM crypto layer: `crypto_box` (X25519 + XSalsa20-Poly1305), sealed
//! boxes, detached Ed25519, and the DATUM session-nonce schedule.
//!
//! Pure-Rust, libsodium-compatible primitives only — no C, no libsodium
//! bindings, keeping the zig-cc cross-compile matrix clean (Z4 §2.6):
//!
//! - `crypto_box` = RustCrypto `crypto_box` 0.9 `SalsaBox` (X25519 +
//!   XSalsa20-Poly1305, wire-compatible with libsodium `crypto_box_easy` /
//!   `crypto_box_beforenm` / `crypto_box_seal`),
//! - `ed25519-dalek` 2.2 (already in the workspace lock via
//!   dcent-fleet-controller), RFC 8032 deterministic signatures,
//!   wire-compatible with libsodium `crypto_sign_detached`.
//!
//! # DATUM usage (datum_protocol.c citations per item)
//!
//! - Each side holds a static and a per-session Ed25519 (signing) + X25519
//!   (encryption) keypair (`DATUM_ENC_KEYS`, datum_protocol.h:72-82;
//!   `datum_encrypt_generate_keys`, datum_protocol.c:2110-2124).
//! - The hello is sealed to the pool's static X25519 key
//!   (`crypto_box_seal`, datum_protocol.c:1118) and detached-signed with the
//!   client's static Ed25519 key (datum_protocol.c:1114).
//! - Post-handshake cmd-5 traffic uses a precomputed shared channel
//!   (`crypto_box_beforenm` at datum_protocol.c:207, then
//!   `crypto_box_easy_afternm`/`open_easy_afternm` at datum_protocol.c:264
//!   and 1193) with per-direction incrementing 24-byte nonces
//!   (datum_protocol.c:1170-1183).

use crypto_box::aead::rand_core::CryptoRngCore;
use crypto_box::aead::Aead;
use crypto_box::{PublicKey as BoxPublicKey, SalsaBox, SecretKey as BoxSecretKey};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};

use super::frame::{header_xor_feedback, BOX_MACBYTES, BOX_NONCEBYTES, BOX_SEALBYTES, SIGN_BYTES};

/// Crypto-layer failures. All are opaque by policy (no oracle detail on
/// open failures beyond "failed").
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum CryptoError {
    /// `crypto_box_seal_open` failed (wrong key or corrupted ciphertext).
    #[error("sealed-box open failed")]
    SealedOpenFailed,
    /// `crypto_box_open_easy_afternm` failed (wrong key/nonce/corrupted).
    #[error("channel open failed")]
    ChannelOpenFailed,
    /// Ciphertext shorter than the MAC (or seal overhead) — malformed.
    #[error("ciphertext too short ({0} bytes)")]
    CiphertextTooShort(usize),
    /// A public key byte-slice was not 32 bytes.
    #[error("bad public key length {0}")]
    BadPublicKeyLength(usize),
    /// `crypto_box_easy_afternm` failed (buffer arithmetic — never expected
    /// with a Vec buffer; surfaced rather than silently emitting empty
    /// ciphertext).
    #[error("channel encrypt failed")]
    ChannelEncryptFailed,
}

/// Ed25519 + X25519 keypair — the DATUM `DATUM_ENC_KEYS` shape
/// (datum_protocol.h:72-82).
///
/// Secrets are held in the underlying crate types; `crypto_box::SecretKey`
/// zeroizes on drop. The Ed25519 `SigningKey` follows the workspace
/// posture (ed25519-dalek without the `zeroize` feature — same as
/// dcent-fleet-controller).
#[derive(Clone)]
pub struct EncKeyPair {
    signing: SigningKey,
    box_secret: BoxSecretKey,
}

/// The public halves of an [`EncKeyPair`] — exactly what travels on the
/// wire in the hello (datum_protocol.c:1076-1079).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EncPublicKeys {
    /// Ed25519 verifying key (32 bytes).
    pub sign_pk: [u8; 32],
    /// X25519 public key (32 bytes).
    pub box_pk: [u8; 32],
}

impl EncKeyPair {
    /// Generate a fresh keypair from a CSPRNG
    /// (`datum_encrypt_generate_keys`, datum_protocol.c:2110-2124).
    pub fn generate(rng: &mut impl CryptoRngCore) -> Self {
        let mut sign_seed = [0u8; 32];
        let mut box_seed = [0u8; 32];
        rng.fill_bytes(&mut sign_seed);
        rng.fill_bytes(&mut box_seed);
        Self::from_seeds(sign_seed, box_seed)
    }

    /// Deterministic keypair from seeds (libsodium semantics: the Ed25519
    /// "secret key" IS the 32-byte seed). For tests and the D2 mock
    /// double's deterministic keys.
    #[must_use]
    pub fn from_seeds(sign_seed: [u8; 32], box_seed: [u8; 32]) -> Self {
        Self {
            signing: SigningKey::from_bytes(&sign_seed),
            box_secret: BoxSecretKey::from(box_seed),
        }
    }

    /// Public halves.
    #[must_use]
    pub fn public_keys(&self) -> EncPublicKeys {
        EncPublicKeys {
            sign_pk: self.signing.verifying_key().to_bytes(),
            box_pk: self.box_secret.public_key().to_bytes(),
        }
    }

    /// The Ed25519 signing key (secret material — do not log).
    #[must_use]
    pub fn signing_key(&self) -> &SigningKey {
        &self.signing
    }

    /// The X25519 secret key (secret material — do not log).
    #[must_use]
    pub fn box_secret_key(&self) -> &BoxSecretKey {
        &self.box_secret
    }
}

impl core::fmt::Debug for EncKeyPair {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // Never print secret material.
        f.debug_struct("EncKeyPair").finish_non_exhaustive()
    }
}

/// Precompute the shared channel with a remote X25519 public key —
/// libsodium `crypto_box_beforenm` (datum_protocol.c:203-210). The returned
/// `SalsaBox` is the moral equivalent of libsodium's `beforenm` state and
/// is used for every channel encrypt/decrypt of the session.
#[must_use]
pub fn precompute_shared_channel(
    remote_box_pk: &[u8; 32],
    local_box_sk: &BoxSecretKey,
) -> SalsaBox {
    SalsaBox::new(&BoxPublicKey::from(*remote_box_pk), local_box_sk)
}

/// Convert a fixed 24-byte nonce into the AEAD nonce type (length is
/// static, so `from_slice` cannot fail).
fn gnonce(n: &[u8; BOX_NONCEBYTES]) -> &crypto_box::Nonce {
    crypto_box::Nonce::from_slice(n)
}

/// Channel-encrypt with the precomputed shared key — libsodium
/// `crypto_box_easy_afternm` (datum_protocol.c:264). Output is plaintext +
/// 16-byte Poly1305 MAC; the nonce is consumed per call by the caller's
/// session schedule.
pub fn channel_encrypt(
    channel: &SalsaBox,
    plaintext: &[u8],
    nonce: &[u8; BOX_NONCEBYTES],
) -> Result<Vec<u8>, CryptoError> {
    channel
        .encrypt(gnonce(nonce), plaintext)
        .map_err(|_| CryptoError::ChannelEncryptFailed)
}

/// Channel-decrypt — libsodium `crypto_box_open_easy_afternm`
/// (datum_protocol.c:1193). Rejects ciphertexts shorter than the MAC
/// (datum_protocol.c:1186 checks `cmd_len < crypto_box_MACBYTES`).
pub fn channel_decrypt(
    channel: &SalsaBox,
    ciphertext: &[u8],
    nonce: &[u8; BOX_NONCEBYTES],
) -> Result<Vec<u8>, CryptoError> {
    if ciphertext.len() < BOX_MACBYTES {
        return Err(CryptoError::CiphertextTooShort(ciphertext.len()));
    }
    channel
        .decrypt(gnonce(nonce), ciphertext)
        .map_err(|_| CryptoError::ChannelOpenFailed)
}

/// Seal a message to a remote X25519 public key — libsodium
/// `crypto_box_seal` (datum_protocol.c:1118). Output = ephemeral pubkey
/// (32) + ciphertext+MAC; 48 bytes of overhead.
pub fn sealed_box_to(
    rng: &mut impl CryptoRngCore,
    remote_box_pk: &[u8; 32],
    plaintext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    BoxPublicKey::from(*remote_box_pk)
        .seal(rng, plaintext)
        .map_err(|_| CryptoError::SealedOpenFailed)
}

/// Open a sealed box with the local X25519 secret key — libsodium
/// `crypto_box_seal_open` (datum_protocol.c:1161). Rejects ciphertexts
/// that cannot even hold the seal overhead.
pub fn sealed_box_open(
    local_box_sk: &BoxSecretKey,
    ciphertext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    if ciphertext.len() <= BOX_SEALBYTES {
        return Err(CryptoError::CiphertextTooShort(ciphertext.len()));
    }
    local_box_sk
        .unseal(ciphertext)
        .map_err(|_| CryptoError::SealedOpenFailed)
}

/// Detached Ed25519 signature — libsodium `crypto_sign_detached`
/// (datum_protocol.c:1114). Signs the message exactly as sent on the wire.
#[must_use]
pub fn sign_detached(signing: &SigningKey, message: &[u8]) -> [u8; SIGN_BYTES] {
    signing.sign(message).to_bytes()
}

/// Verify a detached Ed25519 signature — libsodium
/// `crypto_sign_verify_detached` (datum_protocol.c:1310-1313). `false` on
/// any mismatch (wrong key, tampered message, tampered signature).
#[must_use]
pub fn verify_detached(
    verifying_pk: &[u8; 32],
    message: &[u8],
    signature: &[u8; SIGN_BYTES],
) -> bool {
    match VerifyingKey::from_bytes(verifying_pk) {
        Ok(vk) => vk
            .verify(message, &Signature::from_bytes(signature))
            .is_ok(),
        Err(_) => false,
    }
}

/// The DATUM session nonce: 24 little-endian u32 words, incremented with
/// end-around carry (`datum_increment_session_nonce`,
/// datum_protocol.c:1170-1183 — upstream's own FIXME calls the mixed
/// endianness "mixed-endian"; we reproduce it byte-exactly).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct SessionNonce([u8; BOX_NONCEBYTES]);

impl SessionNonce {
    /// From raw bytes.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; BOX_NONCEBYTES]) -> Self {
        Self(bytes)
    }

    /// Raw bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; BOX_NONCEBYTES] {
        &self.0
    }

    /// Increment in place (datum_protocol.c:1170-1183): add 1 to word 0;
    /// on overflow carry into word 1, and so on to word 5; overflow out of
    /// the last word wraps silently to zero.
    pub fn increment(&mut self) {
        for i in 0..BOX_NONCEBYTES / 4 {
            let word = u32::from_le_bytes(self.0[i * 4..i * 4 + 4].try_into().expect("4 bytes"));
            let (next, carried) = word.overflowing_add(1);
            self.0[i * 4..i * 4 + 4].copy_from_slice(&next.to_le_bytes());
            if !carried {
                return;
            }
        }
    }
}

impl core::fmt::Debug for SessionNonce {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // Nonces are not secret, but keep output stable and hexy.
        write!(f, "SessionNonce(")?;
        for b in self.0 {
            write!(f, "{b:02x}")?;
        }
        write!(f, ")")
    }
}

/// Derive both session nonce schedules from the hello's random 4-byte
/// initial header key and the session Ed25519 public key
/// (datum_protocol.c:1136-1145, transliterated exactly — note the double
/// `- 42`, the unaligned 4-byte read at offset 7 of the session signing
/// key, and the `~` between iterations; all three quirks are load-bearing
/// for wire compatibility with the reference client).
///
/// Returns `(sender, receiver)`.
#[must_use]
pub fn derive_session_nonces(
    initial_header_key: [u8; 4],
    session_sign_pk: &[u8; 32],
) -> (SessionNonce, SessionNonce) {
    let mut receiver = [0u8; BOX_NONCEBYTES];
    let mut sender = [0u8; BOX_NONCEBYTES];

    let pk_word = u32::from_le_bytes(session_sign_pk[7..11].try_into().expect("4 of 32 bytes"));
    let mut nk = u32::from_le_bytes(initial_header_key);
    nk = nk.wrapping_sub(42);
    nk ^= pk_word;

    let mut j = 0;
    while j < BOX_NONCEBYTES {
        let word = header_xor_feedback(nk.wrapping_sub(42));
        receiver[j..j + 4].copy_from_slice(&word.to_le_bytes());
        let send_word = word ^ 0x5757_5757;
        sender[j..j + 4].copy_from_slice(&send_word.to_le_bytes());
        nk = word;
        nk = !nk;
        j += 4;
    }

    (
        SessionNonce::from_bytes(sender),
        SessionNonce::from_bytes(receiver),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crypto_box::aead::OsRng;

    // ------------------------------------------------------------------
    // libsodium interop vectors. Source: the crypto_box crate's own test
    // suite (tests/lib.rs), itself adapted from PHP Sodium Compat — i.e.
    // independent libsodium-ecosystem implementations agree on these
    // bytes. DATUM's reference client calls the underlying libsodium
    // functions, so these pin our wrappers to the same behavior.

    /// PHP Sodium Compat / crypto_box crate test keys (XSalsa20-Poly1305).
    const ALICE_SECRET_KEY: [u8; 32] = [
        0x68, 0xf2, 0x08, 0x41, 0x2d, 0x8d, 0xd5, 0xdb, 0x9d, 0x0c, 0x6d, 0x18, 0x51, 0x2e, 0x86,
        0xf0, 0xec, 0x75, 0x66, 0x5a, 0xb8, 0x41, 0x37, 0x2d, 0x57, 0xb0, 0x42, 0xb2, 0x7e, 0xf8,
        0x9d, 0x4c,
    ];
    const BOB_PUBLIC_KEY: [u8; 32] = [
        0xe8, 0x98, 0x0c, 0x86, 0xe0, 0x32, 0xf1, 0xeb, 0x29, 0x75, 0x05, 0x2e, 0x8d, 0x65, 0xbd,
        0xdd, 0x15, 0xc3, 0xb5, 0x96, 0x41, 0x17, 0x4e, 0xc9, 0x67, 0x8a, 0x53, 0x78, 0x9d, 0x92,
        0xc7, 0x54,
    ];
    const SODIUM_NONCE: [u8; 24] = [
        0x69, 0x69, 0x6e, 0xe9, 0x55, 0xb6, 0x2b, 0x73, 0xcd, 0x62, 0xbd, 0xa8, 0x75, 0xfc, 0x73,
        0xd6, 0x82, 0x19, 0xe0, 0x03, 0x6b, 0x7a, 0x0b, 0x37,
    ];

    #[rustfmt::skip]
    const SODIUM_PLAINTEXT: &[u8] = &[
        0xbe, 0x07, 0x5f, 0xc5, 0x3c, 0x81, 0xf2, 0xd5, 0xcf, 0x14, 0x13, 0x16, 0xeb, 0xeb, 0x0c, 0x7b,
        0x52, 0x28, 0xc5, 0x2a, 0x4c, 0x62, 0xcb, 0xd4, 0x4b, 0x66, 0x84, 0x9b, 0x64, 0x24, 0x4f, 0xfc,
        0xe5, 0xec, 0xba, 0xaf, 0x33, 0xbd, 0x75, 0x1a, 0x1a, 0xc7, 0x28, 0xd4, 0x5e, 0x6c, 0x61, 0x29,
        0x6c, 0xdc, 0x3c, 0x01, 0x23, 0x35, 0x61, 0xf4, 0x1d, 0xb6, 0x6c, 0xce, 0x31, 0x4a, 0xdb, 0x31,
        0x0e, 0x3b, 0xe8, 0x25, 0x0c, 0x46, 0xf0, 0x6d, 0xce, 0xea, 0x3a, 0x7f, 0xa1, 0x34, 0x80, 0x57,
        0xe2, 0xf6, 0x55, 0x6a, 0xd6, 0xb1, 0x31, 0x8a, 0x02, 0x4a, 0x83, 0x8f, 0x21, 0xaf, 0x1f, 0xde,
        0x04, 0x89, 0x77, 0xeb, 0x48, 0xf5, 0x9f, 0xfd, 0x49, 0x24, 0xca, 0x1c, 0x60, 0x90, 0x2e, 0x52,
        0xf0, 0xa0, 0x89, 0xbc, 0x76, 0x89, 0x70, 0x40, 0xe0, 0x82, 0xf9, 0x37, 0x76, 0x38, 0x48, 0x64,
        0x5e, 0x07, 0x05,
    ];

    #[rustfmt::skip]
    const SODIUM_SALSA20_CIPHERTEXT: &[u8] = &[
        0xc0, 0x3f, 0x27, 0xd1, 0x88, 0xef, 0x65, 0x0c, 0xd1, 0x29, 0x36, 0x91, 0x31, 0x37, 0xbb, 0x17,
        0xed, 0x4c, 0x98, 0xc2, 0x64, 0x89, 0x39, 0xe2, 0xe1, 0xd2, 0xe8, 0x55, 0x47, 0x0a, 0x7b, 0x8c,
        0x63, 0x2c, 0xab, 0xfd, 0x5a, 0xb3, 0xb3, 0xc2, 0xd3, 0x13, 0xdc, 0x8c, 0x9e, 0xcf, 0x5d, 0xa1,
        0x73, 0xe1, 0xf9, 0xc3, 0x18, 0xcd, 0xef, 0x1d, 0xce, 0xd6, 0xd2, 0x51, 0x9e, 0x69, 0x50, 0x85,
        0xe6, 0xb5, 0xc4, 0x01, 0xa2, 0xbd, 0x53, 0x31, 0x44, 0x29, 0x86, 0xc7, 0x07, 0x6d, 0x41, 0x26,
        0x25, 0x49, 0x7c, 0x4c, 0xb2, 0xfd, 0x94, 0xc6, 0xf1, 0x03, 0x96, 0x10, 0x33, 0xb2, 0xc9, 0x30,
        0xd7, 0xe8, 0x2e, 0x03, 0x41, 0xf2, 0x9d, 0x38, 0x79, 0xbd, 0x6a, 0xb9, 0xd8, 0x81, 0xea, 0x3a,
        0x1f, 0x36, 0x5d, 0x63, 0x4e, 0x65, 0x3c, 0x6e, 0x17, 0x1a, 0xac, 0x7f, 0xc1, 0xe7, 0x69, 0x34,
        0xd2, 0x3b, 0xe6, 0xf0, 0x4a, 0x54, 0x01, 0x08, 0x08, 0xdb, 0xf0, 0xf9, 0xbd, 0x30, 0xf6, 0x3b,
        0x68, 0xd0, 0x26,
    ];

    /// Sealed-box interop vector (crypto_box crate tests/lib.rs `seal`):
    /// SEAL_CIPHERTEXT must unseal to SEAL_PLAINTEXT under SEAL_SECRET_KEY.
    const SEAL_SECRET_KEY: [u8; 32] = [
        0x15, 0xb3, 0x6c, 0xb0, 0x02, 0x13, 0x37, 0x3f, 0xb3, 0xfb, 0x03, 0x95, 0x8f, 0xb0, 0xcc,
        0x00, 0x12, 0xec, 0xac, 0xa1, 0x12, 0xfd, 0x24, 0x9d, 0x3c, 0xf0, 0x96, 0x1e, 0x31, 0x1c,
        0xaa, 0xc9,
    ];
    const SEAL_PLAINTEXT: &[u8] = b"Lorem ipsum dolor sit amet, consectetur adipiscing elit.";
    #[rustfmt::skip]
    const SEAL_CIPHERTEXT: &[u8] = &[
        0x95, 0xeb, 0x5b, 0xf0, 0x5a, 0xda, 0x25, 0xee, 0x51, 0xf4, 0x15, 0x82, 0x01, 0xc2, 0x61, 0xa0,
        0x0b, 0xfb, 0x19, 0x55, 0xa9, 0x17, 0x6c, 0x8c, 0x7f, 0x1a, 0x62, 0xf2, 0x99, 0xa3, 0x2e, 0x54,
        0xf6, 0xeb, 0xcc, 0xc8, 0xab, 0x9d, 0x2c, 0xe1, 0xb1, 0xd3, 0x71, 0x0b, 0xa3, 0x7d, 0x8d, 0xb1,
        0x7a, 0xee, 0xec, 0x0b, 0x78, 0xfc, 0x3d, 0x32, 0xb3, 0x9b, 0x79, 0xed, 0x96, 0xf1, 0x89, 0x48,
        0xc5, 0xa5, 0x74, 0xb8, 0xe3, 0xf8, 0xec, 0xcc, 0x2f, 0x13, 0x24, 0x08, 0xc2, 0x16, 0x46, 0xf3,
        0xae, 0xda, 0xe4, 0xa6, 0x7f, 0xde, 0x4f, 0x77, 0x15, 0x3b, 0x54, 0x58, 0xb8, 0xa6, 0xbd, 0x71,
        0x2d, 0xd8, 0x36, 0x55, 0x34, 0xc5, 0x67, 0xec,
    ];

    /// RFC 8032 §7.1 TEST 1 — the canonical Ed25519 vector (libsodium
    /// `crypto_sign_detached` is RFC 8032 deterministic).
    const RFC8032_SEED: [u8; 32] = [
        0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfd, 0x5a, 0x60, 0xba, 0x84, 0x4a, 0xf4, 0x92, 0xec, 0x2c,
        0xc4, 0x44, 0x49, 0xc5, 0x69, 0x7b, 0x32, 0x69, 0x19, 0x70, 0x3b, 0xac, 0x03, 0x1c, 0xae,
        0x7f, 0x60,
    ];
    const RFC8032_PK: [u8; 32] = [
        0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7, 0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64, 0x07,
        0x3a, 0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6, 0x23, 0x25, 0xaf, 0x02, 0x1a, 0x68, 0xf7, 0x07,
        0x51, 0x1a,
    ];
    const RFC8032_SIG_EMPTY_MSG: [u8; 64] = [
        0xe5, 0x56, 0x43, 0x00, 0xc3, 0x60, 0xac, 0x72, 0x90, 0x86, 0xe2, 0xcc, 0x80, 0x6e, 0x82,
        0x8a, 0x84, 0x87, 0x7f, 0x1e, 0xb8, 0xe5, 0xd9, 0x74, 0xd8, 0x73, 0xe0, 0x65, 0x22, 0x49,
        0x01, 0x55, 0x5f, 0xb8, 0x82, 0x15, 0x90, 0xa3, 0x3b, 0xac, 0xc6, 0x1e, 0x39, 0x70, 0x1c,
        0xf9, 0xb4, 0x6b, 0xd2, 0x5b, 0xf5, 0xf0, 0x59, 0x5b, 0xbe, 0x24, 0x65, 0x51, 0x41, 0x43,
        0x8e, 0x7a, 0x10, 0x0b,
    ];

    /// XSalsa20-Poly1305 interop: our beforenm-equivalent +
    /// easy_afternm-equivalent must reproduce the pinned libsodium-family
    /// ciphertext byte-for-byte.
    #[test]
    fn pinned_salsa20_channel_interop() {
        let alice_sk = BoxSecretKey::from(ALICE_SECRET_KEY);
        let channel = precompute_shared_channel(&BOB_PUBLIC_KEY, &alice_sk);
        let ct = channel_encrypt(&channel, SODIUM_PLAINTEXT, &SODIUM_NONCE).expect("encrypt");
        assert_eq!(ct, SODIUM_SALSA20_CIPHERTEXT);

        // and back
        let pt = channel_decrypt(&channel, &ct, &SODIUM_NONCE).expect("open");
        assert_eq!(pt, SODIUM_PLAINTEXT);
    }

    /// Sealed-box interop: pinned ciphertext opens; round-trip with fresh
    /// keys works both ways.
    #[test]
    fn pinned_and_roundtrip_sealed_box() {
        let sk = BoxSecretKey::from(SEAL_SECRET_KEY);
        let pt = sealed_box_open(&sk, SEAL_CIPHERTEXT).expect("libsodium vector unseals");
        assert_eq!(pt, SEAL_PLAINTEXT);

        let recipient = EncKeyPair::generate(&mut OsRng);
        let pk = recipient.public_keys().box_pk;
        let sealed = sealed_box_to(&mut OsRng, &pk, b"datum hello body").expect("seal");
        assert_eq!(sealed.len(), b"datum hello body".len() + BOX_SEALBYTES);
        let opened = sealed_box_open(recipient.box_secret_key(), &sealed).expect("open");
        assert_eq!(opened, b"datum hello body");

        // wrong key fails
        let stranger = EncKeyPair::generate(&mut OsRng);
        assert_eq!(
            sealed_box_open(stranger.box_secret_key(), &sealed),
            Err(CryptoError::SealedOpenFailed)
        );
    }

    /// Channel round-trip both directions + tamper rejection + short-ct
    /// rejection.
    #[test]
    fn channel_roundtrip_and_tamper() {
        let alice = EncKeyPair::generate(&mut OsRng);
        let bob = EncKeyPair::generate(&mut OsRng);

        let a2b = precompute_shared_channel(&bob.public_keys().box_pk, alice.box_secret_key());
        let b2a = precompute_shared_channel(&alice.public_keys().box_pk, bob.box_secret_key());

        let nonce = [7u8; 24];
        let ct = channel_encrypt(&a2b, b"mining cmd 5", &nonce).expect("encrypt");
        assert_eq!(ct.len(), b"mining cmd 5".len() + BOX_MACBYTES);
        assert_eq!(
            channel_decrypt(&b2a, &ct, &nonce).as_deref(),
            Ok(b"mining cmd 5".as_slice())
        );

        // tamper with one body byte -> open fails
        let mut bad = ct.clone();
        bad[0] ^= 0x01;
        assert_eq!(
            channel_decrypt(&b2a, &bad, &nonce),
            Err(CryptoError::ChannelOpenFailed)
        );
        // wrong nonce -> open fails
        assert_eq!(
            channel_decrypt(&b2a, &ct, &[8u8; 24]),
            Err(CryptoError::ChannelOpenFailed)
        );
        // too short -> structured error, never a panic
        assert_eq!(
            channel_decrypt(&b2a, &ct[..3], &nonce),
            Err(CryptoError::CiphertextTooShort(3))
        );
    }

    /// RFC 8032 TEST 1: deterministic signature bytes pinned; verify
    /// accepts, tampering rejects.
    #[test]
    fn pinned_ed25519_rfc8032() {
        let kp = EncKeyPair::from_seeds(RFC8032_SEED, [0u8; 32]);
        assert_eq!(kp.public_keys().sign_pk, RFC8032_PK);

        let sig = sign_detached(kp.signing_key(), b"");
        assert_eq!(sig, RFC8032_SIG_EMPTY_MSG);
        assert!(verify_detached(&RFC8032_PK, b"", &sig));

        let mut tampered = sig;
        tampered[0] ^= 1;
        assert!(!verify_detached(&RFC8032_PK, b"", &tampered));
        assert!(!verify_detached(&RFC8032_PK, b"x", &sig));
        // a garbage "public key" (not a curve point) verifies false, not panic
        assert!(!verify_detached(&[0xffu8; 32], b"", &sig));
    }

    /// Sign/verify across two independent keypairs (hello shape: static
    /// key signs, pool verifies).
    #[test]
    fn ed25519_cross_keypair_sign_verify() {
        let client = EncKeyPair::generate(&mut OsRng);
        let pool = EncKeyPair::generate(&mut OsRng);
        let msg = b"the hello payload";
        let sig = sign_detached(client.signing_key(), msg);
        assert!(verify_detached(&client.public_keys().sign_pk, msg, &sig));
        assert!(!verify_detached(&pool.public_keys().sign_pk, msg, &sig));
    }

    // ------------------------------------------------------------------
    // Session-nonce vectors — generated 2026-11-05 by compiling the
    // reference C (datum_gateway @ 85a19fd48caed0d00e2d26045916d30f84b0668a)
    // natively and running datum_protocol.c:1136-1145 / 1170-1183 verbatim.

    /// Pinned derivation (hello key 0xCAFEBABE, session sign pk
    /// 0x10..=0x2f):
    /// receiver 18b0127221a161fb4a2180f72f205fb4b2abad4c8b42cf7d,
    /// sender   4fe7452576f636ac1d76d7a0787708e3e5fcfa1bdc15982a.
    #[test]
    fn pinned_session_nonce_derivation() {
        let session_sign_pk: [u8; 32] = core::array::from_fn(|i| 0x10 + i as u8);
        let (sender, receiver) = derive_session_nonces([0xbe, 0xba, 0xfe, 0xca], &session_sign_pk);
        assert_eq!(
            receiver.as_bytes(),
            &[
                0x18, 0xb0, 0x12, 0x72, 0x21, 0xa1, 0x61, 0xfb, 0x4a, 0x21, 0x80, 0xf7, 0x2f, 0x20,
                0x5f, 0xb4, 0xb2, 0xab, 0xad, 0x4c, 0x8b, 0x42, 0xcf, 0x7d,
            ]
        );
        assert_eq!(
            sender.as_bytes(),
            &[
                0x4f, 0xe7, 0x45, 0x25, 0x76, 0xf6, 0x36, 0xac, 0x1d, 0x76, 0xd7, 0xa0, 0x78, 0x77,
                0x08, 0xe3, 0xe5, 0xfc, 0xfa, 0x1b, 0xdc, 0x15, 0x98, 0x2a,
            ]
        );
    }

    /// Pinned increment/carry behavior (C reference): all-FF wraps to zero
    /// then to 1; a 0xffffff01 word takes +1 without carry; 0xffffff00
    /// carries into the NEXT word only.
    #[test]
    fn pinned_session_nonce_increment() {
        let mut n = SessionNonce::from_bytes([0xff; 24]);
        n.increment();
        assert_eq!(n.as_bytes(), &[0x00; 24]); // inc_all_ff_1
        n.increment();
        assert_eq!(n.as_bytes()[..4], [1, 0, 0, 0]); // inc_all_ff_2
        assert_eq!(n.as_bytes()[4..], [0u8; 20]);

        // word0 = 0xffffff01 -> 0xffffff02, no ripple (inc_carry_ripple)
        let mut m = SessionNonce::from_bytes({
            let mut b = [0u8; 24];
            b[0] = 0x01;
            b[1] = 0xff;
            b[2] = 0xff;
            b[3] = 0xff;
            b
        });
        m.increment();
        assert_eq!(m.as_bytes()[0..4], [0x02, 0xff, 0xff, 0xff]);
        assert_eq!(m.as_bytes()[4..], [0u8; 20]);

        // word0 = 0xffffff00 -> 0xffffff01, no carry (C: inc_word_boundary
        // = 01 ff ff ff 77 ...)
        let mut w = SessionNonce::from_bytes({
            let mut b = [0u8; 24];
            b[0] = 0x00;
            b[1] = 0xff;
            b[2] = 0xff;
            b[3] = 0xff;
            b[4] = 0x77;
            b
        });
        w.increment();
        assert_eq!(w.as_bytes()[0..4], [0x01, 0xff, 0xff, 0xff]);
        assert_eq!(w.as_bytes()[4], 0x77); // untouched next word
    }

    /// Session nonces actually drive the channel: encrypt-increment order
    /// matches the send path (datum_protocol.c:264-268).
    #[test]
    fn nonce_schedule_drives_channel() {
        let alice = EncKeyPair::generate(&mut OsRng);
        let bob = EncKeyPair::generate(&mut OsRng);
        let a2b = precompute_shared_channel(&bob.public_keys().box_pk, alice.box_secret_key());
        let b2a = precompute_shared_channel(&alice.public_keys().box_pk, bob.box_secret_key());

        let session = EncKeyPair::generate(&mut OsRng);
        let (mut tx, _) =
            derive_session_nonces([0x01, 0x02, 0x03, 0x04], &session.public_keys().sign_pk);

        // The mirror side's receive schedule EQUALS the sender's transmit
        // schedule (datum_protocol.c:1140-1145 derives both from the same
        // hello randomness; each side decrypts the peer's sender stream
        // with a schedule holding the same values).
        let mut mirror_rx = tx;
        for i in 0..3 {
            let msg = format!("cmd5 message {i}");
            let ct = channel_encrypt(&a2b, msg.as_bytes(), tx.as_bytes()).expect("encrypt");
            let pt = channel_decrypt(&b2a, &ct, mirror_rx.as_bytes()).expect("schedules agree");
            assert_eq!(pt, msg.as_bytes());
            tx.increment();
            mirror_rx.increment();
        }
    }
}

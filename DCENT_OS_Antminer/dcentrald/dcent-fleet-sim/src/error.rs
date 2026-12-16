//! Simulator error type. Kept flat and descriptive: this is a test/dev
//! harness, and every error string may end up asserted on in tests.

use thiserror::Error;

/// Errors surfaced by the fleet simulator.
#[derive(Debug, Error)]
pub enum SimError {
    /// A socket could not be bound / connected / written.
    #[error("sim I/O error: {0}")]
    Io(#[from] std::io::Error),
    /// A JSON body could not be encoded/decoded.
    #[error("sim JSON error: {0}")]
    Json(#[from] serde_json::Error),
    /// A configuration value was invalid at spawn time.
    #[error("invalid sim configuration: {0}")]
    Config(String),
    /// The operator public key pinned into the device was malformed.
    #[error("invalid operator public key: {0}")]
    OperatorKey(String),
}

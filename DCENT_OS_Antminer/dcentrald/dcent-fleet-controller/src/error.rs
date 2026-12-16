//! Controller error type.

use thiserror::Error;

/// Errors surfaced by the fleet controller.
#[derive(Debug, Error)]
pub enum FleetError {
    #[error("controller I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("controller JSON error: {0}")]
    Json(#[from] serde_json::Error),
    /// A config push touched the C2-F1 safety denylist. Loud by design.
    #[error("{0}")]
    ForbiddenSafetyFields(String),
    /// A signed envelope failed verification (signature, profile, schema).
    #[error("config push verification failed: {0}")]
    Verification(String),
    /// Operator key material was malformed.
    #[error("invalid operator key: {0}")]
    OperatorKey(String),
    /// An outbound connection was refused by the no-egress guard.
    #[error("EGRESS GUARD refused {purpose} connection to {addr}: {reason}")]
    EgressRefused {
        purpose: &'static str,
        addr: String,
        reason: String,
    },
    /// A device REST call failed or returned an unexpected response.
    #[error("device API error at {addr}: {status} {body}")]
    DeviceApi {
        addr: String,
        status: u16,
        body: String,
    },
    /// Inventory persistence problem.
    #[error("inventory error: {0}")]
    Inventory(String),
    /// Bad controller configuration.
    #[error("invalid controller configuration: {0}")]
    Config(String),
}

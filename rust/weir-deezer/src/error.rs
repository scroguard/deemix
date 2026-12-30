//! Error types for `weir-deezer`.
//!
//! Errors deliberately omit ARL tokens, CSRF tokens, cookies, and raw auth headers so
//! credentials cannot leak into logs, task summaries, or API responses.

use thiserror::Error;

pub type Result<T> = std::result::Result<T, DeezerError>;

#[derive(Debug, Error)]
pub enum DeezerError {
    #[error("not logged in or ARL session rejected")]
    NotLoggedIn,

    #[error("account subscription does not permit format {format}")]
    WrongLicense { format: String },

    #[error("track unavailable in account region ({country})")]
    WrongGeolocation { country: String },

    #[error("preferred audio format is unavailable for track {track_id}")]
    PreferredBitrateNotFound { track_id: String },

    #[error("requested resource not found")]
    NotFound,

    #[error("upstream rate limit exceeded")]
    RateLimited,

    #[error("invalid Deezer API parameter: {message}")]
    InvalidParameter { message: String },

    #[error("upstream Deezer API error ({code}): {message}")]
    Api { code: i64, message: String },

    #[error("unexpected upstream response: {0}")]
    InvalidResponse(String),

    #[error("downloaded stream was empty")]
    DownloadEmpty,

    #[error("response exceeded maximum allowed size ({limit_bytes} bytes)")]
    SizeLimitExceeded { limit_bytes: u64 },

    #[error("operation cancelled")]
    Cancelled,

    #[error("network transport failed: {0}")]
    Transport(String),

    #[error("file system error: {0}")]
    Io(#[from] std::io::Error),
}

impl DeezerError {
    /// Returns `true` when retrying the operation after backoff is sensible.
    #[must_use]
    pub fn is_retryable(&self) -> bool {
        matches!(self, Self::RateLimited | Self::Transport(_))
    }
}

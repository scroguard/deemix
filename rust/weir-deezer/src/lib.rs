//! Pure-Rust Deezer metadata and streaming track client designed for Weir.
//!
//! Built from the protocol specification observed in `deemix` / `deezer-sdk`, addressing every
//! security, reliability, and performance issue found during the fork audit:
//! - Strict TLS verification on all requests (no `rejectUnauthorized: false`) and HTTPS-only
//!   gateway calls (never plaintext `http://` for cookies/ARL tokens).
//! - Bounded retries with exponential backoff and cancellation support (no infinite recursion).
//! - Zero secret leakage in logs, errors, or debug output.
//! - Fixed 6 KiB staging-buffer Blowfish-CBC-stripe stream decryption (no quadratic `Buffer.concat`
//!   allocations per chunk) and non-blocking async I/O.
//! - Pluggable [`HttpTransport`] trait so Weir Core can wire its own `weir-http` (`Outbound`)
//!   client with proxy/VPN routing directly when integrating post-v1.

pub mod client;
pub mod crypto;
pub mod error;
pub mod retry;
pub mod transport;
pub mod types;

pub use client::{ClientConfig, DeezerClient, DownloadProgress, DownloadResult};
pub use crypto::{
    BLOWFISH_IV, ENCRYPTED_CHUNK_SIZE, STRIPE_SIZE, StripeDecoder, decrypt_blowfish_cbc_chunk,
    encrypt_blowfish_cbc_chunk, generate_blowfish_key,
};
pub use error::{DeezerError, Result};
pub use retry::RetryPolicy;
pub use transport::{HttpRequest, HttpResponse, HttpTransport, HyperTransport, ResponseStream};
pub use types::{
    AdvancedSearchFilter, AlbumDetail, AlbumSummary, ArtistDetail, ArtistSummary, ArtworkSize,
    DownloadOptions, SearchOrder, SearchPage, TrackDetail, TrackFormat, TrackSummary, UserProfile,
};

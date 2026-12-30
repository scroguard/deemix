# `weir-deezer` — Pure-Rust Rewrite & Weir Next-Release Integration Plan

## What this crate is
A standalone, `#![forbid(unsafe_code)]`, `GPL-3.0-or-later`, Rust 2024 client (`MSRV 1.88`) rewritten from scratch based on the Deezer protocol and audit of `scroguard/deemix`.

## Audit findings fixed in the Rust rewrite
1. **Strict TLS & HTTPS-only gateway:** Uses `hyper` + `hyper-rustls` (`ring`) with native root verification; refuses plaintext `http://` in production (fixing `deemix`'s `rejectUnauthorized: false` and `http://www.deezer.com/ajax/gw-light.php`).
2. **Bounded retries + cancellation:** Exponential backoff capped by `RetryPolicy::max_attempts` with `tokio::sync::watch` cancellation (fixing infinite recursion on network errors, timeouts, and rate limits).
3. **Zero credential leakage:** No disk-written `login.json` with default umask, no token logging on API errors, and `license_token` skipped in serialization.
4. **Fixed-buffer streaming decryption:** `StripeDecoder` uses a single 6 KiB stack/staging buffer for Blowfish-CBC-stripe decryption (eliminating per-chunk `Buffer.concat` heap churn), verified byte-for-byte against `deemix`'s `blowfish.cjs` vectors.
5. **Bug fixes from `deezer-sdk`/`deemix`:**
   - Regional `Accept-Language` tags (`en-US`, `fr-FR`) preserved instead of `lang.slice(2, 1)`.
   - Batch track fetch (`gw_get_tracks`) checks `track_ids[i] == 0` individually instead of `sng_ids[0]`.
   - Album track listing (`gw_get_album_tracks`) runs in $O(n)$ instead of $O(n^2)$ `indexOf`.
   - Atomic `.part` writes with non-blocking async I/O (`tokio::fs::metadata` instead of `readFileSync`) and clean `NotFound`-safe cleanup on error/cancellation.
   - `DownloadProgress` uses `Option<u64>` total bytes (never `NaN`).

## Drop-in integration steps for Weir (after v1 wraps)
1. **Move crate:** Copy `rust/weir-deezer/` into `weir/crates/deezer/` (automatically picked up by `members = ["crates/*"]` in Weir's workspace `Cargo.toml`; align `[package]` fields to `.workspace = true` and `[lints] workspace = true`).
2. **Wire `HttpTransport` over `weir-http`:** Implement `weir_deezer::HttpTransport` on Weir's `Outbound` client (~25 lines) so Deezer requests inherit Weir's proxy, TLS mode, and VPN/local-access settings.
3. **SQLite schema & secrets (additive migration):**
   - `deezer_settings` + write-only `deezer_secrets` (storing the ARL token, never returned on reads, registered in `crates/core/src/http/openapi.rs` write-only secret tests).
   - Extend `music_grabs.download_kind` CHECK constraint to allow `'deezer'` alongside `'usenet'`, `'torrent'`, `'soulseek'`.
4. **Music pipeline handoff:**
   - Match wanted albums via `get_album_by_upc` / `get_track_by_isrc` / `find_track_by_metadata`.
   - Stream tracks to `/downloads/deezer/<album>/`, deduplicating cover download once per album via `download_cover`.
   - Hand off directly to Weir's existing `weir-metadata::audio_tags` (FLAC Vorbis/MP3 ID3v2 + cover art) and `crates/core/src/music/import.rs` (`import_album_to_store`).
5. **UI:** Add a lean Deezer source card inside the existing lazy-loaded Music / Settings UI (write-only ARL field, Test Connection button, preferred quality + fallback toggle).

//! Strongly typed Deezer domain models, quality tiers, and search queries.

use serde::{Deserialize, Serialize};

/// Audio formats supported by Deezer's media endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrackFormat {
    Mp3Misc,
    Mp3128,
    Mp3320,
    Flac,
}

impl TrackFormat {
    /// Wire format name sent to `media.deezer.com/v1/get_url`.
    #[must_use]
    pub const fn wire_name(self) -> &'static str {
        match self {
            Self::Flac => "FLAC",
            Self::Mp3320 => "MP3_320",
            Self::Mp3128 => "MP3_128",
            Self::Mp3Misc => "MP3_MISC",
        }
    }

    /// Lowercase file extension without leading dot.
    #[must_use]
    pub const fn extension(self) -> &'static str {
        match self {
            Self::Flac => "flac",
            Self::Mp3320 | Self::Mp3128 | Self::Mp3Misc => "mp3",
        }
    }

    /// Ordered fallback chain from `self` down to lower bitrates.
    #[must_use]
    pub const fn fallback_chain(self) -> &'static [Self] {
        match self {
            Self::Flac => &[Self::Flac, Self::Mp3320, Self::Mp3128, Self::Mp3Misc],
            Self::Mp3320 => &[Self::Mp3320, Self::Mp3128, Self::Mp3Misc],
            Self::Mp3128 => &[Self::Mp3128, Self::Mp3Misc],
            Self::Mp3Misc => &[Self::Mp3Misc],
        }
    }
}

/// Authenticated Deezer account profile (never stores raw ARL or cookies).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserProfile {
    pub id: u64,
    pub name: String,
    pub picture_md5: String,
    pub can_stream_hq: bool,
    pub can_stream_lossless: bool,
    pub country: String,
    pub language: String,
    pub loved_tracks_playlist_id: Option<u64>,
    #[serde(skip_serializing)]
    pub(crate) license_token: String,
}

impl UserProfile {
    /// Checks whether this account's tier permits streaming `format`.
    #[must_use]
    pub fn can_stream(&self, format: TrackFormat) -> bool {
        match format {
            TrackFormat::Flac => self.can_stream_lossless,
            TrackFormat::Mp3320 => self.can_stream_hq,
            TrackFormat::Mp3128 | TrackFormat::Mp3Misc => true,
        }
    }
}

/// Normalizes Deezer's `SETTING.global.language` into a clean HTTP `Accept-Language` tag.
///
/// Fixes `deemix`'s `lang.slice(2, 1) === "-"` bug where regional tags like `en-US` were
/// always truncated to `en`.
#[must_use]
pub fn format_accept_language(raw: &str) -> Option<String> {
    let cleaned: String = raw
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | ' ' | ',' | ';' | '='))
        .map(|c| if c == '_' { '-' } else { c })
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        return None;
    }
    let bytes = trimmed.as_bytes();
    if bytes.len() >= 5 && bytes[2] == b'-' {
        Some(trimmed[..5].to_owned())
    } else if bytes.len() >= 2 {
        Some(trimmed[..2].to_owned())
    } else {
        None
    }
}

/// Search ordering accepted by `api.deezer.com/search*`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SearchOrder {
    #[default]
    Ranking,
    TrackAsc,
    TrackDesc,
    ArtistAsc,
    ArtistDesc,
    AlbumAsc,
    AlbumDesc,
    RatingAsc,
    RatingDesc,
    DurationAsc,
    DurationDesc,
}

impl SearchOrder {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ranking => "RANKING",
            Self::TrackAsc => "TRACK_ASC",
            Self::TrackDesc => "TRACK_DESC",
            Self::ArtistAsc => "ARTIST_ASC",
            Self::ArtistDesc => "ARTIST_DESC",
            Self::AlbumAsc => "ALBUM_ASC",
            Self::AlbumDesc => "ALBUM_DESC",
            Self::RatingAsc => "RATING_ASC",
            Self::RatingDesc => "RATING_DESC",
            Self::DurationAsc => "DURATION_ASC",
            Self::DurationDesc => "DURATION_DESC",
        }
    }
}

/// Structured filters for `api.deezer.com/search`.
#[derive(Debug, Clone, Default)]
pub struct AdvancedSearchFilter {
    pub artist: Option<String>,
    pub album: Option<String>,
    pub track: Option<String>,
    pub label: Option<String>,
    pub dur_min: Option<u32>,
    pub dur_max: Option<u32>,
    pub bpm_min: Option<u32>,
    pub bpm_max: Option<u32>,
}

impl AdvancedSearchFilter {
    /// Formats a Deezer advanced search query string, stripping embedded quotes/control chars.
    #[must_use]
    pub fn to_query_string(&self) -> String {
        let mut parts = Vec::new();
        let push_str = |parts: &mut Vec<String>, key: &str, val: &Option<String>| {
            if let Some(raw) = val {
                let clean: String = raw
                    .chars()
                    .filter(|c| !c.is_control() && *c != '"')
                    .collect();
                let trimmed = clean.trim();
                if !trimmed.is_empty() {
                    parts.push(format!("{key}:\"{trimmed}\""));
                }
            }
        };
        push_str(&mut parts, "artist", &self.artist);
        push_str(&mut parts, "album", &self.album);
        push_str(&mut parts, "track", &self.track);
        push_str(&mut parts, "label", &self.label);
        if let Some(v) = self.dur_min {
            parts.push(format!("dur_min:\"{v}\""));
        }
        if let Some(v) = self.dur_max {
            parts.push(format!("dur_max:\"{v}\""));
        }
        if let Some(v) = self.bpm_min {
            parts.push(format!("bpm_min:\"{v}\""));
        }
        if let Some(v) = self.bpm_max {
            parts.push(format!("bpm_max:\"{v}\""));
        }
        parts.join(" ")
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SearchPage<T> {
    pub data: Vec<T>,
    pub total: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtistSummary {
    pub id: u64,
    pub name: String,
    pub picture_md5: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtistDetail {
    pub id: u64,
    pub name: String,
    pub nb_album: u32,
    pub nb_fan: u64,
    pub picture_md5: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AlbumSummary {
    pub id: u64,
    pub title: String,
    pub record_type: Option<String>,
    pub release_date: Option<String>,
    pub cover_md5: Option<String>,
    pub artist: Option<ArtistSummary>,
    pub nb_tracks: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AlbumDetail {
    pub id: u64,
    pub title: String,
    pub upc: Option<String>,
    pub label: Option<String>,
    pub record_type: Option<String>,
    pub release_date: Option<String>,
    pub cover_md5: Option<String>,
    pub explicit_lyrics: bool,
    pub nb_tracks: u32,
    pub duration_secs: u32,
    pub artist: Option<ArtistSummary>,
    pub genres: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrackSummary {
    pub id: u64,
    pub title: String,
    pub duration_secs: u32,
    pub explicit_lyrics: bool,
    pub isrc: Option<String>,
    pub track_position: Option<u32>,
    pub disk_number: Option<u32>,
    pub artist: Option<ArtistSummary>,
    pub album: Option<AlbumSummary>,
}

/// Enriched gateway track record carrying stream selection metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrackDetail {
    pub id: u64,
    pub title: String,
    pub version: Option<String>,
    pub artist_id: u64,
    pub artist_name: String,
    pub album_id: u64,
    pub album_title: String,
    pub album_cover_md5: Option<String>,
    pub isrc: Option<String>,
    pub duration_secs: u32,
    pub track_number: u32,
    pub disk_number: u32,
    pub explicit_lyrics: bool,
    pub release_date: Option<String>,
    pub gain: Option<String>,
    pub fallback_id: Option<u64>,
    pub track_token: String,
    pub track_token_expire: i64,
    pub filesize_flac: u64,
    pub filesize_mp3_320: u64,
    pub filesize_mp3_128: u64,
    pub filesize_mp3_misc: u64,
}

impl TrackDetail {
    /// Returns the advertised byte size for `format` (0 if absent).
    #[must_use]
    pub const fn filesize_for(&self, format: TrackFormat) -> u64 {
        match format {
            TrackFormat::Flac => self.filesize_flac,
            TrackFormat::Mp3320 => self.filesize_mp3_320,
            TrackFormat::Mp3128 => self.filesize_mp3_128,
            TrackFormat::Mp3Misc => self.filesize_mp3_misc,
        }
    }
}

/// Options controlling quality selection and download bounds.
#[derive(Debug, Clone)]
pub struct DownloadOptions {
    pub preferred_format: TrackFormat,
    pub fallback_bitrate: bool,
    /// Hard cap on downloaded track bytes (default 512 MiB) to protect disk/memory.
    pub max_track_bytes: u64,
}

impl Default for DownloadOptions {
    fn default() -> Self {
        Self {
            preferred_format: TrackFormat::Flac,
            fallback_bitrate: true,
            max_track_bytes: 512 * 1024 * 1024,
        }
    }
}

/// Cover artwork dimensions supported by `e-cdns-images.dzcdn.net`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArtworkSize(pub u16);

impl ArtworkSize {
    pub const DEFAULT: Self = Self(1200);

    #[must_use]
    pub fn clamped(px: u16) -> Self {
        Self(px.clamp(100, 1800))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accept_language_preserves_regional_tags_unlike_deemix_bug() {
        assert_eq!(format_accept_language("en-US").as_deref(), Some("en-US"));
        assert_eq!(format_accept_language("fr_FR").as_deref(), Some("fr-FR"));
        assert_eq!(format_accept_language("de").as_deref(), Some("de"));
        assert_eq!(format_accept_language("  ").as_deref(), None);
        assert_eq!(
            format_accept_language("en-US\r\nEvil: header").as_deref(),
            Some("en-US")
        );
    }

    #[test]
    fn advanced_search_filter_escapes_quotes_and_control_chars() {
        let q = AdvancedSearchFilter {
            artist: Some("Daft \"Punk\"\n".to_owned()),
            album: Some("Discovery".to_owned()),
            track: Some("One More Time".to_owned()),
            dur_min: Some(200),
            ..Default::default()
        }
        .to_query_string();
        assert_eq!(
            q,
            "artist:\"Daft Punk\" album:\"Discovery\" track:\"One More Time\" dur_min:\"200\""
        );
    }
}

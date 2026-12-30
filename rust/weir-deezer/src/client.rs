//! High-level async Deezer client: ARL login, REST & gateway metadata APIs, format selection,
//! streaming Blowfish-CBC-stripe track downloads, and deduplicated artwork fetches.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use serde_json::{Value, json};
use tokio::io::{AsyncWrite, AsyncWriteExt};
use tokio::sync::{RwLock, watch};
use url::Url;

use crate::crypto::StripeDecoder;
use crate::error::{DeezerError, Result};
use crate::retry::{RetryPolicy, run_with_retry};
use crate::transport::{HttpRequest, HttpTransport, HyperTransport};
use crate::types::{
    AdvancedSearchFilter, AlbumDetail, AlbumSummary, ArtistDetail, ArtistSummary, ArtworkSize,
    DownloadOptions, SearchOrder, SearchPage, TrackDetail, TrackFormat, TrackSummary, UserProfile,
    format_accept_language,
};

const DEFAULT_API_BASE: &str = "https://api.deezer.com";
const DEFAULT_GW_URL: &str = "https://www.deezer.com/ajax/gw-light.php";
const DEFAULT_MEDIA_URL: &str = "https://media.deezer.com/v1/get_url";
const DEFAULT_IMAGES_BASE: &str = "https://e-cdns-images.dzcdn.net/images";
const DEFAULT_MAX_JSON_BYTES: u64 = 8 * 1024 * 1024;
const DEFAULT_MAX_COVER_BYTES: u64 = 16 * 1024 * 1024;
const MAX_FALLBACK_HOPS: usize = 4;

/// Configuration for [`DeezerClient`].
#[derive(Debug, Clone)]
pub struct ClientConfig {
    pub api_base: String,
    pub gw_url: String,
    pub media_url: String,
    pub images_base: String,
    pub retry: RetryPolicy,
    pub request_timeout: Duration,
    pub stream_idle_timeout: Duration,
    pub max_json_bytes: u64,
    pub max_cover_bytes: u64,
}

impl Default for ClientConfig {
    fn default() -> Self {
        Self {
            api_base: DEFAULT_API_BASE.to_owned(),
            gw_url: DEFAULT_GW_URL.to_owned(),
            media_url: DEFAULT_MEDIA_URL.to_owned(),
            images_base: DEFAULT_IMAGES_BASE.to_owned(),
            retry: RetryPolicy::default(),
            request_timeout: Duration::from_secs(20),
            stream_idle_timeout: Duration::from_secs(15),
            max_json_bytes: DEFAULT_MAX_JSON_BYTES,
            max_cover_bytes: DEFAULT_MAX_COVER_BYTES,
        }
    }
}

/// Progress snapshot emitted during track streaming (never emits `NaN`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DownloadProgress {
    pub bytes_written: u64,
    pub total_bytes: Option<u64>,
}

/// Outcome of a completed track download.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DownloadResult {
    pub track_id: u64,
    pub format: TrackFormat,
    pub bytes_written: u64,
    pub path: Option<PathBuf>,
}

#[derive(Default)]
struct SessionState {
    cookies: BTreeMap<String, String>,
    csrf_token: Option<String>,
    accept_language: Option<String>,
    profiles: Vec<UserProfile>,
    selected_profile: usize,
}

impl SessionState {
    fn cookie_header(&self) -> Option<String> {
        if self.cookies.is_empty() {
            return None;
        }
        let joined = self
            .cookies
            .iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect::<Vec<_>>()
            .join("; ");
        Some(joined)
    }

    fn absorb_set_cookies(&mut self, set_cookies: &[String]) {
        for raw in set_cookies {
            let pair = raw.split(';').next().unwrap_or("").trim();
            if let Some((k, v)) = pair.split_once('=') {
                let key = k.trim();
                let val = v.trim();
                if !key.is_empty()
                    && !key.chars().any(char::is_control)
                    && !val.chars().any(char::is_control)
                {
                    self.cookies.insert(key.to_owned(), val.to_owned());
                }
            }
        }
    }

    fn current_profile(&self) -> Option<&UserProfile> {
        self.profiles.get(self.selected_profile)
    }
}

/// Async Deezer client suitable for standalone use or Weir Core integration.
pub struct DeezerClient {
    transport: Arc<dyn HttpTransport>,
    config: ClientConfig,
    session: RwLock<SessionState>,
}

impl DeezerClient {
    /// Creates a new client with strict TLS verification enabled.
    pub fn new(config: ClientConfig) -> Result<Self> {
        let transport = Arc::new(HyperTransport::new()?);
        Ok(Self::with_transport(transport, config))
    }

    /// Creates a client backed by a custom [`HttpTransport`] (e.g. `weir-http` or a test double).
    #[must_use]
    pub fn with_transport(transport: Arc<dyn HttpTransport>, config: ClientConfig) -> Self {
        Self {
            transport,
            config,
            session: RwLock::new(SessionState::default()),
        }
    }

    /// Returns the currently authenticated user profile, if logged in.
    pub async fn current_user(&self) -> Option<UserProfile> {
        self.session.read().await.current_profile().cloned()
    }

    /// Authenticates via a Deezer ARL cookie token over HTTPS.
    ///
    /// Never logs the ARL or stores it on disk; callers persist credentials in write-only storage.
    pub async fn login_via_arl(&self, arl: &str, child_index: usize) -> Result<UserProfile> {
        let arl = arl.trim();
        if arl.is_empty() || arl.len() > 512 || arl.chars().any(char::is_control) {
            return Err(DeezerError::NotLoggedIn);
        }
        {
            let mut s = self.session.write().await;
            s.cookies.clear();
            s.cookies.insert("arl".to_owned(), arl.to_owned());
            s.csrf_token = None;
            s.profiles.clear();
            s.selected_profile = 0;
        }

        let user_data = self.gw_call("deezer.getUserData", json!({})).await?;
        let user = &user_data["USER"];
        let user_id = json_u64(&user["USER_ID"]).unwrap_or(0);
        if user_id == 0 {
            self.session.write().await.cookies.remove("arl");
            return Err(DeezerError::NotLoggedIn);
        }

        let options = &user["OPTIONS"];
        let license_token = options["license_token"]
            .as_str()
            .unwrap_or_default()
            .to_owned();
        let can_stream_hq = json_bool(&options["web_hq"]) || json_bool(&options["mobile_hq"]);
        let can_stream_lossless =
            json_bool(&options["web_lossless"]) || json_bool(&options["mobile_lossless"]);
        let country = options["license_country"]
            .as_str()
            .unwrap_or_default()
            .to_owned();
        let language = user["SETTING"]["global"]["language"]
            .as_str()
            .unwrap_or_default()
            .to_owned();

        let is_family_parent = json_bool(&user["MULTI_ACCOUNT"]["ENABLED"])
            && !json_bool(&user["MULTI_ACCOUNT"]["IS_SUB_ACCOUNT"]);

        let mut profiles = Vec::new();
        if is_family_parent
            && let Ok(children) = self.gw_call("deezer.getChildAccounts", json!({})).await
            && let Some(arr) = children.as_array()
        {
            for child in arr {
                if json_bool(&child["EXTRA_FAMILY"]["IS_LOGGABLE_AS"]) {
                    profiles.push(UserProfile {
                        id: json_u64(&child["USER_ID"]).unwrap_or(0),
                        name: child["BLOG_NAME"].as_str().unwrap_or_default().to_owned(),
                        picture_md5: child["USER_PICTURE"]
                            .as_str()
                            .unwrap_or_default()
                            .to_owned(),
                        can_stream_hq,
                        can_stream_lossless,
                        country: country.clone(),
                        language: language.clone(),
                        loved_tracks_playlist_id: json_u64(&child["LOVEDTRACKS_ID"]),
                        license_token: license_token.clone(),
                    });
                }
            }
        }
        if profiles.is_empty() {
            profiles.push(UserProfile {
                id: user_id,
                name: user["BLOG_NAME"].as_str().unwrap_or_default().to_owned(),
                picture_md5: user["USER_PICTURE"].as_str().unwrap_or_default().to_owned(),
                can_stream_hq,
                can_stream_lossless,
                country,
                language: language.clone(),
                loved_tracks_playlist_id: json_u64(&user["LOVEDTRACKS_ID"]),
                license_token,
            });
        }

        let selected = if child_index < profiles.len() {
            child_index
        } else {
            0
        };
        let active = profiles[selected].clone();
        let accept_lang = format_accept_language(&active.language);

        {
            let mut s = self.session.write().await;
            s.profiles = profiles;
            s.selected_profile = selected;
            s.accept_language = accept_lang;
        }
        Ok(active)
    }

    // ---- Public REST API (api.deezer.com) ----

    async fn rest_get(&self, path: &str, params: &[(&str, String)]) -> Result<Value> {
        let base = self.config.api_base.trim_end_matches('/');
        let path = path.trim_start_matches('/');
        let mut url =
            Url::parse(&format!("{base}/{path}")).map_err(|e| DeezerError::InvalidParameter {
                message: e.to_string(),
            })?;
        {
            let mut pairs = url.query_pairs_mut();
            for (k, v) in params {
                pairs.append_pair(k, v);
            }
        }

        let accept_lang = self.session.read().await.accept_language.clone();
        let max_bytes = self.config.max_json_bytes;
        let timeout = self.config.request_timeout;

        run_with_retry(&self.config.retry, None, || {
            let url = url.clone();
            let accept_lang = accept_lang.clone();
            async move {
                let mut req = HttpRequest::get(url, max_bytes);
                req.timeout = timeout;
                if let Some(lang) = accept_lang {
                    req.headers.push(("Accept-Language".to_owned(), lang));
                }
                let resp = self.transport.send(req).await?;
                if resp.status.as_u16() == 429 || resp.status.is_server_error() {
                    return Err(DeezerError::RateLimited);
                }
                if !resp.status.is_success() {
                    return Err(DeezerError::Api {
                        code: i64::from(resp.status.as_u16()),
                        message: format!("HTTP {}", resp.status.as_u16()),
                    });
                }
                let val: Value = serde_json::from_slice(&resp.body)
                    .map_err(|e| DeezerError::InvalidResponse(e.to_string()))?;
                check_rest_error(&val)?;
                Ok(val)
            }
        })
        .await
    }

    pub async fn get_track(&self, track_id: u64) -> Result<TrackSummary> {
        let v = self.rest_get(&format!("track/{track_id}"), &[]).await?;
        parse_track_summary(&v)
    }

    pub async fn get_track_by_isrc(&self, isrc: &str) -> Result<TrackSummary> {
        let clean = sanitize_path_token(isrc)?;
        let v = self.rest_get(&format!("track/isrc:{clean}"), &[]).await?;
        parse_track_summary(&v)
    }

    pub async fn get_album(&self, album_id: u64) -> Result<AlbumDetail> {
        let v = self.rest_get(&format!("album/{album_id}"), &[]).await?;
        parse_album_detail(&v)
    }

    pub async fn get_album_by_upc(&self, upc: &str) -> Result<AlbumDetail> {
        let clean = sanitize_path_token(upc)?;
        let v = self.rest_get(&format!("album/upc:{clean}"), &[]).await?;
        parse_album_detail(&v)
    }

    pub async fn get_artist(&self, artist_id: u64) -> Result<ArtistDetail> {
        let v = self.rest_get(&format!("artist/{artist_id}"), &[]).await?;
        parse_artist_detail(&v)
    }

    pub async fn search_tracks(
        &self,
        query: &str,
        order: SearchOrder,
        index: u32,
        limit: u32,
    ) -> Result<SearchPage<TrackSummary>> {
        let v = self
            .rest_get(
                "search/track",
                &[
                    ("q", query.to_owned()),
                    ("order", order.as_str().to_owned()),
                    ("index", index.to_string()),
                    ("limit", limit.clamp(1, 100).to_string()),
                ],
            )
            .await?;
        parse_search_page(&v, parse_track_summary)
    }

    pub async fn search_albums(
        &self,
        query: &str,
        order: SearchOrder,
        index: u32,
        limit: u32,
    ) -> Result<SearchPage<AlbumSummary>> {
        let v = self
            .rest_get(
                "search/album",
                &[
                    ("q", query.to_owned()),
                    ("order", order.as_str().to_owned()),
                    ("index", index.to_string()),
                    ("limit", limit.clamp(1, 100).to_string()),
                ],
            )
            .await?;
        parse_search_page(&v, parse_album_summary)
    }

    pub async fn search_artists(
        &self,
        query: &str,
        order: SearchOrder,
        index: u32,
        limit: u32,
    ) -> Result<SearchPage<ArtistSummary>> {
        let v = self
            .rest_get(
                "search/artist",
                &[
                    ("q", query.to_owned()),
                    ("order", order.as_str().to_owned()),
                    ("index", index.to_string()),
                    ("limit", limit.clamp(1, 100).to_string()),
                ],
            )
            .await?;
        parse_search_page(&v, parse_artist_summary)
    }

    pub async fn advanced_search(
        &self,
        filter: &AdvancedSearchFilter,
        limit: u32,
    ) -> Result<SearchPage<TrackSummary>> {
        let query = filter.to_query_string();
        if query.is_empty() {
            return Err(DeezerError::InvalidParameter {
                message: "empty search filter".to_owned(),
            });
        }
        self.search_tracks(&query, SearchOrder::Ranking, 0, limit)
            .await
    }

    /// Resolves a Deezer track ID from artist/track/album metadata (mirrors `deemix` fallback stages).
    pub async fn find_track_by_metadata(
        &self,
        artist: &str,
        track: &str,
        album: Option<&str>,
    ) -> Result<Option<TrackSummary>> {
        let norm = |s: &str| s.replace('–', "-").replace('’', "'");
        let artist = norm(artist);
        let track = norm(track);

        if let Some(alb) = album {
            let res = self
                .advanced_search(
                    &AdvancedSearchFilter {
                        artist: Some(artist.clone()),
                        track: Some(track.clone()),
                        album: Some(norm(alb)),
                        ..Default::default()
                    },
                    5,
                )
                .await?;
            if let Some(hit) = res.data.into_iter().next() {
                return Ok(Some(hit));
            }
        }

        let res = self
            .advanced_search(
                &AdvancedSearchFilter {
                    artist: Some(artist.clone()),
                    track: Some(track.clone()),
                    ..Default::default()
                },
                5,
            )
            .await?;
        if let Some(hit) = res.data.into_iter().next() {
            return Ok(Some(hit));
        }

        // Fallback: strip parenthetical version `(Remastered)` or ` - Live` suffix.
        let stripped = track
            .split_once('(')
            .map(|(head, _)| head.trim())
            .or_else(|| track.split_once(" - ").map(|(head, _)| head.trim()))
            .filter(|s| !s.is_empty() && *s != track.as_str());
        if let Some(base_track) = stripped {
            let res = self
                .advanced_search(
                    &AdvancedSearchFilter {
                        artist: Some(artist),
                        track: Some(base_track.to_owned()),
                        ..Default::default()
                    },
                    5,
                )
                .await?;
            return Ok(res.data.into_iter().next());
        }
        Ok(None)
    }

    // ---- Gateway JSON-RPC API (HTTPS-only `gw-light.php`) ----

    async fn gw_call(&self, method: &str, mut args: Value) -> Result<Value> {
        let mut csrf_refreshed = false;
        let mut fallback_hops = 0usize;

        loop {
            let csrf = if method == "deezer.getUserData" {
                "null".to_owned()
            } else {
                let existing = self.session.read().await.csrf_token.clone();
                match existing {
                    Some(tok) => tok,
                    None => self.refresh_csrf_token().await?,
                }
            };

            let mut url =
                Url::parse(&self.config.gw_url).map_err(|e| DeezerError::InvalidParameter {
                    message: e.to_string(),
                })?;
            url.query_pairs_mut()
                .append_pair("api_version", "1.0")
                .append_pair("api_token", &csrf)
                .append_pair("input", "3")
                .append_pair("method", method);

            let body = Bytes::from(serde_json::to_vec(&args).map_err(|e| {
                DeezerError::InvalidParameter {
                    message: e.to_string(),
                }
            })?);

            let resp_val = run_with_retry(&self.config.retry, None, || {
                let url = url.clone();
                let body = body.clone();
                async move {
                    let (cookie_header, accept_lang) = {
                        let s = self.session.read().await;
                        (s.cookie_header(), s.accept_language.clone())
                    };
                    let mut req = HttpRequest::post_json(url, body, self.config.max_json_bytes);
                    req.cookie_header = cookie_header;
                    req.timeout = self.config.request_timeout;
                    if let Some(lang) = accept_lang {
                        req.headers.push(("Accept-Language".to_owned(), lang));
                    }
                    let resp = self.transport.send(req).await?;
                    if !resp.set_cookies.is_empty() {
                        self.session
                            .write()
                            .await
                            .absorb_set_cookies(&resp.set_cookies);
                    }
                    if resp.status.as_u16() == 429 || resp.status.is_server_error() {
                        return Err(DeezerError::RateLimited);
                    }
                    if !resp.status.is_success() {
                        return Err(DeezerError::Api {
                            code: i64::from(resp.status.as_u16()),
                            message: format!("gateway HTTP {}", resp.status.as_u16()),
                        });
                    }
                    serde_json::from_slice::<Value>(&resp.body)
                        .map_err(|e| DeezerError::InvalidResponse(e.to_string()))
                }
            })
            .await?;

            if gw_has_error(&resp_val["error"]) {
                let err_obj = &resp_val["error"];
                let is_csrf = err_obj.get("GATEWAY_ERROR").and_then(Value::as_str)
                    == Some("invalid api token")
                    || err_obj.get("VALID_TOKEN_REQUIRED").and_then(Value::as_str)
                        == Some("Invalid CSRF token");
                if is_csrf && !csrf_refreshed && method != "deezer.getUserData" {
                    csrf_refreshed = true;
                    self.refresh_csrf_token().await?;
                    continue;
                }
                if let Some(fb) = resp_val["payload"]["FALLBACK"].as_object()
                    && fallback_hops < MAX_FALLBACK_HOPS
                {
                    fallback_hops += 1;
                    if let Some(map) = args.as_object_mut() {
                        for (k, v) in fb {
                            map.insert(k.clone(), v.clone());
                        }
                    }
                    continue;
                }
                return Err(DeezerError::Api {
                    code: -1,
                    message: format!("gateway method {method} failed: {err_obj}"),
                });
            }

            if method == "deezer.getUserData"
                && let Some(tok) = resp_val["results"]["checkForm"].as_str()
                && !tok.is_empty()
            {
                self.session.write().await.csrf_token = Some(tok.to_owned());
            }
            return Ok(resp_val["results"].clone());
        }
    }

    async fn refresh_csrf_token(&self) -> Result<String> {
        let mut url =
            Url::parse(&self.config.gw_url).map_err(|e| DeezerError::InvalidParameter {
                message: e.to_string(),
            })?;
        url.query_pairs_mut()
            .append_pair("api_version", "1.0")
            .append_pair("api_token", "null")
            .append_pair("input", "3")
            .append_pair("method", "deezer.getUserData");

        let (cookie_header, accept_lang) = {
            let s = self.session.read().await;
            (s.cookie_header(), s.accept_language.clone())
        };
        let mut req =
            HttpRequest::post_json(url, Bytes::from_static(b"{}"), self.config.max_json_bytes);
        req.cookie_header = cookie_header;
        req.timeout = self.config.request_timeout;
        if let Some(lang) = accept_lang {
            req.headers.push(("Accept-Language".to_owned(), lang));
        }
        let resp = self.transport.send(req).await?;
        if !resp.set_cookies.is_empty() {
            self.session
                .write()
                .await
                .absorb_set_cookies(&resp.set_cookies);
        }
        let val: Value = serde_json::from_slice(&resp.body)
            .map_err(|e| DeezerError::InvalidResponse(e.to_string()))?;
        let token = val["results"]["checkForm"]
            .as_str()
            .filter(|s| !s.is_empty())
            .ok_or(DeezerError::NotLoggedIn)?
            .to_owned();
        self.session.write().await.csrf_token = Some(token.clone());
        Ok(token)
    }

    /// Fetches enriched gateway track data (`song.getData`).
    pub async fn gw_get_track(&self, track_id: u64) -> Result<TrackDetail> {
        let v = self
            .gw_call("song.getData", json!({ "SNG_ID": track_id }))
            .await?;
        parse_gw_track(&v)
    }

    /// Fetches a batch of tracks via `song.getListData`.
    ///
    /// Fixes `deemix`'s `sng_ids[0] !== 0` bug by checking each `sng_ids[i]` individually.
    pub async fn gw_get_tracks(&self, track_ids: &[u64]) -> Result<Vec<Option<TrackDetail>>> {
        if track_ids.is_empty() {
            return Ok(Vec::new());
        }
        let v = self
            .gw_call("song.getListData", json!({ "SNG_IDS": track_ids }))
            .await?;
        let data = v["data"]
            .as_array()
            .ok_or_else(|| DeezerError::InvalidResponse("missing data array".to_owned()))?;
        let mut out = Vec::with_capacity(track_ids.len());
        let mut cursor = 0usize;
        for &id in track_ids {
            if id == 0 {
                out.push(None);
            } else if let Some(item) = data.get(cursor) {
                cursor += 1;
                out.push(Some(parse_gw_track(item)?));
            } else {
                out.push(None);
            }
        }
        Ok(out)
    }

    /// Fetches all tracks for an album via `song.getListByAlbum` in $O(n)$ time.
    pub async fn gw_get_album_tracks(&self, album_id: u64) -> Result<Vec<TrackDetail>> {
        let v = self
            .gw_call(
                "song.getListByAlbum",
                json!({ "ALB_ID": album_id, "nb": -1 }),
            )
            .await?;
        let data = v["data"]
            .as_array()
            .ok_or_else(|| DeezerError::InvalidResponse("missing data array".to_owned()))?;
        let mut out = Vec::with_capacity(data.len());
        for (idx, item) in data.iter().enumerate() {
            let mut detail = parse_gw_track(item)?;
            if detail.track_number == 0 {
                detail.track_number = u32::try_from(idx + 1).unwrap_or(u32::MAX);
            }
            out.push(detail);
        }
        Ok(out)
    }

    // ---- Media URL resolution & streaming download ----

    /// Requests signed media stream URLs from `media.deezer.com/v1/get_url`.
    pub async fn get_track_url(
        &self,
        track_token: &str,
        format: TrackFormat,
    ) -> Result<Option<Url>> {
        let profile = self
            .session
            .read()
            .await
            .current_profile()
            .cloned()
            .ok_or(DeezerError::NotLoggedIn)?;
        if !profile.can_stream(format) {
            return Err(DeezerError::WrongLicense {
                format: format.wire_name().to_owned(),
            });
        }
        if profile.license_token.is_empty() {
            return Err(DeezerError::NotLoggedIn);
        }

        let url =
            Url::parse(&self.config.media_url).map_err(|e| DeezerError::InvalidParameter {
                message: e.to_string(),
            })?;
        let payload = Bytes::from(
            serde_json::to_vec(&json!({
                "license_token": profile.license_token,
                "media": [{
                    "type": "FULL",
                    "formats": [{
                        "cipher": "BF_CBC_STRIPE",
                        "format": format.wire_name(),
                    }]
                }],
                "track_tokens": [track_token],
            }))
            .map_err(|e| DeezerError::InvalidParameter {
                message: e.to_string(),
            })?,
        );

        let resp_val = run_with_retry(&self.config.retry, None, || {
            let url = url.clone();
            let payload = payload.clone();
            async move {
                let (cookie_header, accept_lang) = {
                    let s = self.session.read().await;
                    (s.cookie_header(), s.accept_language.clone())
                };
                let mut req = HttpRequest::post_json(url, payload, self.config.max_json_bytes);
                req.cookie_header = cookie_header;
                req.timeout = self.config.request_timeout;
                if let Some(lang) = accept_lang {
                    req.headers.push(("Accept-Language".to_owned(), lang));
                }
                let resp = self.transport.send(req).await?;
                if resp.status.as_u16() == 429 || resp.status.is_server_error() {
                    return Err(DeezerError::RateLimited);
                }
                if !resp.status.is_success() {
                    return Err(DeezerError::Api {
                        code: i64::from(resp.status.as_u16()),
                        message: format!("media endpoint HTTP {}", resp.status.as_u16()),
                    });
                }
                serde_json::from_slice::<Value>(&resp.body)
                    .map_err(|e| DeezerError::InvalidResponse(e.to_string()))
            }
        })
        .await?;

        let Some(first) = resp_val["data"].as_array().and_then(|a| a.first()) else {
            return Ok(None);
        };
        if let Some(errs) = first["errors"].as_array()
            && let Some(first_err) = errs.first()
        {
            let code = first_err["code"].as_i64().unwrap_or(-1);
            if code == 2002 {
                return Err(DeezerError::WrongGeolocation {
                    country: profile.country,
                });
            }
            let message = first_err["message"]
                .as_str()
                .unwrap_or("media error")
                .to_owned();
            return Err(DeezerError::Api { code, message });
        }
        let media_url = first["media"]
            .as_array()
            .and_then(|m| m.first())
            .and_then(|m| m["sources"].as_array())
            .and_then(|s| s.first())
            .and_then(|s| s["url"].as_str());
        match media_url {
            Some(raw) => {
                let parsed = Url::parse(raw)
                    .map_err(|e| DeezerError::InvalidResponse(format!("bad media url: {e}")))?;
                Ok(Some(parsed))
            }
            None => Ok(None),
        }
    }

    /// Selects the highest available format at or below `options.preferred_format`, following
    /// track fallback chains when permitted.
    pub async fn resolve_download_target(
        &self,
        track: &TrackDetail,
        options: &DownloadOptions,
    ) -> Result<(TrackDetail, TrackFormat, Url)> {
        let formats: &[TrackFormat] = if options.fallback_bitrate {
            options.preferred_format.fallback_chain()
        } else {
            std::slice::from_ref(&options.preferred_format)
        };

        let mut last_license_err = None;
        let mut last_geo_err = None;

        for &fmt in formats {
            let mut current = track.clone();
            for hop in 0..=MAX_FALLBACK_HOPS {
                if current.filesize_for(fmt) > 0 || fmt == TrackFormat::Mp3Misc {
                    match self.get_track_url(&current.track_token, fmt).await {
                        Ok(Some(url)) => return Ok((current, fmt, url)),
                        Ok(None) => {}
                        Err(err @ DeezerError::WrongLicense { .. }) => {
                            last_license_err = Some(err);
                            break;
                        }
                        Err(err @ DeezerError::WrongGeolocation { .. }) => {
                            last_geo_err = Some(err);
                        }
                        Err(err) => return Err(err),
                    }
                }
                if hop < MAX_FALLBACK_HOPS
                    && let Some(fb_id) = current.fallback_id
                    && fb_id != 0
                    && fb_id != current.id
                {
                    current = self.gw_get_track(fb_id).await?;
                } else {
                    break;
                }
            }
        }

        if let Some(err) = last_license_err {
            return Err(err);
        }
        if let Some(err) = last_geo_err {
            return Err(err);
        }
        Err(DeezerError::PreferredBitrateNotFound {
            track_id: track.id.to_string(),
        })
    }

    /// Streams and decrypts a track directly into `writer` using a fixed 6 KiB staging buffer.
    pub async fn download_track_to_writer<W, P>(
        &self,
        track: &TrackDetail,
        options: &DownloadOptions,
        writer: &mut W,
        cancel: Option<&watch::Receiver<bool>>,
        mut on_progress: P,
    ) -> Result<DownloadResult>
    where
        W: AsyncWrite + Unpin,
        P: FnMut(DownloadProgress),
    {
        let (resolved_track, format, url) = self.resolve_download_target(track, options).await?;
        let is_encrypted = url.path().contains("/mobile/") || url.path().contains("/media/");

        let mut req = HttpRequest::get(url, options.max_track_bytes);
        req.timeout = self.config.stream_idle_timeout;
        let mut stream = self.transport.send_stream(req).await?;
        if !stream.status.is_success() {
            return Err(DeezerError::Api {
                code: i64::from(stream.status.as_u16()),
                message: format!("media CDN HTTP {}", stream.status.as_u16()),
            });
        }
        if stream.content_length == Some(0) {
            return Err(DeezerError::DownloadEmpty);
        }

        let mut decoder = if is_encrypted {
            StripeDecoder::encrypted(resolved_track.id)
        } else {
            StripeDecoder::unencrypted()
        };

        let mut written = 0u64;
        let mut stage_buf: Vec<u8> = Vec::with_capacity(crate::crypto::STRIPE_SIZE);

        while let Some(chunk) = stream.next_chunk().await? {
            if cancel.is_some_and(|c| *c.borrow()) {
                return Err(DeezerError::Cancelled);
            }
            if chunk.is_empty() {
                continue;
            }
            stage_buf.clear();
            decoder.push::<DeezerError, _>(&chunk, |decoded| {
                stage_buf.extend_from_slice(decoded);
                Ok(())
            })?;
            if !stage_buf.is_empty() {
                written = written.saturating_add(stage_buf.len() as u64);
                if written > options.max_track_bytes {
                    return Err(DeezerError::SizeLimitExceeded {
                        limit_bytes: options.max_track_bytes,
                    });
                }
                writer.write_all(&stage_buf).await?;
                on_progress(DownloadProgress {
                    bytes_written: written,
                    total_bytes: stream.content_length,
                });
            }
        }

        stage_buf.clear();
        decoder.finish::<DeezerError, _>(|decoded| {
            stage_buf.extend_from_slice(decoded);
            Ok(())
        })?;
        if !stage_buf.is_empty() {
            written = written.saturating_add(stage_buf.len() as u64);
            if written > options.max_track_bytes {
                return Err(DeezerError::SizeLimitExceeded {
                    limit_bytes: options.max_track_bytes,
                });
            }
            writer.write_all(&stage_buf).await?;
            on_progress(DownloadProgress {
                bytes_written: written,
                total_bytes: stream.content_length,
            });
        }
        writer.flush().await?;

        if written == 0 {
            return Err(DeezerError::DownloadEmpty);
        }

        Ok(DownloadResult {
            track_id: resolved_track.id,
            format,
            bytes_written: written,
            path: None,
        })
    }

    /// Downloads and decrypts a track atomically via a `.part` temp file, cleaning up on error.
    pub async fn download_track_to_file<P>(
        &self,
        track: &TrackDetail,
        dest: &Path,
        options: &DownloadOptions,
        cancel: Option<&watch::Receiver<bool>>,
        on_progress: P,
    ) -> Result<DownloadResult>
    where
        P: FnMut(DownloadProgress),
    {
        if let Some(parent) = dest.parent() {
            tokio::fs::create_dir_all(parent).await?;
        }
        let part_path = sibling_part_path(dest);
        let mut file = tokio::fs::File::create(&part_path).await?;
        let outcome = self
            .download_track_to_writer(track, options, &mut file, cancel, on_progress)
            .await;
        match outcome {
            Ok(mut res) => {
                file.sync_all().await?;
                drop(file);
                tokio::fs::rename(&part_path, dest).await?;
                res.path = Some(dest.to_path_buf());
                Ok(res)
            }
            Err(err) => {
                drop(file);
                let _ = tokio::fs::remove_file(&part_path).await;
                Err(err)
            }
        }
    }

    /// Downloads album or artist artwork cleanly using async `metadata` (not `readFileSync`)
    /// and falling back to `1200x1200` if a larger size returns HTTP 404/403.
    pub async fn download_cover(
        &self,
        cover_md5: &str,
        size: ArtworkSize,
        dest: &Path,
        overwrite: bool,
    ) -> Result<Option<PathBuf>> {
        let md5 = sanitize_path_token(cover_md5)?;
        if !overwrite
            && let Ok(meta) = tokio::fs::metadata(dest).await
            && meta.len() > 0
        {
            return Ok(Some(dest.to_path_buf()));
        }

        let px = size.0;
        let sizes_to_try: &[u16] = if px > 1200 { &[px, 1200] } else { &[px] };
        let base = self.config.images_base.trim_end_matches('/');

        for &dim in sizes_to_try {
            let url = Url::parse(&format!("{base}/cover/{md5}/{dim}x{dim}-000000-80-0-0.jpg"))
                .map_err(|e| DeezerError::InvalidParameter {
                    message: e.to_string(),
                })?;
            let mut req = HttpRequest::get(url, self.config.max_cover_bytes);
            req.timeout = self.config.request_timeout;
            let resp = run_with_retry(&self.config.retry, None, || {
                let req = req.clone();
                async move {
                    let r = self.transport.send(req).await?;
                    if r.status.as_u16() == 429 || r.status.is_server_error() {
                        return Err(DeezerError::RateLimited);
                    }
                    Ok(r)
                }
            })
            .await?;

            if resp.status.is_success() && !resp.body.is_empty() {
                if let Some(parent) = dest.parent() {
                    tokio::fs::create_dir_all(parent).await?;
                }
                let part = sibling_part_path(dest);
                if let Err(err) = tokio::fs::write(&part, &resp.body).await {
                    let _ = tokio::fs::remove_file(&part).await;
                    return Err(err.into());
                }
                tokio::fs::rename(&part, dest).await?;
                return Ok(Some(dest.to_path_buf()));
            }
            if resp.status.as_u16() != 404 && resp.status.as_u16() != 403 {
                return Ok(None);
            }
        }
        Ok(None)
    }
}

fn sibling_part_path(dest: &Path) -> PathBuf {
    let mut os = dest.as_os_str().to_os_string();
    os.push(".part");
    PathBuf::from(os)
}

fn sanitize_path_token(raw: &str) -> Result<&str> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 128
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return Err(DeezerError::InvalidParameter {
            message: "invalid identifier token".to_owned(),
        });
    }
    Ok(trimmed)
}

fn gw_has_error(val: &Value) -> bool {
    match val {
        Value::Null => false,
        Value::Array(a) => !a.is_empty(),
        Value::Object(m) => !m.is_empty(),
        Value::Bool(b) => *b,
        Value::String(s) => !s.is_empty(),
        Value::Number(_) => true,
    }
}

fn check_rest_error(val: &Value) -> Result<()> {
    let Some(err) = val.get("error").filter(|v| !v.is_null()) else {
        return Ok(());
    };
    let code = err.get("code").and_then(Value::as_i64).unwrap_or(-1);
    let message = err
        .get("message")
        .and_then(Value::as_str)
        .unwrap_or("unknown Deezer API error")
        .to_owned();
    match code {
        4 | 700 => Err(DeezerError::RateLimited),
        300 => Err(DeezerError::NotLoggedIn),
        500 | 501 | 600 => Err(DeezerError::InvalidParameter { message }),
        800 => Err(DeezerError::NotFound),
        _ => Err(DeezerError::Api { code, message }),
    }
}

fn json_u64(v: &Value) -> Option<u64> {
    v.as_u64()
        .or_else(|| v.as_i64().and_then(|n| u64::try_from(n).ok()))
        .or_else(|| v.as_str().and_then(|s| s.trim().parse::<u64>().ok()))
}

fn json_u32(v: &Value) -> Option<u32> {
    json_u64(v).and_then(|n| u32::try_from(n).ok())
}

fn json_i64(v: &Value) -> Option<i64> {
    v.as_i64()
        .or_else(|| v.as_str().and_then(|s| s.trim().parse::<i64>().ok()))
}

fn json_bool(v: &Value) -> bool {
    v.as_bool()
        .or_else(|| v.as_i64().map(|n| n != 0))
        .or_else(|| {
            v.as_str()
                .map(|s| s == "1" || s.eq_ignore_ascii_case("true"))
        })
        .unwrap_or(false)
}

fn parse_search_page<T>(v: &Value, f: fn(&Value) -> Result<T>) -> Result<SearchPage<T>> {
    let arr = v["data"]
        .as_array()
        .ok_or_else(|| DeezerError::InvalidResponse("missing search data array".to_owned()))?;
    let mut data = Vec::with_capacity(arr.len());
    for item in arr {
        data.push(f(item)?);
    }
    let total = json_u64(&v["total"]).unwrap_or(data.len() as u64);
    Ok(SearchPage { data, total })
}

fn parse_artist_summary(v: &Value) -> Result<ArtistSummary> {
    Ok(ArtistSummary {
        id: json_u64(&v["id"])
            .ok_or_else(|| DeezerError::InvalidResponse("artist missing id".to_owned()))?,
        name: v["name"].as_str().unwrap_or_default().to_owned(),
        picture_md5: v["md5_image"].as_str().map(str::to_owned),
    })
}

fn parse_artist_detail(v: &Value) -> Result<ArtistDetail> {
    Ok(ArtistDetail {
        id: json_u64(&v["id"])
            .ok_or_else(|| DeezerError::InvalidResponse("artist missing id".to_owned()))?,
        name: v["name"].as_str().unwrap_or_default().to_owned(),
        nb_album: json_u32(&v["nb_album"]).unwrap_or(0),
        nb_fan: json_u64(&v["nb_fan"]).unwrap_or(0),
        picture_md5: v["md5_image"].as_str().map(str::to_owned),
    })
}

fn parse_album_summary(v: &Value) -> Result<AlbumSummary> {
    let artist = if v.get("artist").is_some_and(Value::is_object) {
        Some(parse_artist_summary(&v["artist"])?)
    } else {
        None
    };
    Ok(AlbumSummary {
        id: json_u64(&v["id"])
            .ok_or_else(|| DeezerError::InvalidResponse("album missing id".to_owned()))?,
        title: v["title"].as_str().unwrap_or_default().to_owned(),
        record_type: v["record_type"].as_str().map(str::to_owned),
        release_date: v["release_date"].as_str().map(str::to_owned),
        cover_md5: v["md5_image"].as_str().map(str::to_owned),
        artist,
        nb_tracks: json_u32(&v["nb_tracks"]),
    })
}

fn parse_album_detail(v: &Value) -> Result<AlbumDetail> {
    let artist = if v.get("artist").is_some_and(Value::is_object) {
        Some(parse_artist_summary(&v["artist"])?)
    } else {
        None
    };
    let genres = v["genres"]["data"]
        .as_array()
        .map(|arr| {
            arr.iter()
                .filter_map(|g| g["name"].as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default();
    Ok(AlbumDetail {
        id: json_u64(&v["id"])
            .ok_or_else(|| DeezerError::InvalidResponse("album missing id".to_owned()))?,
        title: v["title"].as_str().unwrap_or_default().to_owned(),
        upc: v["upc"].as_str().map(str::to_owned),
        label: v["label"].as_str().map(str::to_owned),
        record_type: v["record_type"].as_str().map(str::to_owned),
        release_date: v["release_date"].as_str().map(str::to_owned),
        cover_md5: v["md5_image"].as_str().map(str::to_owned),
        explicit_lyrics: json_bool(&v["explicit_lyrics"]),
        nb_tracks: json_u32(&v["nb_tracks"]).unwrap_or(0),
        duration_secs: json_u32(&v["duration"]).unwrap_or(0),
        artist,
        genres,
    })
}

fn parse_track_summary(v: &Value) -> Result<TrackSummary> {
    let artist = if v.get("artist").is_some_and(Value::is_object) {
        Some(parse_artist_summary(&v["artist"])?)
    } else {
        None
    };
    let album = if v.get("album").is_some_and(Value::is_object) {
        Some(parse_album_summary(&v["album"])?)
    } else {
        None
    };
    Ok(TrackSummary {
        id: json_u64(&v["id"])
            .ok_or_else(|| DeezerError::InvalidResponse("track missing id".to_owned()))?,
        title: v["title"].as_str().unwrap_or_default().to_owned(),
        duration_secs: json_u32(&v["duration"]).unwrap_or(0),
        explicit_lyrics: json_bool(&v["explicit_lyrics"]),
        isrc: v["isrc"].as_str().map(str::to_owned),
        track_position: json_u32(&v["track_position"]),
        disk_number: json_u32(&v["disk_number"]),
        artist,
        album,
    })
}

fn parse_gw_track(v: &Value) -> Result<TrackDetail> {
    let id = json_u64(&v["SNG_ID"])
        .ok_or_else(|| DeezerError::InvalidResponse("gateway track missing SNG_ID".to_owned()))?;
    let fallback_id = v["FALLBACK"]
        .as_object()
        .and_then(|fb| fb.get("SNG_ID"))
        .and_then(json_u64)
        .filter(|&n| n != 0);
    Ok(TrackDetail {
        id,
        title: v["SNG_TITLE"].as_str().unwrap_or_default().to_owned(),
        version: v["VERSION"]
            .as_str()
            .filter(|s| !s.is_empty())
            .map(str::to_owned),
        artist_id: json_u64(&v["ART_ID"]).unwrap_or(0),
        artist_name: v["ART_NAME"].as_str().unwrap_or_default().to_owned(),
        album_id: json_u64(&v["ALB_ID"]).unwrap_or(0),
        album_title: v["ALB_TITLE"].as_str().unwrap_or_default().to_owned(),
        album_cover_md5: v["ALB_PICTURE"]
            .as_str()
            .filter(|s| !s.is_empty())
            .map(str::to_owned),
        isrc: v["ISRC"]
            .as_str()
            .filter(|s| !s.is_empty())
            .map(str::to_owned),
        duration_secs: json_u32(&v["DURATION"]).unwrap_or(0),
        track_number: json_u32(&v["TRACK_NUMBER"]).unwrap_or(0),
        disk_number: json_u32(&v["DISK_NUMBER"]).unwrap_or(1),
        explicit_lyrics: json_bool(&v["EXPLICIT_LYRICS"]),
        release_date: v["PHYSICAL_RELEASE_DATE"]
            .as_str()
            .or_else(|| v["DIGITAL_RELEASE_DATE"].as_str())
            .filter(|s| !s.is_empty())
            .map(str::to_owned),
        gain: v["GAIN"]
            .as_str()
            .map(str::to_owned)
            .or_else(|| v["GAIN"].as_f64().map(|n| n.to_string())),
        fallback_id,
        track_token: v["TRACK_TOKEN"].as_str().unwrap_or_default().to_owned(),
        track_token_expire: json_i64(&v["TRACK_TOKEN_EXPIRE"]).unwrap_or(0),
        filesize_flac: json_u64(&v["FILESIZE_FLAC"]).unwrap_or(0),
        filesize_mp3_320: json_u64(&v["FILESIZE_MP3_320"]).unwrap_or(0),
        filesize_mp3_128: json_u64(&v["FILESIZE_MP3_128"]).unwrap_or(0),
        filesize_mp3_misc: json_u64(&v["FILESIZE_MP3_MISC"]).unwrap_or(0),
    })
}

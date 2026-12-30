use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::watch;
use weir_deezer::crypto::{STRIPE_SIZE, encrypt_striped_payload};
use weir_deezer::{
    ArtworkSize, ClientConfig, DeezerClient, DeezerError, DownloadOptions, HyperTransport,
    RetryPolicy, SearchOrder, TrackFormat,
};

struct FakeServer {
    base_url: String,
    _task: tokio::task::JoinHandle<()>,
}

async fn start_fake_server(
    handler: impl Fn(String, String, String, Vec<u8>) -> (u16, String, Vec<(String, String)>, Vec<u8>)
    + Send
    + Sync
    + 'static,
) -> FakeServer {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let handler = Arc::new(handler);
    let task = tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let handler = Arc::clone(&handler);
            tokio::spawn(async move {
                let mut raw = Vec::new();
                let mut buf = [0u8; 4096];
                let header_end = loop {
                    let Ok(n) = sock.read(&mut buf).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    raw.extend_from_slice(&buf[..n]);
                    if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                        break pos + 4;
                    }
                };
                let head = String::from_utf8_lossy(&raw[..header_end]).into_owned();
                let mut lines = head.lines();
                let req_line = lines.next().unwrap_or("");
                let mut parts = req_line.split_whitespace();
                let method = parts.next().unwrap_or("GET").to_owned();
                let path = parts.next().unwrap_or("/").to_owned();
                let mut content_len = 0usize;
                for line in lines {
                    if let Some((k, v)) = line.split_once(':')
                        && k.eq_ignore_ascii_case("content-length")
                    {
                        content_len = v.trim().parse().unwrap_or(0);
                    }
                }
                while raw.len() < header_end + content_len {
                    let Ok(n) = sock.read(&mut buf).await else {
                        return;
                    };
                    if n == 0 {
                        break;
                    }
                    raw.extend_from_slice(&buf[..n]);
                }
                let body = raw[header_end..(header_end + content_len).min(raw.len())].to_vec();
                let (status, ct, extra_headers, resp_body) = handler(method, path, head, body);
                let mut resp = format!(
                    "HTTP/1.1 {status} OK\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nConnection: close\r\n",
                    resp_body.len()
                );
                for (k, v) in extra_headers {
                    resp.push_str(&format!("{k}: {v}\r\n"));
                }
                resp.push_str("\r\n");
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.write_all(&resp_body).await;
            });
        }
    });
    FakeServer {
        base_url: format!("http://127.0.0.1:{port}"),
        _task: task,
    }
}

fn test_client(base_url: &str) -> DeezerClient {
    let transport = Arc::new(HyperTransport::for_loopback_tests().unwrap());
    DeezerClient::with_transport(
        transport,
        ClientConfig {
            api_base: format!("{base_url}/api"),
            gw_url: format!("{base_url}/ajax/gw-light.php"),
            media_url: format!("{base_url}/media/v1/get_url"),
            images_base: format!("{base_url}/images"),
            retry: RetryPolicy::fast_for_tests(3),
            ..ClientConfig::default()
        },
    )
}

#[tokio::test]
async fn strict_production_transport_refuses_plaintext_http_gateway() {
    let client = DeezerClient::new(ClientConfig {
        gw_url: "http://www.deezer.com/ajax/gw-light.php".to_owned(),
        retry: RetryPolicy::fast_for_tests(1),
        ..ClientConfig::default()
    })
    .unwrap();
    let err = client.login_via_arl("fake-arl-token", 0).await.unwrap_err();
    assert!(
        matches!(err, DeezerError::Transport(ref msg) if msg.contains("non-HTTPS")),
        "expected non-HTTPS transport refusal, got {err:?}"
    );
}

#[tokio::test]
async fn end_to_end_login_csrf_refresh_search_encrypted_flac_download_and_cover_fallback() {
    let track_id = 3_135_556u64;
    let mut plaintext_flac = Vec::with_capacity(STRIPE_SIZE * 2 + 2400);
    plaintext_flac.extend_from_slice(b"fLaC\x00\x00\x00\x22");
    while plaintext_flac.len() < STRIPE_SIZE * 2 + 2400 {
        plaintext_flac.push(((plaintext_flac.len() * 13 + 5) & 0xff) as u8);
    }
    let encrypted_flac = Arc::new(encrypt_striped_payload(track_id, &plaintext_flac));
    let csrf_expired_once = Arc::new(AtomicUsize::new(0));
    let search_rate_limited_once = Arc::new(AtomicUsize::new(0));
    let saw_accept_lang_en_us = Arc::new(AtomicUsize::new(0));

    let enc_ref = Arc::clone(&encrypted_flac);
    let csrf_ref = Arc::clone(&csrf_expired_once);
    let rl_ref = Arc::clone(&search_rate_limited_once);
    let lang_ref = Arc::clone(&saw_accept_lang_en_us);
    let base_holder = Arc::new(std::sync::OnceLock::<String>::new());
    let base_for_handler = Arc::clone(&base_holder);

    let server = start_fake_server(move |_method, path, headers, body| {
        if headers
            .to_ascii_lowercase()
            .contains("accept-language: en-us")
        {
            lang_ref.fetch_add(1, Ordering::SeqCst);
        }

        if path.starts_with("/ajax/gw-light.php") {
            if path.contains("method=deezer.getUserData") {
                if !headers.contains("arl=valid-test-arl") {
                    let body = json!({ "error": [], "results": { "USER": { "USER_ID": 0 } } });
                    return (
                        200,
                        "application/json".into(),
                        vec![],
                        body.to_string().into_bytes(),
                    );
                }
                let tok = if csrf_ref.load(Ordering::SeqCst) == 0 {
                    "csrf-stale"
                } else {
                    "csrf-fresh"
                };
                let body = json!({
                    "error": [],
                    "results": {
                        "checkForm": tok,
                        "USER": {
                            "USER_ID": 42,
                            "BLOG_NAME": "Justin",
                            "USER_PICTURE": "abc123",
                            "LOVEDTRACKS_ID": 777,
                            "MULTI_ACCOUNT": { "ENABLED": false, "IS_SUB_ACCOUNT": false },
                            "OPTIONS": {
                                "license_token": "lic-xyz",
                                "web_hq": true,
                                "web_lossless": true,
                                "license_country": "US"
                            },
                            "SETTING": { "global": { "language": "en-US" } }
                        }
                    }
                });
                return (
                    200,
                    "application/json".into(),
                    vec![(
                        "Set-Cookie".into(),
                        "sid=fake-sid-1; Path=/; HttpOnly".into(),
                    )],
                    body.to_string().into_bytes(),
                );
            }

            if path.contains("method=song.getData") {
                if path.contains("api_token=csrf-stale")
                    && csrf_ref.fetch_add(1, Ordering::SeqCst) == 0
                {
                    let body =
                        json!({ "error": { "GATEWAY_ERROR": "invalid api token" }, "results": {} });
                    return (
                        200,
                        "application/json".into(),
                        vec![],
                        body.to_string().into_bytes(),
                    );
                }
                let body = json!({
                    "error": [],
                    "results": {
                        "SNG_ID": track_id.to_string(),
                        "SNG_TITLE": "Harder, Better, Faster, Stronger",
                        "ART_ID": "27",
                        "ART_NAME": "Daft Punk",
                        "ALB_ID": "302127",
                        "ALB_TITLE": "Discovery",
                        "ALB_PICTURE": "2e018122cb56986277102d2041a592c8",
                        "ISRC": "GBDUW0000059",
                        "DURATION": "224",
                        "TRACK_NUMBER": "4",
                        "DISK_NUMBER": "1",
                        "TRACK_TOKEN": "tok-track-1",
                        "TRACK_TOKEN_EXPIRE": 9999999999i64,
                        "FILESIZE_FLAC": enc_ref.len().to_string(),
                        "FILESIZE_MP3_320": "8960000",
                        "FILESIZE_MP3_128": "3584000",
                        "FILESIZE_MP3_MISC": "0"
                    }
                });
                return (
                    200,
                    "application/json".into(),
                    vec![],
                    body.to_string().into_bytes(),
                );
            }

            if path.contains("method=song.getListData") {
                // Only returns non-zero track (tests fix for deemix's `sng_ids[0] !== 0` bug).
                let body = json!({
                    "error": [],
                    "results": {
                        "data": [{
                            "SNG_ID": track_id.to_string(),
                            "SNG_TITLE": "Harder, Better, Faster, Stronger",
                            "ART_ID": "27",
                            "ART_NAME": "Daft Punk",
                            "ALB_ID": "302127",
                            "ALB_TITLE": "Discovery",
                            "DURATION": "224",
                            "TRACK_NUMBER": "4",
                            "DISK_NUMBER": "1",
                            "TRACK_TOKEN": "tok-track-1",
                            "TRACK_TOKEN_EXPIRE": 9999999999i64,
                            "FILESIZE_FLAC": "1000",
                            "FILESIZE_MP3_320": "0",
                            "FILESIZE_MP3_128": "0",
                            "FILESIZE_MP3_MISC": "0"
                        }]
                    }
                });
                return (
                    200,
                    "application/json".into(),
                    vec![],
                    body.to_string().into_bytes(),
                );
            }
        }

        if path.starts_with("/api/search/track") {
            if rl_ref.fetch_add(1, Ordering::SeqCst) == 0 {
                let body = json!({ "error": { "code": 4, "message": "Quota limit exceeded" } });
                return (
                    200,
                    "application/json".into(),
                    vec![],
                    body.to_string().into_bytes(),
                );
            }
            let body = json!({
                "total": 1,
                "data": [{
                    "id": track_id,
                    "title": "Harder, Better, Faster, Stronger",
                    "duration": 224,
                    "explicit_lyrics": false,
                    "isrc": "GBDUW0000059",
                    "artist": { "id": 27, "name": "Daft Punk" },
                    "album": { "id": 302127, "title": "Discovery" }
                }]
            });
            return (
                200,
                "application/json".into(),
                vec![],
                body.to_string().into_bytes(),
            );
        }

        if path.starts_with("/media/v1/get_url") {
            let parsed: Value = serde_json::from_slice(&body).unwrap_or_default();
            let fmt = parsed["media"][0]["formats"][0]["format"]
                .as_str()
                .unwrap_or("FLAC");
            let base = base_for_handler.get().unwrap();
            let media_url = format!("{base}/media/encrypted/{track_id}.{fmt}");
            let body = json!({
                "data": [{
                    "media": [{ "sources": [{ "url": media_url }] }]
                }]
            });
            return (
                200,
                "application/json".into(),
                vec![],
                body.to_string().into_bytes(),
            );
        }

        if path.starts_with("/media/encrypted/") {
            return (200, "audio/flac".into(), vec![], enc_ref.as_ref().clone());
        }

        if path.starts_with("/images/cover/") {
            if path.contains("1500x1500") {
                return (404, "text/plain".into(), vec![], b"not found".to_vec());
            }
            if path.contains("1200x1200") {
                return (
                    200,
                    "image/jpeg".into(),
                    vec![],
                    b"\xff\xd8\xff\xe0fakejpeg".to_vec(),
                );
            }
        }

        (404, "text/plain".into(), vec![], b"unknown route".to_vec())
    })
    .await;
    base_holder.set(server.base_url.clone()).unwrap();

    let client = test_client(&server.base_url);

    // Invalid ARL rejected cleanly.
    assert!(matches!(
        client.login_via_arl("wrong-arl", 0).await,
        Err(DeezerError::NotLoggedIn)
    ));

    // Valid ARL logs in and parses profile + Accept-Language: en-US.
    let profile = client.login_via_arl("valid-test-arl", 0).await.unwrap();
    assert_eq!(profile.id, 42);
    assert!(profile.can_stream_lossless);
    assert_eq!(profile.country, "US");

    // Gateway call hits stale CSRF token once, transparently refreshes, and succeeds.
    let track = client.gw_get_track(track_id).await.unwrap();
    assert_eq!(track.title, "Harder, Better, Faster, Stronger");
    assert_eq!(csrf_expired_once.load(Ordering::SeqCst), 1);
    assert!(saw_accept_lang_en_us.load(Ordering::SeqCst) >= 1);

    // Batch fetch with leading 0 preserves subsequent tracks (fixes deemix bug).
    let batch = client.gw_get_tracks(&[0, track_id]).await.unwrap();
    assert_eq!(batch.len(), 2);
    assert!(batch[0].is_none());
    assert_eq!(batch[1].as_ref().unwrap().id, track_id);

    // Public search retries once on quota error (code 4) and succeeds.
    let page = client
        .search_tracks("daft punk", SearchOrder::Ranking, 0, 10)
        .await
        .unwrap();
    assert_eq!(page.total, 1);
    assert_eq!(page.data[0].id, track_id);
    assert_eq!(search_rate_limited_once.load(Ordering::SeqCst), 2);

    // Encrypted FLAC stream downloads atomically and decrypts byte-for-byte.
    let tmp = tempfile::tempdir().unwrap();
    let flac_path = tmp.path().join("04 - Harder Better Faster Stronger.flac");
    let mut progress_steps = Vec::new();
    let res = client
        .download_track_to_file(&track, &flac_path, &DownloadOptions::default(), None, |p| {
            progress_steps.push(p)
        })
        .await
        .unwrap();
    assert_eq!(res.format, TrackFormat::Flac);
    assert_eq!(res.bytes_written, plaintext_flac.len() as u64);
    assert!(!progress_steps.is_empty());
    let on_disk = tokio::fs::read(&flac_path).await.unwrap();
    assert_eq!(on_disk, plaintext_flac);

    // Cancellation removes `.part` cleanly without leaving partial files behind.
    let (cancel_tx, cancel_rx) = watch::channel(true);
    let _keep = cancel_tx;
    let cancelled_path = tmp.path().join("cancelled.flac");
    let err = client
        .download_track_to_file(
            &track,
            &cancelled_path,
            &DownloadOptions::default(),
            Some(&cancel_rx),
            |_| {},
        )
        .await
        .unwrap_err();
    assert!(matches!(err, DeezerError::Cancelled));
    assert!(!cancelled_path.exists());
    assert!(!tmp.path().join("cancelled.flac.part").exists());

    // Cover artwork falls back from 1500x1500 (404) to 1200x1200 (200).
    let cover_path = tmp.path().join("cover.jpg");
    let saved = client
        .download_cover(
            "2e018122cb56986277102d2041a592c8",
            ArtworkSize::clamped(1500),
            &cover_path,
            false,
        )
        .await
        .unwrap();
    assert_eq!(saved.as_deref(), Some(cover_path.as_path()));
    assert_eq!(
        tokio::fs::read(&cover_path).await.unwrap(),
        b"\xff\xd8\xff\xe0fakejpeg"
    );
}

#[tokio::test]
async fn license_fallback_geolocation_error_and_metadata_fallback_work() {
    let base_holder = Arc::new(std::sync::OnceLock::<String>::new());
    let base_for_handler = Arc::clone(&base_holder);

    let server = start_fake_server(move |_method, path, _headers, body| {
        if path.starts_with("/ajax/gw-light.php") && path.contains("method=deezer.getUserData") {
            let body = json!({
                "error": [],
                "results": {
                    "checkForm": "csrf-1",
                    "USER": {
                        "USER_ID": 7,
                        "BLOG_NAME": "HqOnly",
                        "USER_PICTURE": "",
                        "MULTI_ACCOUNT": { "ENABLED": false, "IS_SUB_ACCOUNT": false },
                        "OPTIONS": {
                            "license_token": "lic-hq",
                            "web_hq": true,
                            "web_lossless": false,
                            "license_country": "DE"
                        },
                        "SETTING": { "global": { "language": "de" } }
                    }
                }
            });
            return (200, "application/json".into(), vec![], body.to_string().into_bytes());
        }
        if path.starts_with("/media/v1/get_url") {
            let parsed: Value = serde_json::from_slice(&body).unwrap_or_default();
            let token = parsed["track_tokens"][0].as_str().unwrap_or("");
            if token == "geo-blocked-tok" {
                let body = json!({ "data": [{ "errors": [{ "code": 2002, "message": "geo" }] }] });
                return (200, "application/json".into(), vec![], body.to_string().into_bytes());
            }
            let base = base_for_handler.get().unwrap();
            let body = json!({
                "data": [{ "media": [{ "sources": [{ "url": format!("{base}/media/plain.mp3") }] }] }]
            });
            return (200, "application/json".into(), vec![], body.to_string().into_bytes());
        }
        if path.starts_with("/api/search/track") {
            if path.contains("Remastered") {
                let body = json!({ "total": 0, "data": [] });
                return (200, "application/json".into(), vec![], body.to_string().into_bytes());
            }
            let body = json!({
                "total": 1,
                "data": [{
                    "id": 999,
                    "title": "Digital Love",
                    "duration": 298,
                    "explicit_lyrics": false,
                    "artist": { "id": 27, "name": "Daft Punk" }
                }]
            });
            return (200, "application/json".into(), vec![], body.to_string().into_bytes());
        }
        (404, "text/plain".into(), vec![], b"not found".to_vec())
    })
    .await;
    base_holder.set(server.base_url.clone()).unwrap();

    let client = test_client(&server.base_url);
    client.login_via_arl("hq-only-arl", 0).await.unwrap();

    let sample_track = weir_deezer::TrackDetail {
        id: 100,
        title: "Sample".into(),
        version: None,
        artist_id: 1,
        artist_name: "Artist".into(),
        album_id: 2,
        album_title: "Album".into(),
        album_cover_md5: None,
        isrc: None,
        duration_secs: 180,
        track_number: 1,
        disk_number: 1,
        explicit_lyrics: false,
        release_date: None,
        gain: None,
        fallback_id: None,
        track_token: "ok-tok".into(),
        track_token_expire: 9_999_999_999,
        filesize_flac: 10_000,
        filesize_mp3_320: 5_000,
        filesize_mp3_128: 2_000,
        filesize_mp3_misc: 0,
    };

    // Without fallback, requesting FLAC on an HQ-only account returns WrongLicense.
    let err = client
        .resolve_download_target(
            &sample_track,
            &DownloadOptions {
                preferred_format: TrackFormat::Flac,
                fallback_bitrate: false,
                ..DownloadOptions::default()
            },
        )
        .await
        .unwrap_err();
    assert!(matches!(err, DeezerError::WrongLicense { .. }));

    // With fallback enabled, transparently drops to MP3_320.
    let (_, chosen_fmt, _) = client
        .resolve_download_target(&sample_track, &DownloadOptions::default())
        .await
        .unwrap();
    assert_eq!(chosen_fmt, TrackFormat::Mp3320);

    // Geolocation error (code 2002) surfaces cleanly.
    let mut geo_track = sample_track;
    geo_track.track_token = "geo-blocked-tok".into();
    let err = client
        .resolve_download_target(
            &geo_track,
            &DownloadOptions {
                preferred_format: TrackFormat::Mp3320,
                fallback_bitrate: false,
                ..DownloadOptions::default()
            },
        )
        .await
        .unwrap_err();
    assert!(matches!(err, DeezerError::WrongGeolocation { country } if country == "DE"));

    // Metadata search strips `(Remastered)` version suffix when full title misses.
    let found = client
        .find_track_by_metadata("Daft Punk", "Digital Love (Remastered)", None)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(found.id, 999);
}

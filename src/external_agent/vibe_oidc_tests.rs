//! Offline tests. Only synthetic credentials and an ephemeral loopback listener.
use super::{
    load_oidc_session_from_dir,
    oidc_refresh::{load, refresh, MAX_REFRESH_RESPONSE_BYTES, MIN_REFRESH_HEADROOM},
    BoundedZeroizingWriter, OidcJson, CREDENTIAL_FILE_LIMIT_BYTES, OIDC_ENTRY, OIDC_TOKENS_FILE,
};
use anyhow::{Context, Result};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use serde_json::{json, Value};
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};
use std::sync::{mpsc, Barrier};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const ACCESS: &str = "synthetic-original-access";
const REFRESH: &str = "synthetic+original&refresh=";
const CLIENT: &str = "client + test";
const SUBJECT: &str = "synthetic-user";
const ISSUER: &str = "https://auth.mistral.ai";
const NEW_ACCESS: &str = "synthetic-replacement-access";
const ROTATED: &str = "synthetic-rotated-refresh";

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn claims(exp: u64) -> Value {
    json!({"iss": ISSUER, "aud": CLIENT, "sub": SUBJECT, "exp": exp, "iat": exp.saturating_sub(900)})
}

fn jwt(header: Value, payload: Value) -> String {
    let header = URL_SAFE_NO_PAD.encode(header.to_string());
    let payload = URL_SAFE_NO_PAD.encode(payload.to_string());
    let signature = URL_SAFE_NO_PAD.encode("synthetic-signature");
    format!("{header}.{payload}.{signature}")
}

fn tokens() -> Value {
    json!({
        "version": 1, "issuer": ISSUER, "client_id": CLIENT, "subject": SUBJECT,
        "audience": "https://api.mistral.ai", "access_token": ACCESS, "expires_at": now()+3600,
        "id_token": jwt(json!({"alg": "RS256"}), claims(1)), "id_token_expires_at": 1, "refresh_token": REFRESH,
        "unknown": {"nested": [1, 2]}, "nonce": "preserve-me"
    })
}

fn fixture(document: &Value) -> Result<tempfile::TempDir> {
    let dir = tempfile::tempdir()?;
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700))?;
    let path = dir.path().join(OIDC_TOKENS_FILE);
    fs::write(&path, serde_json::to_vec_pretty(document)?)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    Ok(dir)
}

fn grant(claims: Value) -> Value {
    json!({"access_token": NEW_ACCESS, "refresh_token": ROTATED, "expires_in": 3600,
           "id_token": jwt(json!({"alg": "RS256"}), claims)})
}

// The scoped listener records every request, including accidental retries and
// redirects. Disconnecting the sender also stops it if the test unwinds.
fn mock(status: u16, body: &str, run: impl FnOnce(&str) -> Result<()>) -> Result<Vec<String>> {
    let listener = TcpListener::bind(("127.0.0.1", 0))?;
    listener.set_nonblocking(true)?;
    let endpoint = format!("http://{}/oauth2/token", listener.local_addr()?);
    std::thread::scope(|scope| {
        let (stop, done) = mpsc::channel::<()>();
        let server = scope.spawn(move || -> Result<Vec<String>> {
            let mut requests = Vec::new();
            loop {
                let (mut stream, _) = match listener.accept() {
                    Ok(pair) => pair,
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        if done.recv_timeout(Duration::from_millis(2)) != Err(mpsc::RecvTimeoutError::Timeout) {
                            return Ok(requests);
                        }
                        continue;
                    }
                    Err(error) => return Err(error.into()),
                };
                stream.set_nonblocking(false)?;
                stream.set_read_timeout(Some(Duration::from_secs(5)))?;
                stream.set_write_timeout(Some(Duration::from_secs(5)))?;
                let mut input = BufReader::new(&stream);
                let mut headers = String::new();
                while !headers.ends_with("\r\n\r\n") {
                    assert!(input.read_line(&mut headers)? > 0);
                }
                let headers = headers.to_ascii_lowercase();
                assert!(headers.starts_with("post /oauth2/token http/1.1\r\n"));
                assert!(headers.contains("content-type: application/x-www-form-urlencoded\r\n"));
                let length = headers.lines().find_map(|line| line.strip_prefix("content-length: "))
                    .context("missing request length")?.parse::<usize>()?;
                let mut request = vec![0; length];
                input.read_exact(&mut request)?;
                requests.push(String::from_utf8(request)?);
                write!(stream, "HTTP/1.1 {status} Test\r\nContent-Length: {}\r\nLocation: /oauth2/token\r\nConnection: close\r\n\r\n{body}", body.len())?;
            }
        });
        let result = run(&endpoint);
        drop(stop);
        let requests = server.join().unwrap()?;
        result?;
        Ok(requests)
    })
}

#[test]
fn fresh_skips_locks_and_http() -> Result<()> {
    let mut doc = tokens();
    doc["id_token_expires_at"] = json!(now() + 900);
    let dir = fixture(&doc)?;
    let requests = mock(400, "", |url| {
        let session = load(dir.path(), url)?.unwrap();
        assert!(session.is_fresh_at(now() as f64));
        Ok(())
    })?;
    assert!(requests.is_empty());
    assert_eq!(fs::read_dir(dir.path())?.count(), 1);
    Ok(())
}

#[test]
fn refreshes_either_expiry_and_preserves_envelope_and_redaction() -> Result<()> {
    for expired in ["expires_at", "id_token_expires_at"] {
        let mut inner = tokens();
        inner["id_token_expires_at"] = json!(now() + 900);
        inner[expired] = json!(1);
        let outer = json!({
            "version": 1, "other": ["keep"], "entries": {
                (OIDC_ENTRY): inner.to_string(), "sibling": "{ \"value\": true }"
            }
        });
        let dir = fixture(&outer)?;
        let path = dir.path().join(OIDC_TOKENS_FILE);
        let original = fs::metadata(&path)?;
        let start = now();
        let exp = start + 900;
        let response = grant(claims(exp));
        let requests = mock(200, &response.to_string(), |url| {
            let session = load(dir.path(), url)?.unwrap();
            assert!(session.is_fresh_at(now() as f64));
            assert!(!session.is_fresh_at((exp - 30) as f64));
            for token in [NEW_ACCESS, ROTATED, response["id_token"].as_str().unwrap()] {
                assert!(session
                    .redaction_tokens
                    .0
                    .iter()
                    .any(|value| value == token));
            }
            assert!(!session
                .redaction_tokens
                .0
                .iter()
                .any(|value| value == REFRESH));
            Ok(())
        })?;
        assert_eq!(requests.len(), 1);
        let form = url::form_urlencoded::parse(requests[0].as_bytes())
            .collect::<std::collections::BTreeMap<_, _>>();
        assert_eq!(form.len(), 4);
        assert!(form["client_id"] == "client + test" && form["refresh_token"] == REFRESH);
        assert!(
            form["grant_type"] == "refresh_token" && form["audience"] == "https://api.mistral.ai"
        );
        let meta = fs::metadata(&path)?;
        assert_eq!(meta.mode() & 0o7777, 0o600);
        assert_ne!(meta.ino(), original.ino());
        let stored: Value = serde_json::from_slice(&fs::read(path)?)?;
        let entry: Value = serde_json::from_str(stored["entries"][OIDC_ENTRY].as_str().unwrap())?;
        let expiry = entry["expires_at"].as_f64().unwrap();
        assert!(((start + 3600) as f64..(now() + 3601) as f64).contains(&expiry));
        assert_eq!(entry["id_token_expires_at"].as_f64(), Some(exp as f64));
        for key in ["access_token", "refresh_token", "id_token"] {
            inner[key] = response[key].clone();
        }
        for key in ["expires_at", "id_token_expires_at"] {
            inner[key] = entry[key].clone();
        }
        assert!(entry == inner);
        let mut expected = outer;
        expected["entries"][OIDC_ENTRY] = stored["entries"][OIDC_ENTRY].clone();
        assert!(stored == expected);
    }
    Ok(())
}

#[test]
fn concurrent_stale_callers_spend_one_grant() -> Result<()> {
    let dir = fixture(&tokens())?;
    let barrier = Barrier::new(4);
    let exp = now() + 900;
    let mut payload = claims(exp);
    payload["aud"] = json!([CLIENT]);
    payload["azp"] = json!(CLIENT);
    let requests = mock(200, &grant(payload).to_string(), |url| {
        std::thread::scope(|scope| {
            let callers: Vec<_> = (0..4)
                .map(|_| {
                    scope.spawn(|| {
                        barrier.wait();
                        load(dir.path(), url)
                    })
                })
                .collect();
            for caller in callers {
                let session = caller.join().unwrap()?.unwrap();
                assert!(session.is_fresh_at(now() as f64));
                assert!(session.redaction_tokens.0.iter().any(|s| s == ROTATED));
            }
            Ok(())
        })
    })?;
    assert_eq!(requests.len(), 1);
    let stored: Value = serde_json::from_slice(&fs::read(dir.path().join(OIDC_TOKENS_FILE))?)?;
    assert_eq!(stored["id_token_expires_at"].as_f64(), Some(exp as f64));
    for name in [".oidc_tokens.json.refresh.lock", ".oidc_tokens.json.lock"] {
        assert_eq!(fs::metadata(dir.path().join(name))?.mode() & 0o7777, 0o600);
    }
    Ok(())
}

#[test]
fn concurrent_rotation_without_id_is_saved_but_not_launchable() -> Result<()> {
    let original = tokens();
    let dir = fixture(&original)?;
    let path = dir.path().join(OIDC_TOKENS_FILE);
    let before = fs::metadata(&path)?;
    let body = json!({"access_token": NEW_ACCESS, "expires_in": 3600, "refresh_token": ROTATED});
    let barrier = Barrier::new(4);
    let requests = mock(200, &body.to_string(), |url| {
        std::thread::scope(|scope| {
            let callers: Vec<_> = (0..4)
                .map(|_| {
                    scope.spawn(|| {
                        // Synchronize after the stale read so every caller observes the same grant.
                        let snapshot = load_oidc_session_from_dir(dir.path());
                        barrier.wait();
                        refresh(
                            dir.path(),
                            url,
                            &snapshot?.unwrap().tokens,
                            Instant::now() + Duration::from_secs(5),
                        )
                    })
                })
                .collect();
            for caller in callers {
                assert!(caller.join().unwrap()?.is_none());
            }
            Ok(())
        })
    })?;
    assert_eq!(requests.len(), 1);
    let meta = fs::metadata(&path)?;
    assert_eq!(meta.mode() & 0o7777, 0o600);
    assert_ne!(before.ino(), meta.ino());
    let stored: Value = serde_json::from_slice(&fs::read(path)?)?;
    assert_eq!(stored["access_token"], NEW_ACCESS);
    assert_eq!(stored["refresh_token"], ROTATED);
    assert!(stored["expires_at"].as_f64().unwrap() > now() as f64);
    for key in ["id_token", "id_token_expires_at", "subject"] {
        assert_eq!(stored[key], original[key]);
    }
    Ok(())
}

#[test]
fn refresh_lock_respects_contended_and_expired_deadlines() -> Result<()> {
    let dir = fixture(&tokens())?;
    let snapshot = load_oidc_session_from_dir(dir.path())?.unwrap();
    let held = fs::File::create(dir.path().join(".oidc_tokens.json.refresh.lock"))?;
    held.set_permissions(fs::Permissions::from_mode(0o600))?;
    held.lock()?;
    let requests = mock(400, "", |url| {
        for timeout in [Duration::from_millis(120), Duration::ZERO] {
            if timeout.is_zero() {
                held.unlock()?;
            }
            let start = Instant::now();
            let error = refresh(dir.path(), url, &snapshot.tokens, start + timeout)
                .err()
                .context("expected lock timeout")?;
            let elapsed = start.elapsed();
            assert_eq!(error.to_string(), "timed out waiting for Vibe OIDC lock");
            // Allow for scheduling and error backtrace collection in debug builds.
            assert!(
                (timeout..Duration::from_secs(1)).contains(&elapsed),
                "{timeout:?} deadline took {elapsed:?}"
            );
            // Even with the first lock free, an expired caller must never reach the second.
            assert!(!dir.path().join(".oidc_tokens.json.lock").exists());
        }
        Ok(())
    })?;
    assert!(requests.is_empty());
    Ok(())
}

#[test]
fn stalled_endpoint_is_bounded_by_the_refresh_deadline() -> Result<()> {
    let dir = fixture(&tokens())?;
    let snapshot = load_oidc_session_from_dir(dir.path())?.unwrap();
    let path = dir.path().join(OIDC_TOKENS_FILE);
    let before = fs::read(&path)?;
    // Let the TCP handshake complete but never read or respond to the request.
    let listener = TcpListener::bind(("127.0.0.1", 0))?;
    listener.set_nonblocking(true)?;
    let endpoint = format!("http://{}/oauth2/token", listener.local_addr()?);
    let start = Instant::now();
    let result = refresh(
        dir.path(),
        &endpoint,
        &snapshot.tokens,
        start + Duration::from_millis(250),
    );
    let elapsed = start.elapsed();
    assert!(result.is_err());
    assert!(
        (Duration::from_millis(200)..Duration::from_secs(1)).contains(&elapsed),
        "{elapsed:?}"
    );
    listener.accept()?;
    assert_eq!(fs::read(path)?, before);
    Ok(())
}

#[test]
fn omitted_id_keeps_its_original_expiry_and_empty_rotation_keeps_refresh_token() -> Result<()> {
    let mut inner = tokens();
    inner["expires_at"] = json!(1);
    inner["id_token_expires_at"] = json!(now() + 900);
    inner.as_object_mut().unwrap().remove("audience");
    let dir = fixture(&json!({"entries": {(OIDC_ENTRY): inner}}))?;
    let body = json!({"access_token": NEW_ACCESS, "expires_in": 3600, "refresh_token": ""});
    let requests = mock(200, &body.to_string(), |url| {
        assert!(load(dir.path(), url)?.unwrap().is_fresh_at(now() as f64));
        Ok(())
    })?;
    assert_eq!(requests.len(), 1);
    assert!(!requests[0].contains("audience="));
    let stored: Value = serde_json::from_slice(&fs::read(dir.path().join(OIDC_TOKENS_FILE))?)?;
    let entry = &stored["entries"][OIDC_ENTRY];
    for key in ["id_token", "id_token_expires_at", "refresh_token"] {
        assert!(entry[key] == inner[key]);
    }
    Ok(())
}

#[test]
fn conflicting_nonces_block_access_only_refresh_before_exchange() -> Result<()> {
    let mut original = tokens();
    let exp = now() + 900;
    let mut previous = claims(exp);
    previous["nonce"] = json!("prior");
    original["nonce"] = json!("stored");
    original["expires_at"] = json!(1);
    original["id_token_expires_at"] = json!(exp);
    original["id_token"] = json!(jwt(json!({"alg": "RS256"}), previous));
    let dir = fixture(&original)?;
    let path = dir.path().join(OIDC_TOKENS_FILE);
    let before = fs::read(&path)?;
    let body = json!({"access_token": NEW_ACCESS, "expires_in": 3600, "refresh_token": ROTATED});
    let requests = mock(200, &body.to_string(), |url| {
        let error = load(dir.path(), url).err().context("expected refusal")?;
        assert_eq!(error.to_string(), "invalid Vibe OIDC ID token");
        Ok(())
    })?;
    assert!(requests.is_empty());
    assert_eq!(fs::read(path)?, before);
    Ok(())
}

#[test]
fn bounded_writer_refuses_overflow_without_growing_or_partially_writing() -> Result<()> {
    let mut writer = BoundedZeroizingWriter::new();
    let capacity = writer.buf.capacity();
    writer.write_all(&vec![b'x'; CREDENTIAL_FILE_LIMIT_BYTES - 1])?;
    let error = writer.write(b"xx").unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
    assert_eq!(writer.buf.len(), CREDENTIAL_FILE_LIMIT_BYTES - 1);
    writer.write_all(b"x")?;
    assert_eq!(writer.buf.capacity(), capacity);
    let oversized = OidcJson(json!("x".repeat(CREDENTIAL_FILE_LIMIT_BYTES)));
    assert!(oversized.serialize().is_err());
    let mut encoded = String::from("unchanged");
    assert!(oversized.encode_into(&mut encoded).is_err());
    assert_eq!(encoded, "unchanged");
    Ok(())
}

fn padded_store(mut inner: Value, base_len: usize) -> Result<tempfile::TempDir> {
    let mut doc = json!({"entries": {(OIDC_ENTRY): inner.to_string()}, "padding": ""});
    let entry = doc["entries"][OIDC_ENTRY].take();
    for key in ["access_token", "expires_at"] {
        inner.as_object_mut().unwrap().remove(key);
    }
    doc["entries"][OIDC_ENTRY] = json!(inner.to_string());
    doc["padding"] = json!("x".repeat(base_len - doc.to_string().len()));
    assert_eq!(doc.to_string().len(), base_len);
    doc["entries"][OIDC_ENTRY] = entry;
    fixture(&doc)
}

#[test]
fn bloated_store_is_refused_before_exchange() -> Result<()> {
    let requests = mock(200, &grant(claims(now() + 900)).to_string(), |url| {
        for base_len in [
            CREDENTIAL_FILE_LIMIT_BYTES - MIN_REFRESH_HEADROOM + 1,
            57_344,
            57 * 1024,
            64_000,
        ] {
            let dir = padded_store(tokens(), base_len)?;
            let path = dir.path().join(OIDC_TOKENS_FILE);
            let before = fs::read(&path)?;
            let inode = fs::metadata(&path)?.ino();
            assert!(load_oidc_session_from_dir(dir.path())?.is_some());
            let error = load(dir.path(), url).err().context("expected refusal")?;
            assert_eq!(
                error.to_string(),
                "insufficient space for Vibe OIDC refresh"
            );
            assert_eq!(fs::metadata(&path)?.ino(), inode);
            assert!(fs::read(path)? == before);
        }
        Ok(())
    })?;
    assert!(requests.is_empty());
    Ok(())
}

#[test]
fn rejects_one_byte_over_the_fixed_response_limit_even_with_spare_space() -> Result<()> {
    let dir = fixture(&tokens())?;
    let path = dir.path().join(OIDC_TOKENS_FILE);
    let before = fs::read(&path)?;
    let mut body = grant(claims(now() + 900)).to_string();
    body.push_str(&" ".repeat(MAX_REFRESH_RESPONSE_BYTES + 1 - body.len()));
    let requests = mock(200, &body, |url| {
        let error = load(dir.path(), url).err().context("expected refusal")?;
        assert_eq!(
            error.to_string(),
            "Vibe OIDC response exceeded refresh limits"
        );
        Ok(())
    })?;
    assert_eq!(requests.len(), 1);
    assert!(fs::read(path)? == before);
    Ok(())
}

#[test]
fn exact_headroom_persists_full_response_with_double_escaping() -> Result<()> {
    let base_len = CREDENTIAL_FILE_LIMIT_BYTES - MIN_REFRESH_HEADROOM;
    assert_eq!(base_len, 24_064);
    for extract_subject in [false, true] {
        let mut inner = tokens();
        let mut payload = claims(now() + 900);
        if extract_subject {
            inner["subject"] = Value::Null;
            inner["id_token"] = Value::Null;
            // Nearly fill the JWT with a subject that must also be stored separately.
            payload["sub"] = json!("\\".repeat(6000));
        }
        let dir = padded_store(inner, base_len)?;
        let mut response = grant(payload.clone());
        if !extract_subject {
            response["access_token"] = json!("");
            let remaining = MAX_REFRESH_RESPONSE_BYTES - response.to_string().len();
            response["access_token"] = json!("\\".repeat(remaining / 2));
        }
        let mut body = response.to_string();
        body.push_str(&" ".repeat(MAX_REFRESH_RESPONSE_BYTES - body.len()));
        assert_eq!(body.len(), 16 * 1024);
        let requests = mock(200, &body, |url| {
            assert!(load(dir.path(), url)?.is_some());
            Ok(())
        })?;
        assert_eq!(requests.len(), 1);
        let bytes = fs::read(dir.path().join(OIDC_TOKENS_FILE))?;
        assert!(bytes.len() <= CREDENTIAL_FILE_LIMIT_BYTES);
        let doc: Value = serde_json::from_slice(&bytes)?;
        let entry: Value = serde_json::from_str(doc["entries"][OIDC_ENTRY].as_str().unwrap())?;
        for key in ["access_token", "refresh_token", "id_token"] {
            assert!(entry[key] == response[key]);
        }
        assert!(entry["subject"] == payload["sub"]);
    }
    Ok(())
}

#[test]
fn invalid_issuer_or_missing_grant_never_contacts_endpoint() -> Result<()> {
    let requests = mock(400, "", |url| {
        for (key, value) in [
            ("issuer", url),
            ("issuer", "https://auth.mistral.ai.invalid"),
            ("issuer", "https://auth.mistral.ai/"),
            ("client_id", " "),
            ("refresh_token", ""),
        ] {
            let mut doc = tokens();
            doc[key] = json!(value);
            let dir = fixture(&doc)?;
            assert!(load(dir.path(), url).is_err());
        }
        Ok(())
    })?;
    assert!(requests.is_empty());
    Ok(())
}

#[test]
fn tightens_vibe_created_refresh_lock_on_the_same_inode() -> Result<()> {
    for mode in [0o644, 0o640, 0o664] {
        let dir = fixture(&tokens())?;
        let lock = dir.path().join(".oidc_tokens.json.refresh.lock");
        fs::write(&lock, "")?;
        fs::set_permissions(&lock, fs::Permissions::from_mode(mode))?;
        let before = fs::metadata(&lock)?;
        let requests = mock(200, &grant(claims(now() + 900)).to_string(), |url| {
            assert!(load(dir.path(), url)?.is_some());
            Ok(())
        })?;
        assert_eq!(requests.len(), 1);
        let after = fs::metadata(lock)?;
        assert_eq!(after.ino(), before.ino());
        assert_eq!(after.mode() & 0o7777, 0o600);
    }
    Ok(())
}

#[test]
fn refuses_unsafe_refresh_lock_modes_without_chmod_or_exchange() -> Result<()> {
    let requests = mock(400, "", |url| {
        for (dir_mode, mode) in [
            (0o700, 0o666),
            (0o755, 0o664),
            (0o755, 0o620),
            (0o700, 0o755),
            (0o700, 0o4600),
        ] {
            let dir = fixture(&tokens())?;
            fs::set_permissions(dir.path(), fs::Permissions::from_mode(dir_mode))?;
            let lock = dir.path().join(".oidc_tokens.json.refresh.lock");
            fs::write(&lock, "")?;
            fs::set_permissions(&lock, fs::Permissions::from_mode(mode))?;
            assert!(load(dir.path(), url).is_err());
            assert_eq!(fs::metadata(lock)?.mode() & 0o7777, mode);
        }
        Ok(())
    })?;
    assert!(requests.is_empty());
    Ok(())
}

#[test]
fn rejects_symlinks_or_unsafe_lock_permissions_before_exchange() -> Result<()> {
    let requests = mock(400, "", |url| {
        for name in [
            OIDC_TOKENS_FILE,
            ".oidc_tokens.json.refresh.lock",
            ".oidc_tokens.json.lock",
        ] {
            let dir = fixture(&tokens())?;
            let path = dir.path().join(name);
            let target = dir.path().join("target");
            if name == OIDC_TOKENS_FILE {
                fs::rename(&path, &target)?;
            } else {
                fs::write(&target, "")?;
                fs::set_permissions(&target, fs::Permissions::from_mode(0o600))?;
            }
            symlink(target, &path)?;
            assert!(load(dir.path(), url).is_err());
            assert!(path.is_symlink());
            if name == ".oidc_tokens.json.lock" {
                fs::remove_file(&path)?;
                fs::write(&path, "")?;
                fs::set_permissions(&path, fs::Permissions::from_mode(0o644))?;
                assert!(load(dir.path(), url).is_err());
            }
        }
        Ok(())
    })?;
    assert!(requests.is_empty());
    Ok(())
}

#[test]
fn failed_exchange_never_rewrites_or_discloses_secrets() -> Result<()> {
    let original = tokens();
    let id = original["id_token"].as_str().unwrap();
    let echoed = json!({"error": [ACCESS, REFRESH, id, NEW_ACCESS, ROTATED]}).to_string();
    let mut oversized = grant(claims(now() + 900)).to_string();
    oversized.push_str(&" ".repeat(CREDENTIAL_FILE_LIMIT_BYTES));
    let mut cases = vec![
        (400, echoed.clone()),
        (401, echoed.clone()),
        (307, echoed.clone()),
        (200, echoed.clone()),
        (200, format!("{{{echoed}")),
        (200, oversized),
        (200, grant(claims(1)).to_string()),
        (200, json!([NEW_ACCESS, 3600, ROTATED, id]).to_string()),
    ];
    let payload = claims(now() + 900);
    for field in ["exp", "iat"] {
        let mut missing = payload.clone();
        missing.as_object_mut().unwrap().remove(field);
        cases.push((200, grant(missing).to_string()));
    }
    for (key, value) in [
        ("exp", json!(REFRESH)),
        ("exp", json!(0)),
        ("iat", json!("invalid")),
        ("iat", json!(-1)),
        ("iat", json!(0)),
        ("iat", payload["exp"].clone()),
        ("iat", json!(payload["exp"].as_u64().unwrap() + 1)),
        ("nonce", json!("conflicting")),
        ("nonce", json!("")),
        ("nonce", json!(1)),
        ("iss", json!("https://invalid.example")),
        ("aud", json!("different-client")),
        ("aud", json!([])),
        ("aud", json!([CLIENT, 1])),
        ("sub", json!("other-user")),
        ("sub", json!(" ")),
    ] {
        let mut invalid = payload.clone();
        invalid[key] = value;
        cases.push((200, grant(invalid).to_string()));
    }
    for (aud, azp) in [
        (json!(CLIENT), Some(json!("other"))),
        (json!([CLIENT]), Some(json!("other"))),
        (json!([CLIENT, "other"]), None),
        (json!([CLIENT, "other"]), Some(json!("other"))),
        (json!(["other", CLIENT]), Some(json!(CLIENT))),
    ] {
        let mut invalid = payload.clone();
        invalid["aud"] = aud;
        if let Some(azp) = azp {
            invalid["azp"] = azp;
        }
        cases.push((200, grant(invalid).to_string()));
    }
    let valid = jwt(json!({"alg":"RS256"}), payload.clone());
    for invalid_id in [
        jwt(json!([]), payload.clone()),
        jwt(json!({}), payload.clone()),
        jwt(json!({"alg":"NoNe"}), payload),
        format!("%%%.{}", valid.split_once('.').unwrap().1),
        format!("{}.%%%", valid.rsplit_once('.').unwrap().0),
        format!("{valid}="),
        format!("{valid}.extra"),
        String::new(),
    ] {
        let mut invalid = grant(claims(now() + 900));
        invalid["id_token"] = json!(invalid_id);
        cases.push((200, invalid.to_string()));
    }
    for (key, value) in [
        ("access_token", json!(" ")),
        ("access_token", json!("short")),
        ("id_token", json!("header.%%%.signature")),
        ("expires_in", json!(0)),
        ("expires_in", json!(31_536_001)),
        ("expires_in", json!("NaN")),
    ] {
        let mut invalid = grant(claims(now() + 900));
        invalid[key] = value;
        cases.push((200, invalid.to_string()));
    }
    for (status, body) in cases {
        let dir = fixture(&tokens())?;
        let path = dir.path().join(OIDC_TOKENS_FILE);
        let before = fs::read(&path)?;
        let requests = mock(status, &body, |url| {
            let error = load(dir.path(), url).err().context("expected refusal")?;
            let message = format!("{error:?}");
            for secret in [ACCESS, REFRESH, id, NEW_ACCESS, ROTATED, &body] {
                assert!(!message.contains(secret));
            }
            Ok(())
        })?;
        assert_eq!(requests.len(), 1);
        assert!(fs::read(path)? == before);
        assert_eq!(fs::read_dir(dir.path())?.count(), 3);
    }
    Ok(())
}

#[test]
fn refresh_nonce_requires_consistent_evidence_and_allows_omission() -> Result<()> {
    for (stored, prior, returned, accepted, expected_requests) in [
        (Some("saved"), Some("old"), Some(json!("saved")), false, 0),
        (Some("saved"), Some("old"), Some(json!("old")), false, 0),
        (Some("saved"), Some("old"), None, false, 0),
        (Some(""), None, None, false, 0),
        (None, Some(" "), None, false, 0),
        (Some("same"), Some("same"), Some(json!("same")), true, 1),
        (Some("stored"), None, Some(json!("stored")), true, 1),
        (None, Some("prior"), Some(json!("prior")), true, 1),
        (None, Some("prior"), Some(json!("unexpected")), false, 1),
        (None, None, Some(json!("unexpected")), false, 1),
        (Some("stored"), None, Some(Value::Null), false, 1),
        (Some("stored"), None, None, true, 1),
        (None, Some("prior"), None, true, 1),
    ] {
        let mut original = tokens();
        original["nonce"] = json!(stored);
        let mut previous = claims(1);
        if let Some(prior) = prior {
            previous["nonce"] = json!(prior);
        }
        original["id_token"] = json!(jwt(json!({"alg": "RS256"}), previous));
        let dir = fixture(&original)?;
        let path = dir.path().join(OIDC_TOKENS_FILE);
        let before = fs::read(&path)?;
        let mut payload = claims(now() + 900);
        if let Some(returned) = returned {
            payload["nonce"] = returned;
        }
        let requests = mock(200, &grant(payload).to_string(), |url| {
            let result = load(dir.path(), url);
            if accepted {
                assert!(result?.is_some());
            } else {
                assert!(result.is_err());
                assert_eq!(fs::read(&path)?, before);
            }
            Ok(())
        })?;
        assert_eq!(requests.len(), expected_requests);
    }
    Ok(())
}

#[test]
fn rejects_inconsistent_or_malformed_prior_claims() -> Result<()> {
    for (key, value) in [
        ("iss", Some(json!("https://invalid.example"))),
        ("aud", Some(json!("other-client"))),
        ("aud", Some(json!([CLIENT, "other-client"]))),
        ("azp", Some(json!("other-client"))),
        ("sub", None),
        ("sub", Some(json!("different-subject"))),
        ("nonce", Some(Value::Null)),
    ] {
        let mut previous = claims(1);
        if let Some(value) = value {
            previous[key] = value;
        } else {
            previous.as_object_mut().unwrap().remove(key);
        }
        let mut original = tokens();
        original["id_token"] = json!(jwt(json!({"alg": "RS256"}), previous));
        let dir = fixture(&original)?;
        let path = dir.path().join(OIDC_TOKENS_FILE);
        let before = fs::read(&path)?;
        let requests = mock(200, &grant(claims(now() + 900)).to_string(), |url| {
            let error = load(dir.path(), url).err().context("expected refusal")?;
            assert_eq!(error.to_string(), "invalid Vibe OIDC ID token");
            Ok(())
        })?;
        assert!(requests.is_empty());
        assert!(fs::read(path)? == before);
    }
    Ok(())
}

#[test]
fn enforces_both_stored_subject_and_prior_id_subject() -> Result<()> {
    for field in ["subject", "id_token"] {
        let mut original = tokens();
        original.as_object_mut().unwrap().remove(field);
        let dir = fixture(&original)?;
        let path = dir.path().join(OIDC_TOKENS_FILE);
        let before = fs::read(&path)?;
        let mut payload = claims(now() + 900);
        payload["sub"] = json!("different-subject");
        let requests = mock(200, &grant(payload).to_string(), |url| {
            assert!(load(dir.path(), url).is_err());
            Ok(())
        })?;
        assert_eq!(requests.len(), 1);
        assert_eq!(fs::read(path)?, before);
    }
    for malformed in [json!(""), json!(" "), json!(123)] {
        for body in [
            grant(claims(now() + 900)).to_string(),
            json!({"access_token": NEW_ACCESS, "expires_in": 3600, "refresh_token": ROTATED})
                .to_string(),
        ] {
            let mut original = tokens();
            original["id_token"] = Value::Null;
            original["subject"] = malformed.clone();
            let dir = fixture(&original)?;
            let path = dir.path().join(OIDC_TOKENS_FILE);
            let before = fs::read(&path)?;
            let requests = mock(200, &body, |url| {
                assert!(load(dir.path(), url).is_err());
                Ok(())
            })?;
            assert!(requests.is_empty());
            assert_eq!(fs::read(path)?, before);
        }
    }
    Ok(())
}

#[test]
fn unwritable_directory_with_existing_locks_fails_before_exchange() -> Result<()> {
    let dir = fixture(&tokens())?;
    let path = dir.path().join(OIDC_TOKENS_FILE);
    let before = fs::read(&path)?;
    for name in [".oidc_tokens.json.refresh.lock", ".oidc_tokens.json.lock"] {
        let lock = dir.path().join(name);
        fs::write(&lock, "")?;
        fs::set_permissions(&lock, fs::Permissions::from_mode(0o600))?;
    }
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o500))?;
    let result = mock(200, &grant(claims(now() + 900)).to_string(), |url| {
        assert!(load(dir.path(), url).is_err());
        Ok(())
    });
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700))?;
    assert!(result?.is_empty());
    assert_eq!(fs::read(path)?, before);
    Ok(())
}

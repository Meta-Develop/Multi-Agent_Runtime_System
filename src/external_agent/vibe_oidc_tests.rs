//! Offline tests. Only synthetic credentials and an ephemeral loopback listener.
use super::{oidc_refresh::load, CREDENTIAL_FILE_LIMIT_BYTES, OIDC_ENTRY, OIDC_TOKENS_FILE};
use anyhow::{Context, Result};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use serde_json::{json, Value};
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};
use std::sync::{mpsc, Barrier};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const ACCESS: &str = "synthetic-original-access";
const REFRESH: &str = "synthetic+original&refresh=";
const ID: &str = "synthetic-original-id-token";
const NEW_ACCESS: &str = "synthetic-replacement-access";
const ROTATED: &str = "synthetic-rotated-refresh";

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn tokens() -> Value {
    json!({
        "version": 1, "issuer": "https://auth.mistral.ai", "client_id": "client + test",
        "audience": "https://api.mistral.ai", "access_token": ACCESS, "expires_at": now()+3600,
        "id_token": ID, "id_token_expires_at": 1, "refresh_token": REFRESH,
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
    let payload = URL_SAFE_NO_PAD.encode(claims.to_string());
    json!({"access_token": NEW_ACCESS, "refresh_token": ROTATED, "expires_in": 3600,
           "id_token": format!("e30.{payload}.synthetic-signature")})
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
        let response = grant(json!({"exp": exp}));
        let requests = mock(200, &response.to_string(), |url| {
            let session = load(dir.path(), url)?.unwrap();
            assert!(session.is_fresh_at(now() as f64));
            assert!(!session.is_fresh_at((exp - 30) as f64));
            for token in [NEW_ACCESS, ROTATED, response["id_token"].as_str().unwrap()] {
                assert!(session.redaction_tokens.iter().any(|value| value == token));
            }
            assert!(!session
                .redaction_tokens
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
    let requests = mock(200, &grant(json!({})).to_string(), |url| {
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
                assert!(session.redaction_tokens.iter().any(|s| s == ROTATED));
            }
            Ok(())
        })
    })?;
    assert_eq!(requests.len(), 1);
    let stored: Value = serde_json::from_slice(&fs::read(dir.path().join(OIDC_TOKENS_FILE))?)?;
    assert_eq!(stored["expires_at"], stored["id_token_expires_at"]);
    for name in [".oidc_tokens.json.refresh.lock", ".oidc_tokens.json.lock"] {
        assert_eq!(fs::metadata(dir.path().join(name))?.mode() & 0o7777, 0o600);
    }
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
            if name != OIDC_TOKENS_FILE {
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
    let echoed = json!({"error": [ACCESS, REFRESH, ID, NEW_ACCESS, ROTATED]}).to_string();
    let mut oversized = grant(json!({})).to_string();
    oversized.push_str(&" ".repeat(CREDENTIAL_FILE_LIMIT_BYTES));
    let omitted = json!({"access_token": NEW_ACCESS, "expires_in": 3600});
    let mut cases = vec![
        (400, echoed.clone()),
        (401, echoed.clone()),
        (307, echoed.clone()),
        (200, echoed.clone()),
        (200, format!("{{{echoed}")),
        (200, oversized),
        (200, omitted.to_string()),
        (200, grant(json!({"exp": 1})).to_string()),
        (200, grant(json!({"exp": REFRESH})).to_string()),
        (200, json!([NEW_ACCESS, 3600, ROTATED, ID]).to_string()),
    ];
    for (key, value) in [
        ("access_token", json!(" ")),
        ("access_token", json!("short")),
        ("id_token", json!("header.%%%.signature")),
        ("expires_in", json!(0)),
        ("expires_in", json!(31_536_001)),
        ("expires_in", json!("NaN")),
    ] {
        let mut invalid = grant(json!({}));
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
            for secret in [ACCESS, REFRESH, ID, NEW_ACCESS, ROTATED, &body] {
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

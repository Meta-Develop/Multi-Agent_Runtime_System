use std::fs;
use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::time::Instant;

use super::*;
use crate::account_authority::{resolve_socket_path, StoredAccountRegistry};

#[test]
fn disconnected_peer_preserves_authenticated_buffered_request() {
    use std::os::unix::io::AsRawFd;
    use std::os::unix::net::UnixListener;

    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("peer.sock");
    let listener = UnixListener::bind(&path).unwrap();
    let request =
        br#"{"protocolVersion":1,"requestId":"lost-reply","operation":"authority.describe"}"#;
    let mut client = UnixStream::connect(&path).unwrap();
    client
        .write_all(&(request.len() as u32).to_be_bytes())
        .unwrap();
    client.write_all(request).unwrap();
    drop(client);
    let (mut server, _) = listener.accept().unwrap();

    // Exercise SO_PEERCRED on Linux and getpeereid on BSD/Darwin after close;
    // buffered bytes must never substitute for an authenticated requester.
    let peer = super::super::peer::peer_credentials(server.as_raw_fd()).unwrap();
    assert!(super::super::peer::authorize_peer(
        peer,
        super::super::peer::effective_uid()
    ));
    let deadline = Instant::now() + Duration::from_secs(3);
    let received = read_request(&mut server, MAX_REQUEST_BYTES, deadline)
        .unwrap_or_else(|_| panic!("authenticated buffered request was discarded"));
    assert_eq!(received, request);
    assert_eq!(
        read_exact_deadline(&mut server, &mut [0; 1], deadline)
            .unwrap_err()
            .kind(),
        io::ErrorKind::UnexpectedEof
    );
}

#[test]
fn partial_request_cannot_extend_io_deadline() {
    let (mut server, mut client) = UnixStream::pair().unwrap();
    client.write_all(b"x").unwrap();
    let deadline = Instant::now() + Duration::from_millis(50);
    let mut body = [0; 2];
    assert_eq!(
        read_exact_deadline(&mut server, &mut body, deadline)
            .unwrap_err()
            .kind(),
        io::ErrorKind::TimedOut
    );
    assert_eq!(body[0], b'x');
    assert!(Instant::now() >= deadline);
}

#[test]
fn trickling_request_bytes_cannot_extend_io_deadline() {
    let (mut server, mut client) = UnixStream::pair().unwrap();
    let (stop, stopped) = std::sync::mpsc::channel();
    let writer = std::thread::spawn(move || {
        // Keep each inter-byte delay below the request deadline. The finite
        // bound also lets a regressed reader finish without leaking a worker.
        for _ in 0..120 {
            if client.write_all(b"x").is_err() {
                break;
            }
            if stopped.recv_timeout(Duration::from_millis(10))
                != Err(std::sync::mpsc::RecvTimeoutError::Timeout)
            {
                break;
            }
        }
    });
    let started = Instant::now();
    let deadline = started + Duration::from_millis(300);
    let mut body = [0; 128];
    let result = read_exact_deadline(&mut server, &mut body, deadline);
    let elapsed = started.elapsed();
    let _ = stop.send(());
    writer.join().unwrap();

    assert_eq!(result.unwrap_err().kind(), io::ErrorKind::TimedOut);
    assert_eq!(&body[..3], b"xxx", "multiple partial reads must occur");
    assert!(elapsed >= Duration::from_millis(300));
    assert!(elapsed < Duration::from_millis(900));
}

#[test]
fn backpressured_response_cannot_extend_io_deadline() {
    let (mut server, _client) = UnixStream::pair().unwrap();
    server.set_nonblocking(true).unwrap();
    loop {
        match server.write(&[0; 8192]) {
            Ok(written) => assert!(written > 0),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
            Err(error) => panic!("could not fill response buffer: {error}"),
        }
    }
    let deadline = Instant::now() + Duration::from_millis(50);
    assert_eq!(
        write_all_deadline(&mut server, b"x", deadline)
            .unwrap_err()
            .kind(),
        io::ErrorKind::TimedOut
    );
    assert!(Instant::now() >= deadline);
}

#[test]
fn connection_limit_refuses_excess_and_recovers_after_disconnect() {
    let directory = tempfile::tempdir().unwrap();
    fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let root = fs::canonicalize(directory.path()).unwrap();
    let context = AuthorityContext::new(StoredAccountRegistry::new(root.join("accounts.json")))
        .without_registry_fallback();
    let listener = listen(
        resolve_socket_path(root.join("authority.sock")).unwrap(),
        AuthorityServerConfig::new(context).unwrap(),
    )
    .unwrap();
    let mut idle = Vec::new();
    for _ in 0..MAX_ACTIVE_CONNECTIONS {
        idle.push(UnixStream::connect(listener.path()).unwrap());
        listener.accept_once().unwrap();
    }
    assert_eq!(
        listener.active_connections.load(Ordering::Acquire),
        MAX_ACTIVE_CONNECTIONS
    );
    let mut excess = UnixStream::connect(listener.path()).unwrap();
    excess
        .set_read_timeout(Some(Duration::from_secs(1)))
        .unwrap();
    listener.accept_once().unwrap();
    assert_eq!(excess.read(&mut [0; 1]).unwrap(), 0);
    assert_eq!(
        listener.active_connections.load(Ordering::Acquire),
        MAX_ACTIVE_CONNECTIONS
    );

    drop(idle);
    let deadline = Instant::now() + Duration::from_secs(3);
    while listener.active_connections.load(Ordering::Acquire) != 0 {
        assert!(
            Instant::now() < deadline,
            "connection permits were not released"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    let mut recovered = UnixStream::connect(listener.path()).unwrap();
    recovered
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let request = serde_json::to_vec(&serde_json::json!({
        "protocolVersion": 1,
        "requestId": "recovered",
        "operation": "authority.describe",
    }))
    .unwrap();
    recovered
        .write_all(&(request.len() as u32).to_be_bytes())
        .unwrap();
    recovered.write_all(&request).unwrap();
    listener.accept_once().unwrap();
    let mut size = [0; 4];
    recovered.read_exact(&mut size).unwrap();
    let mut response = vec![0; u32::from_be_bytes(size) as usize];
    recovered.read_exact(&mut response).unwrap();
    let response: serde_json::Value = serde_json::from_slice(&response).unwrap();
    assert_eq!(response["requestId"], "recovered");
    assert!(response["result"]["authorityId"].is_string());
}

#[test]
fn stalled_codex_probe_returns_failed_observation_within_socket_deadline() {
    use crate::model::{AuthKind, StoredAccountMaterial};
    use crate::providers::codex_cli::CodexCliAdapter;

    let directory = tempfile::tempdir().unwrap();
    fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let root = fs::canonicalize(directory.path()).unwrap();
    let data = root.join("data");
    fs::create_dir_all(&data).unwrap();
    let registry = StoredAccountRegistry::new(data.join("stored-accounts.json"));
    registry
        .begin_add(
            "codex-cli",
            "work",
            "Work",
            AuthKind::OAuth,
            StoredAccountMaterial::VendorHome,
        )
        .unwrap();
    let managed_home = data.join("accounts/codex-cli/work");
    fs::create_dir_all(&managed_home).unwrap();
    fs::write(
        managed_home.join("auth.json"),
        br#"{"tokens":{"access_token":"tok-stall","account_id":"acct-stall"}}"#,
    )
    .unwrap();
    registry.complete_add("codex-cli", "work").unwrap();
    registry.select_complete("codex-cli", "work").unwrap();
    let binding = registry.selected_binding("codex-cli").unwrap().unwrap();

    // Create a stalled POSIX stub script that ignores stdin and sleeps for 30s.
    let stub = root.join("stalled-codex.sh");
    fs::write(&stub, "#!/bin/sh\nsleep 30\n").unwrap();
    fs::set_permissions(&stub, fs::Permissions::from_mode(0o700)).unwrap();

    let adapter = Arc::new(
        CodexCliAdapter::with_home(root.join("home"))
            .with_data_dir(&data)
            .with_quota_program(&stub),
    );
    let mut context = AuthorityContext::new(registry)
        .without_registry_fallback()
        .with_adapter(adapter);
    context.bounds.request_io_deadline = Duration::from_millis(800);
    let authority_id = context.authority_id.clone();
    let listener = listen(
        resolve_socket_path(root.join("authority.sock")).unwrap(),
        AuthorityServerConfig::new(context).unwrap(),
    )
    .unwrap();

    let mut client = UnixStream::connect(listener.path()).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let request = serde_json::to_vec(&serde_json::json!({
        "protocolVersion": 1,
        "requestId": "stalled-observe",
        "operation": "account.observe",
        "authorityId": authority_id,
        "binding": binding,
        "categories": ["quota"],
    }))
    .unwrap();
    let started = Instant::now();
    client
        .write_all(&(request.len() as u32).to_be_bytes())
        .unwrap();
    client.write_all(&request).unwrap();
    listener.accept_once().unwrap();

    let mut size = [0; 4];
    client.read_exact(&mut size).unwrap();
    let mut response_bytes = vec![0; u32::from_be_bytes(size) as usize];
    client.read_exact(&mut response_bytes).unwrap();
    let elapsed = started.elapsed();

    let response: serde_json::Value = serde_json::from_slice(&response_bytes).unwrap();
    assert_eq!(response["requestId"], "stalled-observe");
    assert_eq!(
        response["result"]["quota"]["outcome"]["kind"], "failed",
        "stalled probe must return a structured failed observation before socket deadline: {response}"
    );
    // Configured deadline is 800ms; allow a documented 250ms OS thread-scheduling tolerance.
    assert!(
        elapsed < Duration::from_millis(1_050),
        "probe teardown + socket reply must fit within 800ms deadline + 250ms tolerance, took {elapsed:?}"
    );
}

#[test]
fn exclusive_lease_contention_returns_busy_within_socket_deadline() {
    use crate::model::{AuthKind, StoredAccountMaterial};
    use crate::providers::codex_cli::CodexCliAdapter;

    let directory = tempfile::tempdir().unwrap();
    fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let root = fs::canonicalize(directory.path()).unwrap();
    let data = root.join("data");
    fs::create_dir_all(&data).unwrap();
    let registry = StoredAccountRegistry::new(data.join("stored-accounts.json"));
    registry
        .begin_add(
            "codex-cli",
            "work",
            "Work",
            AuthKind::OAuth,
            StoredAccountMaterial::VendorHome,
        )
        .unwrap();
    let managed_home = data.join("accounts/codex-cli/work");
    fs::create_dir_all(&managed_home).unwrap();
    fs::write(
        managed_home.join("auth.json"),
        br#"{"tokens":{"access_token":"tok-busy","account_id":"acct-busy"}}"#,
    )
    .unwrap();
    registry.complete_add("codex-cli", "work").unwrap();
    registry.select_complete("codex-cli", "work").unwrap();
    let binding = registry.selected_binding("codex-cli").unwrap().unwrap();

    // Simulate a concurrent exclusive catalog refresh holding the exclusive lease.
    let (_exclusive_lease, _) = registry
        .acquire_complete_account_catalog_refresh("codex-cli", "work")
        .unwrap();

    let adapter = Arc::new(CodexCliAdapter::with_home(root.join("home")).with_data_dir(&data));
    let mut context = AuthorityContext::new(registry)
        .without_registry_fallback()
        .with_adapter(adapter);
    context.bounds.request_io_deadline = Duration::from_millis(700);
    let authority_id = context.authority_id.clone();
    let listener = listen(
        resolve_socket_path(root.join("authority.sock")).unwrap(),
        AuthorityServerConfig::new(context).unwrap(),
    )
    .unwrap();

    let mut client = UnixStream::connect(listener.path()).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let request = serde_json::to_vec(&serde_json::json!({
        "protocolVersion": 1,
        "requestId": "busy-observe",
        "operation": "account.observe",
        "authorityId": authority_id,
        "binding": binding,
        "categories": ["quota"],
    }))
    .unwrap();
    let started = Instant::now();
    client
        .write_all(&(request.len() as u32).to_be_bytes())
        .unwrap();
    client.write_all(&request).unwrap();
    listener.accept_once().unwrap();

    let mut size = [0; 4];
    client.read_exact(&mut size).unwrap();
    let mut response_bytes = vec![0; u32::from_be_bytes(size) as usize];
    client.read_exact(&mut response_bytes).unwrap();
    let elapsed = started.elapsed();

    let response: serde_json::Value = serde_json::from_slice(&response_bytes).unwrap();
    assert_eq!(response["requestId"], "busy-observe");
    assert_eq!(
        response["error"]["code"], "busy",
        "exclusive lease contention must return structured busy before socket deadline: {response}"
    );
    // Configured deadline is 700ms; allow a documented 250ms OS thread-scheduling tolerance.
    assert!(
        elapsed < Duration::from_millis(950),
        "busy response must arrive within 700ms deadline + 250ms tolerance, took {elapsed:?}"
    );
}

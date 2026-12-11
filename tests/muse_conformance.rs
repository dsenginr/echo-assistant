//! Conformance of the Rust Muse connection against Meta's own fake VM logic.
//!
//! Each test spawns `tools/muse-fakevm/fakevm.py` for one scenario (a real
//! `websockets` server using the SDK's Noise responder, framing and envelope
//! code), drives the Rust client through it over `ws://`, and requires both
//! sides to succeed: the Rust assertions here, and the fake VM's exit status.
//!
//! Run with:
//! `MUSE_SDK_PATH=/path/to/muse-gadget-sdk cargo test --test muse_conformance -- --ignored`
//!
//! Python comes from `uv run --no-project --with websockets --with
//! cryptography python`, or from `$MUSE_FAKEVM_PYTHON` if set (an interpreter
//! that already has `websockets>=15` and `cryptography`).

use std::process::Stdio;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine;
use dotdot_bridge::muse::connection::{
    ConnectError, ConnectOptions, Connection, Endpoint, HttpStreamOptions, Outcome, RequestError,
    StreamLimits,
};
use dotdot_bridge::muse::envelope::{Header, ServiceType};
use dotdot_bridge::muse::link::{
    self, CommandHandler, DeviceDescription, LinkError, LinkOptions, LinkSession,
};
use dotdot_bridge::muse::transport::{
    CONTROL_PATH, CONTROL_SERVICE, ChatEventDecoder, ControlMessageDecoder, encode_control_message,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, BufReader};
use tokio::process::{Child, Command};

const TOKEN: &str = "fakevm-test-token";
const NODE_ID: &str = "gadget-abcdef";
const REQ_TIMEOUT: Duration = Duration::from_secs(10);

fn pattern(n: usize) -> Vec<u8> {
    (0..n).map(|i| ((i * 131 + 7) % 251) as u8).collect()
}

fn uuid4() -> String {
    let mut b: [u8; 16] = rand::random();
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    let h: String = b.iter().map(|x| format!("{x:02x}")).collect();
    format!(
        "{}-{}-{}-{}-{}",
        &h[0..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..32]
    )
}

/// The SDK's `_http_headers`: caller headers plus a fresh request id and app id.
fn app_headers(extra: &[(&str, &str)]) -> Vec<Header> {
    let mut v: Vec<Header> = extra.iter().map(|(k, x)| Header::new(*k, *x)).collect();
    v.push(Header::new("x-request-id", uuid4()));
    v.push(Header::new("x-app-id", "musegadget"));
    v
}

struct FakeVm {
    child: Child,
    port: u16,
    /// The fake account API's port (the `svc_*` scenarios only).
    api_port: Option<u16>,
    out: Arc<Mutex<String>>,
    err: Arc<Mutex<String>>,
}

fn drain<R: tokio::io::AsyncRead + Unpin + Send + 'static>(mut r: R, sink: Arc<Mutex<String>>) {
    tokio::spawn(async move {
        let mut buf = Vec::new();
        let _ = r.read_to_end(&mut buf).await;
        sink.lock()
            .unwrap()
            .push_str(&String::from_utf8_lossy(&buf));
    });
}

async fn spawn_vm(scenario: &str) -> FakeVm {
    let sdk = std::env::var("MUSE_SDK_PATH").expect("set MUSE_SDK_PATH to the SDK checkout");
    let script = concat!(env!("CARGO_MANIFEST_DIR"), "/tools/muse-fakevm/fakevm.py");
    let mut cmd = match std::env::var("MUSE_FAKEVM_PYTHON") {
        Ok(py) => Command::new(py),
        Err(_) => {
            let mut c = Command::new("uv");
            c.args([
                "run",
                "--no-project",
                "--with",
                "websockets>=15",
                "--with",
                "cryptography",
                "python",
            ]);
            c
        }
    };
    cmd.args([
        script,
        "--sdk",
        &sdk,
        "--scenario",
        scenario,
        "--timeout",
        "40",
    ])
    .stdin(Stdio::null())
    .stdout(Stdio::piped())
    .stderr(Stdio::piped())
    .kill_on_drop(true);
    let mut child = cmd
        .spawn()
        .expect("start the fake VM (python/uv available?)");
    let stdout = child.stdout.take().unwrap();
    let err = Arc::new(Mutex::new(String::new()));
    drain(child.stderr.take().unwrap(), err.clone());
    let mut lines = BufReader::new(stdout).lines();
    let mut api_port = None;
    let port = tokio::time::timeout(Duration::from_secs(180), async {
        while let Some(line) = lines.next_line().await.expect("read fake VM stdout") {
            if let Some(p) = line.strip_prefix("FAKEVM_API_PORT=") {
                api_port = Some(p.trim().parse::<u16>().expect("api port"));
            }
            if let Some(p) = line.strip_prefix("FAKEVM_PORT=") {
                return p.trim().parse::<u16>().expect("port");
            }
        }
        panic!("fake VM exited before listening: {}", err.lock().unwrap());
    })
    .await
    .expect("fake VM did not start listening");
    let out = Arc::new(Mutex::new(String::new()));
    let sink = out.clone();
    tokio::spawn(async move {
        while let Ok(Some(l)) = lines.next_line().await {
            sink.lock().unwrap().push_str(&format!("{l}\n"));
        }
    });
    FakeVm {
        child,
        port,
        api_port,
        out,
        err,
    }
}

impl FakeVm {
    fn endpoint(&self) -> Endpoint {
        Endpoint::insecure_ws(
            &format!("127.0.0.1:{}", self.port),
            "vm/1 \u{e9}",
            Some("hatch-web"),
        )
        .unwrap()
    }

    async fn connect(&self) -> Connection {
        self.try_connect(ConnectOptions::default()).await.unwrap()
    }

    async fn try_connect(&self, opts: ConnectOptions) -> Result<Connection, ConnectError> {
        Connection::connect(&self.endpoint(), TOKEN, opts).await
    }

    /// The fake VM must exit 0 (every server-side assertion held).
    async fn finish(mut self) {
        let status = tokio::time::timeout(Duration::from_secs(30), self.child.wait())
            .await
            .expect("fake VM did not exit")
            .unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(
            status.success(),
            "fake VM failed ({status}):\nstdout:\n{}\nstderr:\n{}",
            self.out.lock().unwrap(),
            self.err.lock().unwrap()
        );
    }
}

/// Run the register flow's common head: control stream + link.register.
async fn open_control(conn: &Connection) -> dotdot_bridge::muse::connection::StreamingRequest {
    let control = conn
        .stream_request(
            "POST",
            CONTROL_PATH,
            &[],
            CONTROL_SERVICE,
            StreamLimits::default(),
        )
        .await
        .unwrap();
    let register = json!({
        "type": "req", "id": "reg-1", "method": "link.register",
        "params": {
            "node_id": NODE_ID, "display_name": "Echo Dot", "platform": "linux",
            "version": "0.1.1", "device_family": "gadget", "model_id": "dotdot-echo-dot",
            "metadata": {"model_name": "Echo Dot 2nd gen"}, "is_wakeup_supported": false,
            "commands_v2": {"system.run": {"description": "run", "required": {}, "optional": {}}},
        }
    });
    control
        .send_body(&encode_control_message(&register).unwrap(), false)
        .await
        .unwrap();
    assert_eq!(control.wait_response().await.unwrap(), 200);
    control
}

#[tokio::test]
#[ignore = "conformance: needs MUSE_SDK_PATH and uv; run with --ignored"]
async fn handshake() {
    let vm = spawn_vm("handshake").await;
    let conn = vm.connect().await;
    assert!(!conn.is_closed());
    conn.close().await;
    assert_eq!(conn.outcome(), Some(Outcome::Stopped));
    vm.finish().await;
}

#[tokio::test]
#[ignore = "conformance: needs MUSE_SDK_PATH and uv; run with --ignored"]
async fn keepalive() {
    let vm = spawn_vm("keepalive").await;
    let conn = vm
        .try_connect(ConnectOptions {
            ping_interval: Duration::from_millis(200),
            ping_timeout: Duration::from_millis(500),
            ..Default::default()
        })
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert!(!conn.is_closed(), "closed: {:?}", conn.outcome());
    conn.close().await;
    vm.finish().await;
}

#[tokio::test]
#[ignore = "conformance: needs MUSE_SDK_PATH and uv; run with --ignored"]
async fn control_register_invoke_result() {
    let vm = spawn_vm("control_register").await;
    let conn = vm.connect().await;
    let control = open_control(&conn).await;
    let mut decoder = ControlMessageDecoder::new();
    let (mut registered, mut invokes, mut name) = (false, 0, None);
    while invokes < 2 {
        let chunk = tokio::time::timeout(REQ_TIMEOUT, control.read())
            .await
            .expect("control read timed out")
            .unwrap()
            .expect("control stream ended");
        for msg in decoder.feed(&chunk).unwrap() {
            if msg["id"] == "reg-1" && msg.get("method").is_none() {
                assert_eq!(msg["ok"], true);
                registered = true;
                let r = conn
                    .request(
                        "GET",
                        "/api/gadget/me",
                        &app_headers(&[]),
                        b"",
                        ServiceType::Gadget,
                        REQ_TIMEOUT,
                    )
                    .await
                    .unwrap();
                assert_eq!(r.status, 200);
                let v: Value = serde_json::from_slice(&r.body).unwrap();
                name = v["result"]["muse_name"].as_str().map(String::from);
            } else if msg["method"] == "link.invoke" {
                assert!(registered);
                invokes += 1;
                let reply = match msg["id"].as_str().unwrap() {
                    "inv-1" => {
                        assert_eq!(msg["command"], "system.run");
                        assert_eq!(msg["params"], json!({"argv": ["true"]}));
                        assert_eq!(msg["timeout_ms"], 5000);
                        json!({"method": "link.result", "id": "inv-1", "ok": true,
                               "payload": {"exit_code": 0, "stdout": "hi\n"}})
                    }
                    "inv-2" => {
                        assert_eq!(msg["params"]["text"], "h\u{e9}llo \u{1F600}");
                        json!({"method": "link.result", "id": "inv-2", "ok": false,
                               "error": "command failed"})
                    }
                    other => panic!("unexpected invoke {other}"),
                };
                control
                    .send_body(&encode_control_message(&reply).unwrap(), false)
                    .await
                    .unwrap();
            }
        }
    }
    assert_eq!(name.as_deref(), Some("Muse of Tests"));
    control.close().await;
    conn.close().await;
    vm.finish().await;
}

#[tokio::test]
#[ignore = "conformance: needs MUSE_SDK_PATH and uv; run with --ignored"]
async fn unpaired_stops_the_link() {
    let vm = spawn_vm("unpaired").await;
    let conn = vm.connect().await;
    let control = open_control(&conn).await;
    let mut decoder = ControlMessageDecoder::new();
    let mut acked = false;
    'outer: loop {
        let chunk = tokio::time::timeout(REQ_TIMEOUT, control.read())
            .await
            .expect("control read timed out")
            .unwrap()
            .expect("control stream ended");
        for msg in decoder.feed(&chunk).unwrap() {
            if msg["id"] == "reg-1" {
                acked = true;
            }
            if msg["event"] == "link.unpaired" {
                assert!(acked);
                break 'outer;
            }
        }
    }
    control.close().await;
    conn.close().await;
    vm.finish().await;
}

#[tokio::test]
#[ignore = "conformance: needs MUSE_SDK_PATH and uv; run with --ignored"]
async fn chat_stream_buffered_and_uploaded() {
    let vm = spawn_vm("chat").await;
    let conn = vm.connect().await;
    let body = serde_json::to_vec(&json!({
        "message": "porch light on", "session_id": "side-1",
        "output_modality": "text", "device_id": NODE_ID,
    }))
    .unwrap();
    let r = conn
        .request(
            "POST",
            "/chat/stream",
            &app_headers(&[("Content-Type", "application/json")]),
            &body,
            ServiceType::Daemon,
            REQ_TIMEOUT,
        )
        .await
        .unwrap();
    assert_eq!(r.status, 200);
    assert_eq!(
        serde_json::from_slice::<Value>(&r.body).unwrap(),
        json!({"accepted": true, "message_id": "m-1", "is_thread": true})
    );
    assert!(
        r.headers
            .contains(&Header::new("content-type", "application/json"))
    );

    let voice = json!({
        "message": "", "device_id": NODE_ID, "output_modality": "voice",
        "items": [{"type": "file", "mime_type": "audio/wav", "filename": "voice_note.wav",
                   "data_base64": base64::engine::general_purpose::STANDARD.encode(pattern(100_000))}],
    });
    let r = conn
        .request(
            "POST",
            "/chat/stream",
            &app_headers(&[("Content-Type", "application/json")]),
            &serde_json::to_vec(&voice).unwrap(),
            ServiceType::Daemon,
            REQ_TIMEOUT,
        )
        .await
        .unwrap();
    assert_eq!(
        serde_json::from_slice::<Value>(&r.body).unwrap(),
        json!({"ok": true, "message_id": "m-2"})
    );
    conn.close().await;
    vm.finish().await;
}

#[tokio::test]
#[ignore = "conformance: needs MUSE_SDK_PATH and uv; run with --ignored"]
async fn subscribe_streams_ndjson_events() {
    let vm = spawn_vm("subscribe").await;
    let conn = vm.connect().await;
    let headers = app_headers(&[
        ("Content-Type", "application/json"),
        ("Accept", "application/x-ndjson"),
    ]);
    let mut s = conn
        .stream_http(
            "POST",
            "/chat/subscribe",
            &headers,
            br#"{"session_id":"dot-chat"}"#,
            ServiceType::Daemon,
            HttpStreamOptions::default(),
        )
        .await
        .unwrap();
    assert_eq!(s.status(), 200);
    let mut dec = ChatEventDecoder::new();
    let mut events = Vec::new();
    while let Some(chunk) = s.next_chunk().await.unwrap() {
        let b = dec.feed(&chunk);
        assert_eq!(b.error, None);
        events.extend(b.items);
    }
    events.extend(dec.finish());
    let seqs: Vec<_> = events.iter().map(|e| e["seq"].as_i64().unwrap()).collect();
    assert_eq!(seqs, [1, 2, 3]);
    assert_eq!(events[1]["text"], "h\u{e9}llo");
    assert_eq!(events[2]["event"], "message.assistant");
    drop(s);

    let s = conn
        .stream_http(
            "POST",
            "/chat/subscribe",
            &app_headers(&[("Content-Type", "application/json")]),
            br#"{"session_id":"no-such-chat"}"#,
            ServiceType::Daemon,
            HttpStreamOptions::default(),
        )
        .await
        .unwrap();
    assert_eq!(s.status(), 404);
    drop(s);
    conn.close().await;
    vm.finish().await;
}

#[tokio::test]
#[ignore = "conformance: needs MUSE_SDK_PATH and uv; run with --ignored"]
async fn resets_in_both_directions() {
    let vm = spawn_vm("resets").await;
    let conn = vm.connect().await;
    let d = ServiceType::Daemon;
    let opts = HttpStreamOptions::default();

    // 1: the server resets a streaming response.
    let mut s = conn
        .stream_http("GET", "/a", &[], b"", d, opts)
        .await
        .unwrap();
    assert_eq!(s.status(), 200);
    let err = loop {
        match tokio::time::timeout(REQ_TIMEOUT, s.next_chunk())
            .await
            .unwrap()
        {
            Ok(Some(_)) => {}
            Ok(None) => panic!("clean end after a reset"),
            Err(e) => break e,
        }
    };
    assert_eq!(err, RequestError::StreamReset("server says no".into()));
    drop(s);

    // 2: the client drops an unfinished response stream.
    let s = conn
        .stream_http("GET", "/b", &[], b"", d, opts)
        .await
        .unwrap();
    assert_eq!(s.status(), 200);
    drop(s);

    // 3: the client resets a duplex request explicitly.
    let req = conn
        .stream_request("POST", "/c", &[], d, StreamLimits::default())
        .await
        .unwrap();
    assert_eq!(req.wait_response().await.unwrap(), 200);
    conn.reset(req.stream_id(), d, "client reset")
        .await
        .unwrap();
    req.close().await; // must not send a second reset

    // 4: a buffered request times out.
    let r = conn
        .request("GET", "/d", &[], b"", d, Duration::from_millis(200))
        .await;
    assert_eq!(r.unwrap_err(), RequestError::Timeout);

    // 5: the server resets a buffered request.
    let r = conn.request("GET", "/e", &[], b"", d, REQ_TIMEOUT).await;
    assert_eq!(r.unwrap_err(), RequestError::StreamReset("gone".into()));

    conn.close().await;
    vm.finish().await;
}

#[tokio::test]
#[ignore = "conformance: needs MUSE_SDK_PATH and uv; run with --ignored"]
async fn tts_404_then_fallback_path() {
    let vm = spawn_vm("tts_fallback").await;
    let conn = vm.connect().await;
    let headers = app_headers(&[("Accept", "audio/mpeg")]);
    let opts = HttpStreamOptions {
        max_buffer_bytes: 8 * 1024 * 1024,
        ..Default::default()
    };
    let first = conn
        .stream_http(
            "GET",
            "/api/voice/tts-stream?message_id=m%201",
            &headers,
            b"",
            ServiceType::Daemon,
            opts,
        )
        .await
        .unwrap();
    assert_eq!(first.status(), 404);
    drop(first);
    let mut s = conn
        .stream_http(
            "GET",
            "/voice/tts-stream?message_id=m%201",
            &headers,
            b"",
            ServiceType::Daemon,
            opts,
        )
        .await
        .unwrap();
    assert_eq!(s.status(), 200);
    assert!(
        s.headers()
            .contains(&Header::new("content-type", "audio/mpeg"))
    );
    let mut audio = Vec::new();
    while let Some(c) = s.next_chunk().await.unwrap() {
        assert!(c.len() <= 16 * 1024);
        audio.extend(c);
    }
    assert_eq!(audio.len(), 63_005);
    assert_eq!(Sha256::digest(&audio), Sha256::digest(pattern(63_005)));
    drop(s);
    conn.close().await;
    vm.finish().await;
}

#[tokio::test]
#[ignore = "conformance: needs MUSE_SDK_PATH and uv; run with --ignored"]
async fn upgrade_401_is_auth_rejected() {
    let vm = spawn_vm("auth_401").await;
    let err = vm.try_connect(ConnectOptions::default()).await.unwrap_err();
    assert_eq!(err, ConnectError::AuthRejected);
    vm.finish().await;
}

#[tokio::test]
#[ignore = "conformance: needs MUSE_SDK_PATH and uv; run with --ignored"]
async fn upgrade_403_is_forbidden() {
    let vm = spawn_vm("auth_403").await;
    let err = vm.try_connect(ConnectOptions::default()).await.unwrap_err();
    assert_eq!(err, ConnectError::Forbidden);
    vm.finish().await;
}

#[tokio::test]
#[ignore = "conformance: needs MUSE_SDK_PATH and uv; run with --ignored"]
async fn same_origin_redirect_is_followed() {
    let vm = spawn_vm("redirect_same_origin").await;
    let conn = vm.connect().await;
    conn.close().await;
    vm.finish().await;
}

#[tokio::test]
#[ignore = "conformance: needs MUSE_SDK_PATH and uv; run with --ignored"]
async fn cross_origin_redirect_is_refused() {
    let vm = spawn_vm("redirect_cross_origin").await;
    let err = vm.try_connect(ConnectOptions::default()).await.unwrap_err();
    assert_eq!(err, ConnectError::Rejected(302));
    vm.finish().await;
}

// ---------------------------------------------------------------------------
// The link session (`muse::link`), through its real API.
// ---------------------------------------------------------------------------

const GUIDE: &str = "# Echo Dot\n\nTap to toggle.\n";

fn test_device(pad: usize) -> DeviceDescription {
    let mut commands =
        json!({"system.run": {"description": "run", "required": {}, "optional": {}}});
    if pad > 0 {
        commands["fixture.pad"] =
            json!({"description": "p".repeat(pad), "required": {}, "optional": {}});
    }
    DeviceDescription::new(
        NODE_ID,
        "Echo Dot",
        "0.1.1",
        commands,
        "dotdot-echo-dot",
        "Echo Dot 2nd gen",
    )
    .unwrap()
    .with_guide(GUIDE)
    .unwrap()
}

#[derive(Default)]
struct TestHandler {
    calls: Mutex<Vec<(String, Value, Option<u64>)>>,
    in_flight: AtomicUsize,
    max_in_flight: AtomicUsize,
}

impl CommandHandler for TestHandler {
    async fn run_command(&self, name: String, params: Value, timeout_ms: Option<u64>) -> Value {
        self.calls
            .lock()
            .unwrap()
            .push((name.clone(), params.clone(), timeout_ms));
        match name.as_str() {
            "system.run" => json!({"ok": true, "payload": {"exit_code": 0, "stdout": "hi\n"}}),
            "slow.cmd" => {
                let now = self.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
                self.max_in_flight.fetch_max(now, Ordering::SeqCst);
                tokio::time::sleep(Duration::from_millis(500)).await;
                self.in_flight.fetch_sub(1, Ordering::SeqCst);
                json!({"ok": true})
            }
            "fixture.panic" => panic!("secret callback details"),
            "fixture.invalid" => json!("not an object"),
            "fixture.big" => {
                json!({"ok": true, "payload": {"len": params["blob"].as_str().unwrap().len()}})
            }
            "fixture.huge" => json!({"ok": true, "payload": "x".repeat(300 * 1024)}),
            _ => json!({"ok": false, "error": "unknown command"}),
        }
    }
}

impl FakeVm {
    async fn link(&self, handler: &Arc<TestHandler>, pad: usize) -> LinkSession {
        LinkSession::connect(
            &self.endpoint(),
            TOKEN,
            ConnectOptions::default(),
            test_device(pad),
            handler.clone(),
            LinkOptions::default(),
        )
        .await
        .unwrap()
    }

    /// Connect, wait for the registration and for the Muse's name.
    async fn registered(&self, handler: &Arc<TestHandler>) -> LinkSession {
        let session = self.link(handler, 0).await;
        session.wait_registered(REQ_TIMEOUT).await.unwrap();
        wait_for_name(&session).await;
        session
    }
}

async fn wait_for_name(session: &LinkSession) {
    for _ in 0..100 {
        if session.muse_name().is_some() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("the Muse's name was not read");
}

async fn outcome_of(session: &LinkSession) -> link::Outcome {
    tokio::time::timeout(REQ_TIMEOUT, session.wait())
        .await
        .expect("the link did not end")
}

#[tokio::test]
#[ignore = "conformance: needs MUSE_SDK_PATH and uv; run with --ignored"]
async fn link_registers_reads_the_name_and_dispatches_invokes() {
    let vm = spawn_vm("link_session").await;
    let handler = Arc::new(TestHandler::default());
    let session = vm.link(&handler, 0).await;
    session.wait_registered(REQ_TIMEOUT).await.unwrap();
    assert_eq!(outcome_of(&session).await, link::Outcome::Unpaired);
    assert_eq!(session.muse_name().as_deref(), Some("Muse of Tests"));
    // The handler saw exactly what the SDK passes it, and never the guide, the
    // non-string command or the invoke without an id.
    let mut calls = handler.calls.lock().unwrap().clone();
    calls.sort_by(|a, b| a.0.cmp(&b.0));
    assert_eq!(
        calls,
        vec![
            ("fixture.invalid".into(), json!({}), None),
            ("fixture.panic".into(), json!({"secret": "hunter2"}), None),
            (
                "system.run".into(),
                json!({"argv": ["true"], "text": "h\u{e9}llo \u{1F600}"}),
                Some(5000)
            ),
        ]
    );
    assert!(session.connection().is_closed());
    vm.finish().await;
}

#[tokio::test]
#[ignore = "conformance: needs MUSE_SDK_PATH and uv; run with --ignored"]
async fn link_runs_at_most_four_invokes_at_once() {
    let vm = spawn_vm("link_invoke_cap").await;
    let handler = Arc::new(TestHandler::default());
    let session = vm.link(&handler, 0).await;
    assert_eq!(outcome_of(&session).await, link::Outcome::Unpaired);
    assert_eq!(handler.max_in_flight.load(Ordering::SeqCst), 4);
    assert_eq!(handler.calls.lock().unwrap().len(), 6);
    vm.finish().await;
}

#[tokio::test]
#[ignore = "conformance: needs MUSE_SDK_PATH and uv; run with --ignored"]
async fn link_handles_the_largest_messages() {
    let vm = spawn_vm("link_big").await;
    let handler = Arc::new(TestHandler::default());
    let session = vm.link(&handler, 100_000).await;
    session.wait_registered(REQ_TIMEOUT).await.unwrap();
    assert_eq!(outcome_of(&session).await, link::Outcome::Unpaired);
    vm.finish().await;
}

#[tokio::test]
#[ignore = "conformance: needs MUSE_SDK_PATH and uv; run with --ignored"]
async fn link_rejected_register_is_forbidden() {
    let vm = spawn_vm("link_rejected").await;
    let session = vm.link(&Arc::new(TestHandler::default()), 0).await;
    assert_eq!(
        session.wait_registered(REQ_TIMEOUT).await,
        Err(LinkError::RegistrationRejected)
    );
    assert_eq!(outcome_of(&session).await, link::Outcome::Forbidden);
    assert_eq!(session.muse_name(), None);
    vm.finish().await;
}

#[tokio::test]
#[ignore = "conformance: needs MUSE_SDK_PATH and uv; run with --ignored"]
async fn link_control_403_is_forbidden() {
    let vm = spawn_vm("link_control_403").await;
    let session = vm.link(&Arc::new(TestHandler::default()), 0).await;
    assert_eq!(outcome_of(&session).await, link::Outcome::Forbidden);
    assert_eq!(
        session.wait_registered(REQ_TIMEOUT).await,
        Err(LinkError::EndedBeforeRegistration)
    );
    vm.finish().await;
}

#[tokio::test]
#[ignore = "conformance: needs MUSE_SDK_PATH and uv; run with --ignored"]
async fn link_upgrade_refusals_map_to_outcomes() {
    for (scenario, want) in [
        ("auth_401", link::Outcome::AuthRejected),
        ("auth_403", link::Outcome::Forbidden),
        ("redirect_cross_origin", link::Outcome::Closed),
    ] {
        let vm = spawn_vm(scenario).await;
        let err = LinkSession::connect(
            &vm.endpoint(),
            TOKEN,
            ConnectOptions::default(),
            test_device(0),
            Arc::new(TestHandler::default()),
            LinkOptions::default(),
        )
        .await
        .unwrap_err();
        assert_eq!(err.outcome(), want, "{scenario}");
        vm.finish().await;
    }
}

#[tokio::test]
#[ignore = "conformance: needs MUSE_SDK_PATH and uv; run with --ignored"]
async fn link_stop_ends_stopped() {
    let vm = spawn_vm("link_stop").await;
    let session = vm.registered(&Arc::new(TestHandler::default())).await;
    assert_eq!(session.stop().await, link::Outcome::Stopped);
    // Requests on an ended session fail without touching the network.
    assert_eq!(
        session.send_chat("hi", None, "text", None).await,
        Err(LinkError::NotConnected)
    );
    vm.finish().await;
}

#[tokio::test]
#[ignore = "conformance: needs MUSE_SDK_PATH and uv; run with --ignored"]
async fn link_dropping_the_session_stops_it() {
    let vm = spawn_vm("link_stop").await;
    let session = vm.registered(&Arc::new(TestHandler::default())).await;
    drop(session);
    vm.finish().await;
}

#[tokio::test]
#[ignore = "conformance: needs MUSE_SDK_PATH and uv; run with --ignored"]
async fn link_unpaired_event() {
    let vm = spawn_vm("link_unpaired").await;
    let session = vm.link(&Arc::new(TestHandler::default()), 0).await;
    assert_eq!(outcome_of(&session).await, link::Outcome::Unpaired);
    vm.finish().await;
}

#[tokio::test]
#[ignore = "conformance: needs MUSE_SDK_PATH and uv; run with --ignored"]
async fn link_a_failed_name_lookup_leaves_no_name() {
    let vm = spawn_vm("link_no_name").await;
    let session = vm.link(&Arc::new(TestHandler::default()), 0).await;
    session.wait_registered(REQ_TIMEOUT).await.unwrap();
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(session.muse_name(), None);
    assert!(!session.connection().is_closed());
    assert_eq!(session.stop().await, link::Outcome::Stopped);
    vm.finish().await;
}

#[tokio::test]
#[ignore = "conformance: needs MUSE_SDK_PATH and uv; run with --ignored"]
async fn link_websocket_close_and_stream_reset_are_closed() {
    for scenario in ["link_closed_ws", "link_closed_reset"] {
        let vm = spawn_vm(scenario).await;
        let session = vm.link(&Arc::new(TestHandler::default()), 0).await;
        assert_eq!(
            outcome_of(&session).await,
            link::Outcome::Closed,
            "{scenario}"
        );
        vm.finish().await;
    }
}

#[tokio::test]
#[ignore = "conformance: needs MUSE_SDK_PATH and uv; run with --ignored"]
async fn link_chat_and_voice_requests_match_the_sdk() {
    let vm = spawn_vm("link_chat").await;
    let session = vm.registered(&Arc::new(TestHandler::default())).await;
    let accepted = link::Reply {
        ok: true,
        status: 200,
        response: json!({"accepted": true}),
    };
    let hint = Some("mcu-wearable");

    // test_spoken_turns: the device hint applies only to the turn that asks.
    for device in [hint, None, None] {
        let r = session
            .send_chat("Hello", Some("side-chat"), "text", device)
            .await
            .unwrap();
        assert_eq!(r, accepted);
    }
    for device in [hint, None, None] {
        let r = session
            .send_voice(
                b"WAV",
                Some("side-chat"),
                "Describe the sound.",
                Some("text"),
                device,
            )
            .await
            .unwrap();
        assert_eq!(r, accepted);
    }
    // A reply for a spoken answer, a voice note with its instructions, blank messages.
    assert!(
        session
            .send_chat("Hello", None, "voice", None)
            .await
            .unwrap()
            .ok
    );
    let r = session
        .send_voice(
            b"WAV",
            Some("existing-chat"),
            "Use concise robot replies.",
            Some("voice"),
            None,
        )
        .await
        .unwrap();
    assert!(r.ok);
    for message in ["  \n", ""] {
        assert!(
            session
                .send_voice(b"WAV", None, message, None, None)
                .await
                .unwrap()
                .ok
        );
    }
    // A refused request, and one accepted without an acknowledgement.
    let refused = session
        .send_chat("refused", None, "text", None)
        .await
        .unwrap();
    assert_eq!(
        (refused.ok, refused.status, link::acknowledgement(&refused)),
        (false, 500, Err(LinkError::Rejected { status: Some(500) }))
    );
    let silent = session
        .send_chat("silent", None, "text", None)
        .await
        .unwrap();
    assert!(silent.ok);
    assert_eq!(
        link::acknowledgement(&silent),
        Err(LinkError::NoAcknowledgement)
    );
    // A 100 KB voice note goes up in parts.
    let r = session
        .send_voice(&pattern(100_000), None, "", Some("voice"), None)
        .await
        .unwrap();
    assert_eq!(link::acknowledgement(&r).unwrap()["message_id"], "m-2");

    // Local limits, checked before anything is sent.
    assert_eq!(
        session.send_voice(&[], None, "", None, None).await,
        Err(LinkError::VoiceSize)
    );
    let too_big = vec![0u8; 2 * 1024 * 1024 + 1];
    assert_eq!(
        session.send_voice(&too_big, None, "", None, None).await,
        Err(LinkError::VoiceSize)
    );
    assert_eq!(session.stop().await, link::Outcome::Stopped);
    vm.finish().await;
}

#[tokio::test]
#[ignore = "conformance: needs MUSE_SDK_PATH and uv; run with --ignored"]
async fn link_side_chat_lookup() {
    let vm = spawn_vm("link_side_chat").await;
    let session = vm.registered(&Arc::new(TestHandler::default())).await;
    let chat = session.open_side_chat("side-1").await.unwrap();
    assert_eq!((chat.session_id.as_str(), chat.exists), ("side-1", true));
    assert!(!session.open_side_chat("side-2").await.unwrap().exists);
    assert_eq!(
        session.open_side_chat("side-3").await.unwrap_err(),
        LinkError::Http {
            status: 500,
            path: "/chat/subscribe".into()
        }
    );
    assert_eq!(session.stop().await, link::Outcome::Stopped);
    vm.finish().await;
}

#[tokio::test]
#[ignore = "conformance: needs MUSE_SDK_PATH and uv; run with --ignored"]
async fn link_subscribe_yields_only_events() {
    let vm = spawn_vm("link_subscribe").await;
    let session = vm.registered(&Arc::new(TestHandler::default())).await;
    assert!(!session.is_chat_subscribed());
    let mut sub = session.subscribe_chat(Some("dot-chat")).await.unwrap();
    assert!(session.is_chat_subscribed());
    let mut events = Vec::new();
    while let Some(e) = sub.next_event().await.unwrap() {
        events.push(e);
    }
    let seqs: Vec<_> = events.iter().map(|e| e["seq"].as_i64().unwrap()).collect();
    assert_eq!(seqs, [1, 2, 3]);
    assert_eq!(events[1]["text"], "h\u{e9}llo");
    assert_eq!(events[2]["event"], "message.assistant");
    drop(sub);
    assert!(!session.is_chat_subscribed());

    assert_eq!(
        session.subscribe_chat(None).await.err(),
        Some(LinkError::Http {
            status: 503,
            path: "/chat/subscribe".into()
        })
    );

    let mut sub = session.subscribe_chat(Some("big")).await.unwrap();
    assert_eq!(sub.next_event().await.unwrap().unwrap()["seq"], 9);
    assert_eq!(
        tokio::time::timeout(REQ_TIMEOUT, sub.next_event())
            .await
            .unwrap(),
        Err(LinkError::ChatEventTooLarge)
    );
    drop(sub);
    assert_eq!(session.stop().await, link::Outcome::Stopped);
    vm.finish().await;
}

#[tokio::test]
#[ignore = "conformance: needs MUSE_SDK_PATH and uv; run with --ignored"]
async fn link_tts_streams_with_and_without_fallback() {
    let vm = spawn_vm("link_tts").await;
    let session = vm.registered(&Arc::new(TestHandler::default())).await;

    let mut audio = Vec::new();
    let mut s = session.stream_tts("m 1").await.unwrap(); // 404, then the fallback
    while let Some(c) = s.next_chunk().await.unwrap() {
        assert!(c.len() <= 16 * 1024);
        audio.extend(c);
    }
    assert_eq!(Sha256::digest(&audio), Sha256::digest(pattern(63_005)));

    let mut audio = Vec::new();
    let mut s = session.stream_tts("a/b?c=\u{e9}-_.!~*'()").await.unwrap();
    while let Some(c) = s.next_chunk().await.unwrap() {
        audio.extend(c);
    }
    assert_eq!(audio, pattern(20_000));

    assert_eq!(
        session.stream_tts("x").await.err(),
        Some(LinkError::Http {
            status: 500,
            path: "/api/voice/tts-stream".into()
        })
    );
    assert_eq!(
        session.stream_tts("y").await.err(),
        Some(LinkError::Http {
            status: 404,
            path: "/voice/tts-stream".into()
        })
    );
    let mut s = session.stream_tts("z").await.unwrap();
    assert_eq!(s.next_chunk().await.unwrap().unwrap().len(), 3000);
    drop(s); // cancels the unfinished response
    assert_eq!(session.stop().await, link::Outcome::Stopped);
    vm.finish().await;
}

// ---------------------------------------------------------------------------
// The M3 gate: the whole service against a fake account API and fake VM
// ---------------------------------------------------------------------------

use dotdot_bridge::config::MuseChat;
use dotdot_bridge::muse::api::ApiClient;
use dotdot_bridge::muse::cli::{self as muse_cli, AskArgs};
use dotdot_bridge::muse::service::{
    HttpAccount, LinkServe, MuseService, Service, ServiceConfig, StopHandle,
};
use dotdot_bridge::muse::state::{Pairing, StateStore};
use std::time::UNIX_EPOCH;

const SVC_NOW: u64 = 1_796_947_200; // 2026-12-11T00:00:00Z
const SVC_SDK_TOKEN: &str = "mgst_conformance_token";

/// Answers `dot.ping` and records which device token was saved when it ran.
struct SvcHandler {
    store: StateStore,
    access_tokens: Mutex<Vec<String>>,
}

impl CommandHandler for SvcHandler {
    async fn run_command(&self, name: String, params: Value, _timeout_ms: Option<u64>) -> Value {
        match name.as_str() {
            "dot.ping" => {
                let saved = self.store.load_pairing().unwrap().map(|p| p.access_token);
                self.access_tokens
                    .lock()
                    .unwrap()
                    .push(saved.unwrap_or_default());
                json!({"ok": true, "payload": {"pong": params}})
            }
            _ => json!({"ok": false, "error": "unknown command"}),
        }
    }
}

struct Svc {
    _dir: tempfile::TempDir,
    store: StateStore,
    handler: Arc<SvcHandler>,
    service: Arc<MuseService<SvcHandler>>,
}

/// A service on a store holding a pairing saved `age_secs` ago, wired to the
/// fake VM's account API and Noise port over plain http / ws.
fn svc(vm: &FakeVm, age_secs: u64) -> Svc {
    let dir = tempfile::tempdir().unwrap();
    let store = StateStore::new(dir.path().join("muse"));
    let identity = store.identity_with(|| "02:00:00:ab:cd:ef".into()).unwrap();
    let mut pairing = Pairing::new("access-1", "hatch_refresh:refresh-1", NODE_ID);
    pairing.username = Some("user@example.com".into());
    pairing.access_token_saved_at = Some(json!(SVC_NOW - age_secs));
    store.save_pairing(&pairing).unwrap();

    let handler = Arc::new(SvcHandler {
        store: store.clone(),
        access_tokens: Mutex::new(Vec::new()),
    });
    let mut config = ServiceConfig::new(store.clone()).insecure_api_root_for_tests(format!(
        "http://127.0.0.1:{}",
        vm.api_port.expect("a svc_* scenario")
    ));
    config.sdk_token = Some(SVC_SDK_TOKEN.into());
    let account = HttpAccount::new(ApiClient::insecure_http_for_tests().unwrap());
    let serve =
        LinkServe::new(handler.clone()).insecure_ws_for_tests(format!("127.0.0.1:{}", vm.port));
    let service = Service::new(config, identity, account, serve)
        .unwrap()
        .with_wall_clock(|| UNIX_EPOCH + Duration::from_secs(SVC_NOW));
    Svc {
        _dir: dir,
        store,
        handler,
        service: Arc::new(service),
    }
}

async fn wait_until(what: &str, mut cond: impl FnMut() -> bool) {
    tokio::time::timeout(Duration::from_secs(30), async {
        while !cond() {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("timed out waiting for {what}"));
}

async fn stop_and_join(
    stop: StopHandle,
    run: tokio::task::JoinHandle<Result<link::Outcome, dotdot_bridge::muse::service::ServiceError>>,
) {
    stop.stop();
    let outcome = tokio::time::timeout(Duration::from_secs(10), run)
        .await
        .expect("the service did not stop")
        .unwrap()
        .unwrap();
    assert_eq!(outcome, link::Outcome::Stopped);
}

#[tokio::test]
#[ignore = "conformance: needs MUSE_SDK_PATH and uv; run with --ignored"]
async fn service_rotates_tokens_reconnects_serves_invokes_and_unpairs() {
    let vm = spawn_vm("svc_lifecycle").await;
    let svc = svc(&vm, 4 * 3600);
    let stop = svc.service.stop_handle();
    let run = tokio::spawn({
        let service = svc.service.clone();
        async move { service.run().await }
    });
    // The VM pushes link.unpaired on the second connection: the owner goes.
    wait_until("the pairing to be removed", || {
        svc.store.load_pairing().unwrap().is_none()
    })
    .await;
    stop_and_join(stop, run).await;
    // Each invoke ran with the token the service had rotated to by then, and
    // the rotated tokens were what the store held.
    assert_eq!(
        *svc.handler.access_tokens.lock().unwrap(),
        ["access-2", "access-3"]
    );
    assert!(svc.store.load_dot_state().unwrap().is_none());
    assert!(svc.store.dir().join("identity.json").exists());
    vm.finish().await;
}

#[tokio::test]
#[ignore = "conformance: needs MUSE_SDK_PATH and uv; run with --ignored"]
async fn service_goes_unpaired_when_the_refresh_token_is_revoked() {
    let vm = spawn_vm("svc_revoked").await;
    let svc = svc(&vm, 4 * 3600);
    svc.store.dot_state().unwrap();
    let stop = svc.service.stop_handle();
    let run = tokio::spawn({
        let service = svc.service.clone();
        async move { service.run().await }
    });
    wait_until("the pairing to be removed", || {
        svc.store.load_pairing().unwrap().is_none()
    })
    .await;
    assert!(svc.store.load_dot_state().unwrap().is_none());
    // The VM scenario checks that nothing else was contacted.
    vm.finish().await;
    stop_and_join(stop, run).await;
}

#[tokio::test]
#[ignore = "conformance: needs MUSE_SDK_PATH and uv; run with --ignored"]
async fn ask_follows_a_new_dedicated_chat_and_fetches_the_spoken_reply() {
    let vm = spawn_vm("svc_ask").await;
    let svc = svc(&vm, 3600); // fresh: no refresh
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("reply.mp3");
    let args = AskArgs {
        text: Some("What is 2+2?".into()),
        wav: None,
        out: Some(out.clone()),
        wait: Duration::from_secs(30),
    };
    let report = muse_cli::ask(&svc.service, MuseChat::Dedicated, &args).await;
    assert_eq!(report.code, 0, "{report:?}");
    assert_eq!(report.stdout, "Four.\n");
    assert!(report.stderr.contains("Wrote 50000 bytes"), "{report:?}");
    assert_eq!(std::fs::read(&out).unwrap(), pattern(50_000));
    // The chat id was made once and kept.
    assert!(svc.store.load_dot_state().unwrap().is_some());
    vm.finish().await;
}

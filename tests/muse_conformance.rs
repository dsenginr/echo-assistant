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
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine;
use dotdot_bridge::muse::connection::{
    ConnectError, ConnectOptions, Connection, Endpoint, HttpStreamOptions, Outcome, RequestError,
    StreamLimits,
};
use dotdot_bridge::muse::envelope::{Header, ServiceType};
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
    let port = tokio::time::timeout(Duration::from_secs(180), async {
        while let Some(line) = lines.next_line().await.expect("read fake VM stdout") {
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

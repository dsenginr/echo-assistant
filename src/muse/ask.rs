// Ported from Meta's Muse Gadget SDK (facebookincubator/muse-gadget-sdk,
// commit 32258a9ad96e25523be1d6b36817df13ce5606a6): `send_and_wait` and `_follow`
// of linux/src/musegadget/service.py.
// Copyright (c) Meta Platforms, Inc. and affiliates.
// Licensed under the Apache License, Version 2.0. See NOTICE.

//! One question, one answer: send a message to Muse and wait for the reply.
//!
//! [`send_and_wait`] is the SDK's function of the same name. The chat
//! subscription opens before the message goes; the answer is what follows the
//! message's own `message.user` event (or names it as parent), picked out by a
//! [`ReplyReader`]. A side chat Muse does not know yet (`404` on the
//! subscription) is created by the message, so the message goes first and the
//! chat is followed afterwards.
//!
//! The subscription and the send are reached through [`ChatPort`], which
//! [`LinkSession`] implements, so the algorithm runs against a scripted port in
//! the unit tests. Every wait uses `tokio::time`, so tests run on paused time;
//! the instants [`MuseTurn`] wants are derived from it.
//!
//! Differences from the SDK:
//!
//! * The SDK returns dictionaries; results here are [`Answer`] and
//!   [`AskError`]. `Rejected`, `NotSent` and `SentUnknown` correspond to its
//!   `ok: false` results, `Answer::reply == None` to `reply: None`.
//! * The follower runs as a task feeding a channel, and the reader is driven
//!   from the caller's task, so no lock is shared.
//! * [`Answer::reply_message_id`] names the last reply that has text, which is
//!   what [`fetch_tts`] needs.

use std::pin::Pin;
use std::time::{Duration, Instant as StdInstant};

use futures_util::{Stream, StreamExt};
use serde_json::Value;
use tokio::sync::mpsc;
use tokio::time::Instant;

use super::link::{self, LinkError, LinkSession, Reply};
use super::turn::{MuseTurn, ReplyReader, TurnOptions};

/// How often the answer is looked at when nothing arrives (`REPLY_POLL_S`).
pub const REPLY_POLL: Duration = Duration::from_millis(500);
/// How long the follower gets to wind down after the answer (`CLEANUP_S`).
pub const CLEANUP: Duration = Duration::from_secs(2);
/// The longest reply audio [`fetch_tts`] keeps.
pub const MAX_TTS_BYTES: usize = 16 * 1024 * 1024;

/// A chat subscription as a stream of events.
pub type EventStream = Pin<Box<dyn Stream<Item = Result<Value, LinkError>> + Send>>;

/// What to send.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outgoing {
    /// A text message. `modality` is `"text"`, or `"voice"` for a reply that
    /// [`fetch_tts`] can speak.
    Text {
        message: String,
        modality: String,
        device: Option<String>,
    },
    /// A WAV voice note (at most 2 MiB), with an optional text item before it.
    Voice {
        wav: Vec<u8>,
        message: String,
        modality: Option<String>,
        device: Option<String>,
    },
}

/// The two operations [`send_and_wait`] needs from a Muse session.
pub trait ChatPort: Send + Sync {
    /// Open the chat subscription (`None`: the main chat). Resolves once Muse
    /// has accepted it; a missing side chat is `LinkError::Http { status: 404 }`.
    fn subscribe(
        &self,
        session_id: Option<&str>,
    ) -> impl std::future::Future<Output = Result<EventStream, LinkError>> + Send;

    /// Post the message and return Muse's acknowledgement.
    fn send(
        &self,
        outgoing: &Outgoing,
        session_id: Option<&str>,
    ) -> impl std::future::Future<Output = Result<Reply, LinkError>> + Send;
}

impl ChatPort for LinkSession {
    async fn subscribe(&self, session_id: Option<&str>) -> Result<EventStream, LinkError> {
        let sub = self.subscribe_chat(session_id).await?;
        Ok(Box::pin(sub.into_stream()))
    }

    async fn send(
        &self,
        outgoing: &Outgoing,
        session_id: Option<&str>,
    ) -> Result<Reply, LinkError> {
        match outgoing {
            Outgoing::Text {
                message,
                modality,
                device,
            } => {
                self.send_chat(message, session_id, modality, device.as_deref())
                    .await
            }
            Outgoing::Voice {
                wav,
                message,
                modality,
                device,
            } => {
                self.send_voice(
                    wav,
                    session_id,
                    message,
                    modality.as_deref(),
                    device.as_deref(),
                )
                .await
            }
        }
    }
}

/// Muse's answer to a message that was delivered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Answer {
    /// The answer's text (blank-line separated when Muse sent several
    /// messages; `""` when it finished without text). `None`: no answer, see
    /// `detail`.
    pub reply: Option<String>,
    /// The wait ran out, or the stream ended, while Muse was still answering.
    pub partial: bool,
    /// Why there is no (complete) answer.
    pub detail: Option<String>,
    /// The last reply message that has text.
    pub reply_message_id: Option<String>,
}

/// A message that did not get an answer, because it was not (surely) sent.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AskError {
    /// Nothing was sent.
    #[error("{0}")]
    NotSent(String),
    /// Muse refused the message.
    #[error("{0}")]
    Rejected(String),
    /// The send did not finish; the message may have arrived.
    #[error("{0}")]
    SentUnknown(String),
}

impl AskError {
    /// Whether the message may have been delivered anyway.
    pub fn maybe_delivered(&self) -> bool {
        matches!(self, Self::SentUnknown(_))
    }
}

/// Why a stream failed, without text a server could have put there.
fn problem_text(err: &LinkError) -> String {
    match err {
        LinkError::Http { status, .. } => format!("HTTP {status}"),
        LinkError::ChatEventTooLarge => err.to_string(),
        _ => "the reply stream failed".to_string(),
    }
}

enum Feed {
    Item(Result<Value, LinkError>),
    End,
}

struct Follower {
    rx: mpsc::Receiver<Feed>,
    task: tokio::task::JoinHandle<()>,
}

impl Follower {
    fn spawn(mut stream: EventStream) -> Self {
        let (tx, rx) = mpsc::channel(256);
        let task = tokio::spawn(async move {
            while let Some(item) = stream.next().await {
                let failed = item.is_err();
                if tx.send(Feed::Item(item)).await.is_err() || failed {
                    return;
                }
            }
            let _ = tx.send(Feed::End).await;
        });
        Self { rx, task }
    }

    /// Bounded, so a stalled transport cannot hold the caller.
    async fn finish(self) {
        self.task.abort();
        let _ = tokio::time::timeout(CLEANUP, self.task).await;
    }
}

/// The instants of [`MuseTurn`] follow the tokio clock, so tests on paused time
/// see the turn age too.
struct TurnClock {
    std: StdInstant,
    tokio: Instant,
}

impl TurnClock {
    fn new() -> Self {
        Self {
            std: StdInstant::now(),
            tokio: Instant::now(),
        }
    }

    fn now(&self) -> StdInstant {
        self.std + Instant::now().saturating_duration_since(self.tokio)
    }
}

/// The follower's channel, or the reason it ended.
struct Following {
    follower: Option<Follower>,
    problem: Option<String>,
}

impl Following {
    fn open(stream: EventStream) -> Self {
        Self {
            follower: Some(Follower::spawn(stream)),
            problem: None,
        }
    }

    fn closed(problem: String) -> Self {
        Self {
            follower: None,
            problem: Some(problem),
        }
    }

    fn done(&self) -> bool {
        self.follower.is_none()
    }

    /// Wait for the next feed item and apply it to `reader`. Pending forever
    /// when the stream is done.
    async fn next(&mut self, reader: &mut ReplyReader, clock: &TurnClock) {
        let Some(follower) = self.follower.as_mut() else {
            std::future::pending::<()>().await;
            return;
        };
        let end = match follower.rx.recv().await {
            Some(Feed::Item(Ok(event))) => match reader.take(&event, clock.now()) {
                Ok(_) => None,
                Err(e) => Some(e.to_string()),
            },
            Some(Feed::Item(Err(e))) => Some(problem_text(&e)),
            Some(Feed::End) | None => Some("Muse closed the reply stream".to_string()),
        };
        if let Some(problem) = end {
            self.problem = Some(problem);
            if let Some(f) = self.follower.take() {
                f.finish().await;
            }
        }
    }

    async fn finish(&mut self) {
        if let Some(f) = self.follower.take() {
            f.finish().await;
        }
    }
}

fn reply_message_id(turn: &MuseTurn) -> Option<String> {
    turn.replies()
        .iter()
        .rev()
        .find(|r| !r.text.trim().is_empty())
        .map(|r| r.message_id.clone())
}

/// Send `outgoing` and wait up to `wait` in all for Muse's answer.
///
/// `session_id` is the chat to use (`None`: the main chat). See the module
/// documentation for the algorithm.
pub async fn send_and_wait<P: ChatPort>(
    port: &P,
    outgoing: &Outgoing,
    session_id: Option<&str>,
    wait: Duration,
) -> Result<Answer, AskError> {
    let deadline = Instant::now() + wait;
    let wait_s = wait.as_secs_f64();
    let clock = TurnClock::new();
    let mut reader = ReplyReader::new(MuseTurn::new(
        session_id.map(str::to_string),
        TurnOptions::default(),
        clock.now(),
    ));

    // 1. Follow the chat before the message goes.
    let mut fresh = false;
    let mut stream = match tokio::time::timeout_at(deadline, port.subscribe(session_id)).await {
        Ok(Ok(events)) => Following::open(events),
        Ok(Err(LinkError::Http { status: 404, .. })) if session_id.is_some() => {
            fresh = true; // Muse does not know this side chat; the message creates it
            Following::closed(String::new())
        }
        Ok(Err(e)) => {
            return Err(AskError::NotSent(format!(
                "could not follow Muse's replies ({}); the message was not sent",
                problem_text(&e)
            )));
        }
        Err(_) => {
            return Err(AskError::NotSent(
                "could not follow Muse's replies (it did not open in time); the message was not sent"
                    .to_string(),
            ));
        }
    };

    let outcome = converse(
        port,
        outgoing,
        session_id,
        wait_s,
        deadline,
        &clock,
        &mut reader,
        &mut stream,
        fresh,
    )
    .await;
    stream.finish().await;
    outcome
}

#[allow(clippy::too_many_arguments)]
async fn converse<P: ChatPort>(
    port: &P,
    outgoing: &Outgoing,
    session_id: Option<&str>,
    wait_s: f64,
    deadline: Instant,
    clock: &TurnClock,
    reader: &mut ReplyReader,
    stream: &mut Following,
    fresh: bool,
) -> Result<Answer, AskError> {
    // 2. Send, still reading events (they are held until the acknowledgement).
    let sent = {
        let sending = port.send(outgoing, session_id);
        tokio::pin!(sending);
        loop {
            tokio::select! {
                sent = &mut sending => break sent,
                _ = tokio::time::sleep_until(deadline) => {
                    return Err(AskError::SentUnknown(format!(
                        "Muse did not acknowledge the message within {wait_s} seconds"
                    )));
                }
                () = stream.next(reader, clock) => {}
            }
        }
    };
    let reply = match sent {
        Ok(reply) if reply.ok => reply,
        Ok(reply) => {
            return Err(AskError::Rejected(
                link::acknowledgement(&reply)
                    .err()
                    .map_or_else(|| "Muse rejected the message".into(), |e| e.to_string()),
            ));
        }
        Err(e @ (LinkError::Rejected { .. } | LinkError::NotConnected | LinkError::VoiceSize)) => {
            return Err(AskError::Rejected(e.to_string()));
        }
        Err(e) => return Err(AskError::SentUnknown(e.to_string())),
    };
    let ack = match link::acknowledgement(&reply) {
        Ok(map) => Value::Object(map.clone()),
        Err(e) => {
            return Ok(Answer {
                reply: None,
                partial: false,
                detail: Some(e.to_string()),
                reply_message_id: None,
            });
        }
    };
    if let Err(e) = reader.acknowledge(&ack, fresh, clock.now()) {
        return Ok(Answer {
            reply: None,
            partial: false,
            detail: Some(e.to_string()),
            reply_message_id: None,
        });
    }

    // 3. A side chat the message created is followed from here.
    if fresh {
        *stream = match tokio::time::timeout_at(deadline, port.subscribe(session_id)).await {
            Ok(Ok(events)) => Following::open(events),
            Ok(Err(e)) => Following::closed(problem_text(&e)),
            Err(_) => Following::closed("it did not open in time".to_string()),
        };
    }

    // 4. Wait for the answer.
    loop {
        let now = clock.now();
        let turn = reader.turn();
        let text = reader.reply_text();
        // A blank answer waits for settled(), which leaves time for late text.
        if turn.settled(now) || (!text.is_empty() && turn.complete(now)) {
            return Ok(Answer {
                reply: Some(text),
                partial: false,
                detail: None,
                reply_message_id: reply_message_id(turn),
            });
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if stream.done() || remaining.is_zero() {
            let detail = if stream.done() {
                if stream.problem.as_deref().is_none_or(str::is_empty) {
                    "Muse closed the reply stream".to_string()
                } else {
                    stream.problem.clone().unwrap_or_default()
                }
            } else {
                format!("no answer within {wait_s} seconds")
            };
            let id = reply_message_id(turn);
            return Ok(if text.is_empty() {
                Answer {
                    reply: None,
                    partial: false,
                    detail: Some(detail),
                    reply_message_id: None,
                }
            } else {
                Answer {
                    reply: Some(text),
                    partial: true,
                    detail: Some(detail),
                    reply_message_id: id,
                }
            });
        }
        tokio::select! {
            () = stream.next(reader, clock) => {}
            _ = tokio::time::sleep(remaining.min(REPLY_POLL)) => {}
        }
    }
}

/// Fetch the MP3 of a voice-modality reply (`stream_tts`), up to
/// [`MAX_TTS_BYTES`], within `timeout`.
pub async fn fetch_tts(
    session: &LinkSession,
    message_id: &str,
    timeout: Duration,
) -> Result<Vec<u8>, LinkError> {
    let read = async {
        let mut stream = session.stream_tts(message_id).await?;
        let mut audio = Vec::new();
        while let Some(chunk) = stream.next_chunk().await? {
            if audio.len() + chunk.len() > MAX_TTS_BYTES {
                break;
            }
            audio.extend_from_slice(&chunk);
        }
        Ok(audio)
    };
    tokio::time::timeout(timeout, read)
        .await
        .map_err(|_| LinkError::Timeout)?
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::sync::Mutex;
    use tokio::sync::mpsc::unbounded_channel;

    // ----- events (the shapes of turn.rs's reader tests, chat "main") -------

    fn ev(name: &str, id: Option<&str>, parent: Option<&str>, extra: Value) -> Value {
        let mut payload = json!({"session_id": "main"});
        if let Some(id) = id {
            payload["message_id"] = json!(id);
        }
        if let Some(p) = parent {
            payload["parent_message_id"] = json!(p);
        }
        for (k, v) in extra.as_object().unwrap() {
            payload[k] = v.clone();
        }
        json!({"type": "event", "event": name, "payload": payload})
    }

    fn note() -> Value {
        json!({"type": "event", "event": "message.user",
               "payload": {"session_id": "main", "message_id": "u1", "role": "user", "text": "2 + 2?"}})
    }

    fn answer() -> Vec<Value> {
        vec![
            note(),
            ev("delta.message_start", Some("r1"), None, json!({})),
            ev(
                "delta.text_append",
                Some("r1"),
                Some("r1"),
                json!({"text": "Four"}),
            ),
            ev(
                "delta.message_done",
                Some("r1"),
                None,
                json!({"display_text": "Four."}),
            ),
            ev("task.status", None, None, json!({"status": "completed"})),
            ev("agent.status", None, None, json!({"activity_code": "idle"})),
        ]
    }

    fn ack() -> Reply {
        Reply {
            ok: true,
            status: 200,
            response: json!({"message_id": "u1", "session_id": "main"}),
        }
    }

    type Script = Vec<Result<Value, LinkError>>;

    /// A port whose subscription replays a script, optionally keeping the
    /// stream open afterwards.
    struct Port {
        subscribes: Mutex<Vec<Result<Script, LinkError>>>,
        send_result: Mutex<Option<Result<Reply, LinkError>>>,
        stall_send: bool,
        keep_open: bool,
        log: Mutex<Vec<&'static str>>,
        held_open: Mutex<Vec<mpsc::UnboundedSender<Result<Value, LinkError>>>>,
    }

    impl Port {
        fn new(subscribes: Vec<Result<Script, LinkError>>) -> Self {
            Self {
                subscribes: Mutex::new(subscribes),
                send_result: Mutex::new(Some(Ok(ack()))),
                stall_send: false,
                keep_open: true,
                log: Mutex::new(Vec::new()),
                held_open: Mutex::new(Vec::new()),
            }
        }

        fn log(&self) -> Vec<&'static str> {
            self.log.lock().unwrap().clone()
        }
    }

    impl ChatPort for Port {
        async fn subscribe(&self, _session_id: Option<&str>) -> Result<EventStream, LinkError> {
            self.log.lock().unwrap().push("subscribe");
            let next = self.subscribes.lock().unwrap().remove(0)?;
            let (tx, rx) = unbounded_channel();
            for item in next {
                tx.send(item).unwrap();
            }
            if self.keep_open {
                self.held_open.lock().unwrap().push(tx);
            }
            Ok(Box::pin(
                tokio_stream_from(rx), // never ends while `tx` is held
            ))
        }

        async fn send(
            &self,
            _outgoing: &Outgoing,
            _session_id: Option<&str>,
        ) -> Result<Reply, LinkError> {
            self.log.lock().unwrap().push("send");
            if self.stall_send {
                std::future::pending::<()>().await;
            }
            self.send_result.lock().unwrap().take().unwrap()
        }
    }

    fn tokio_stream_from(
        rx: mpsc::UnboundedReceiver<Result<Value, LinkError>>,
    ) -> impl Stream<Item = Result<Value, LinkError>> + Send {
        futures_util::stream::unfold(rx, |mut rx| async move {
            let item = rx.recv().await?;
            Some((item, rx))
        })
    }

    fn text() -> Outgoing {
        Outgoing::Text {
            message: "2 + 2?".into(),
            modality: "text".into(),
            device: None,
        }
    }

    fn items(events: Vec<Value>) -> Script {
        events.into_iter().map(Ok).collect()
    }

    const WAIT: Duration = Duration::from_secs(30);

    #[tokio::test(start_paused = true)]
    async fn answer_on_the_main_chat_is_returned_once_muse_finishes() {
        let port = Port::new(vec![Ok(items(answer()))]);
        let got = send_and_wait(&port, &text(), Some("main"), WAIT)
            .await
            .unwrap();
        assert_eq!(got.reply.as_deref(), Some("Four."));
        assert!(!got.partial && got.detail.is_none());
        assert_eq!(got.reply_message_id.as_deref(), Some("r1"));
        assert_eq!(port.log(), ["subscribe", "send"]);
    }

    #[tokio::test(start_paused = true)]
    async fn a_new_side_chat_is_created_by_the_message_then_followed() {
        let port = Port::new(vec![]);
        let mut ack = ack();
        ack.response = json!({"message_id": "u1", "session_id": "side"});
        *port.send_result.lock().unwrap() = Some(Ok(ack));
        let side_answer: Vec<Value> = answer()
            .into_iter()
            .map(|mut e| {
                e["payload"]["session_id"] = json!("side");
                e
            })
            .collect();
        *port.subscribes.lock().unwrap() = vec![
            Err(LinkError::Http {
                status: 404,
                path: "/chat/subscribe".into(),
            }),
            Ok(items(side_answer)),
        ];
        let got = send_and_wait(&port, &text(), Some("side"), WAIT)
            .await
            .unwrap();
        assert_eq!(got.reply.as_deref(), Some("Four."));
        assert_eq!(port.log(), ["subscribe", "send", "subscribe"]);
    }

    #[tokio::test(start_paused = true)]
    async fn a_404_without_a_chat_id_is_a_failure() {
        let port = Port::new(vec![Err(LinkError::Http {
            status: 404,
            path: "/chat/subscribe".into(),
        })]);
        let err = send_and_wait(&port, &text(), None, WAIT).await.unwrap_err();
        assert_eq!(
            err,
            AskError::NotSent(
                "could not follow Muse's replies (HTTP 404); the message was not sent".into()
            )
        );
        assert_eq!(port.log(), ["subscribe"]);
    }

    #[tokio::test(start_paused = true)]
    async fn a_refused_subscription_sends_nothing() {
        let port = Port::new(vec![Err(LinkError::Http {
            status: 403,
            path: "/chat/subscribe".into(),
        })]);
        let err = send_and_wait(&port, &text(), Some("main"), WAIT)
            .await
            .unwrap_err();
        assert_eq!(
            err,
            AskError::NotSent(
                "could not follow Muse's replies (HTTP 403); the message was not sent".into()
            )
        );
        assert!(!err.maybe_delivered());
        assert_eq!(port.log(), ["subscribe"]);
    }

    #[tokio::test(start_paused = true)]
    async fn a_rejected_message_is_reported_as_rejected() {
        let port = Port::new(vec![Ok(items(vec![]))]);
        *port.send_result.lock().unwrap() = Some(Err(LinkError::Rejected { status: Some(400) }));
        let err = send_and_wait(&port, &text(), Some("main"), WAIT)
            .await
            .unwrap_err();
        assert_eq!(
            err,
            AskError::Rejected("Muse rejected conversation request: HTTP 400".into())
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_stalled_send_gives_up_at_the_deadline_with_sent_unknown() {
        let mut port = Port::new(vec![Ok(items(vec![]))]);
        port.stall_send = true;
        let started = Instant::now();
        let err = send_and_wait(&port, &text(), Some("main"), Duration::from_millis(300))
            .await
            .unwrap_err();
        assert_eq!(
            err,
            AskError::SentUnknown("Muse did not acknowledge the message within 0.3 seconds".into())
        );
        assert!(err.maybe_delivered());
        assert!(started.elapsed() < Duration::from_millis(300) + CLEANUP + REPLY_POLL);
    }

    #[tokio::test(start_paused = true)]
    async fn no_answer_in_time_says_so_after_the_message_was_acknowledged() {
        // Only the user's own message arrives; Muse never answers.
        let port = Port::new(vec![Ok(items(vec![note()]))]);
        let got = send_and_wait(&port, &text(), Some("main"), Duration::from_millis(300))
            .await
            .unwrap();
        assert_eq!(got.reply, None);
        assert_eq!(got.detail.as_deref(), Some("no answer within 0.3 seconds"));
        assert!(!got.partial);
    }

    #[tokio::test(start_paused = true)]
    async fn the_wait_running_out_mid_answer_returns_what_arrived_as_partial() {
        let events = vec![
            note(),
            ev("delta.message_start", Some("r1"), None, json!({})),
            ev(
                "delta.text_append",
                Some("r1"),
                Some("r1"),
                json!({"text": "Fo"}),
            ),
        ];
        let port = Port::new(vec![Ok(items(events))]);
        let got = send_and_wait(&port, &text(), Some("main"), Duration::from_secs(5))
            .await
            .unwrap();
        assert!(got.partial);
        assert_eq!(got.reply.as_deref(), Some("Fo"));
        assert_eq!(got.detail.as_deref(), Some("no answer within 5 seconds"));
    }

    #[tokio::test(start_paused = true)]
    async fn the_subscription_ending_mid_wait_is_reported() {
        let mut port = Port::new(vec![Ok(items(vec![note()]))]);
        port.keep_open = false;
        let got = send_and_wait(&port, &text(), Some("main"), WAIT)
            .await
            .unwrap();
        assert_eq!(got.reply, None);
        assert_eq!(got.detail.as_deref(), Some("Muse closed the reply stream"));
    }

    #[tokio::test(start_paused = true)]
    async fn a_failing_stream_is_reported_without_server_text() {
        let events: Script = vec![
            Ok(note()),
            Err(LinkError::Http {
                status: 502,
                path: "/chat/subscribe".into(),
            }),
        ];
        let port = Port::new(vec![Ok(events)]);
        let got = send_and_wait(&port, &text(), Some("main"), WAIT)
            .await
            .unwrap();
        assert_eq!(got.detail.as_deref(), Some("HTTP 502"));
    }

    #[tokio::test(start_paused = true)]
    async fn a_task_finished_without_text_is_an_empty_answer() {
        let events = vec![
            note(),
            ev("task.status", None, None, json!({"status": "completed"})),
            ev("agent.status", None, None, json!({"activity_code": "idle"})),
        ];
        let port = Port::new(vec![Ok(items(events))]);
        let got = send_and_wait(&port, &text(), Some("main"), WAIT)
            .await
            .unwrap();
        assert_eq!(got.reply.as_deref(), Some(""));
        assert_eq!(got.reply_message_id, None);
    }

    #[tokio::test(start_paused = true)]
    async fn replies_to_other_messages_and_other_chats_are_not_the_answer() {
        let mut other_chat = ev(
            "message.assistant",
            Some("elsewhere"),
            None,
            json!({"display_text": "Wrong chat"}),
        );
        other_chat["payload"]["session_id"] = json!("side");
        let mut events = vec![
            other_chat,
            note(),
            ev(
                "delta.message_start",
                Some("other"),
                Some("someone-else"),
                json!({}),
            ),
            ev(
                "delta.message_done",
                Some("other"),
                None,
                json!({"display_text": "Not yours"}),
            ),
        ];
        events.extend(answer().into_iter().skip(1));
        let port = Port::new(vec![Ok(items(events))]);
        let got = send_and_wait(&port, &text(), Some("main"), WAIT)
            .await
            .unwrap();
        assert_eq!(got.reply.as_deref(), Some("Four."));
    }

    #[tokio::test(start_paused = true)]
    async fn an_acknowledgement_without_a_message_id_is_no_answer() {
        let port = Port::new(vec![Ok(items(answer()))]);
        *port.send_result.lock().unwrap() = Some(Ok(Reply {
            ok: true,
            status: 200,
            response: json!({"session_id": "main"}),
        }));
        let got = send_and_wait(&port, &text(), Some("main"), WAIT)
            .await
            .unwrap();
        assert_eq!(got.reply, None);
        assert_eq!(
            got.detail.as_deref(),
            Some("Muse chat acknowledgement omitted the user message ID")
        );
    }
}

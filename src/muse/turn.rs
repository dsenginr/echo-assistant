// Ported from Meta's Muse Gadget SDK (facebookincubator/muse-gadget-sdk,
// commit 32258a9ad96e25523be1d6b36817df13ce5606a6): linux/src/musegadget/muse_turn.py
// and the `_ReplyReader` / `_reply_text` helpers of linux/src/musegadget/service.py.
// Copyright (c) Meta Platforms, Inc. and affiliates.
// Licensed under the Apache License, Version 2.0. See NOTICE.

//! One request a gadget sends to Muse, followed through Muse's chat event stream.
//!
//! Create a [`MuseTurn`] before sending the request, feed it every event of the
//! chat subscription, and acknowledge it with the response to the chat request.
//! It returns typed [`TurnEvent`]s for this request only:
//!
//! * [`TurnEvent::AgentStatus`] when Muse reports public progress on the request.
//! * [`TurnEvent::Reply`] each time one of Muse's answer messages changes.
//! * [`TurnEvent::TaskFinished`] when Muse reports the request's task terminal.
//!
//! Events that arrive before the acknowledgement are held and returned by
//! [`MuseTurn::acknowledge`]. Events from other chats, other requests, and
//! earlier turns (see [`ReplayScope`]) are dropped. [`MuseTurn::complete`] says
//! when Muse is done answering.
//!
//! [`ReplyReader`] is the layer between the subscription and the turn: it
//! deduplicates events by `seq`, holds them until Muse acknowledges the request,
//! and passes the turn only what follows the request's own `message.user` event.
//!
//! The port is network-free and takes every instant as an argument (the Python
//! calls `time.monotonic()`), so tests run on a manual clock. Production code
//! passes [`SystemClock`]'s `now()`.
//!
//! Differences from the Python that cannot be reproduced exactly:
//!
//! * Events are [`serde_json::Value`]s, which cannot hold a lone UTF-16
//!   surrogate, so the Python's surrogate stripping and `surrogatepass`
//!   byte counting have nothing to act on.
//! * Python raises `TypeError` for an unhashable (list or object) parent id
//!   and `AttributeError` for a non-dict event or acknowledgement. Here an
//!   unhashable parent is a parent that matches nothing, a non-object event
//!   is ignored and a non-object acknowledgement is an invalid acknowledgement.
//! * Python sets of identifiers iterate in hash order, which decides what a
//!   full [`ReplayScope`] evicts when several identifiers arrive at once. The
//!   port retires them in sorted order so the result is reproducible.

use std::collections::{BTreeSet, HashSet, VecDeque};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use serde_json::{Map, Value};
use thiserror::Error;

/// Silence after which a turn without a terminal task status counts as answered.
pub const REPLY_QUIET_S: f64 = 3.0;
/// Silence after which an unanswered follow-up stops holding the turn open.
pub const DETAIL_REPLY_QUIET_S: f64 = 30.0;
/// Wait after a terminal task with blank replies, for reordered text to arrive.
pub const EMPTY_REPLY_GRACE_S: f64 = 1.0;

/// Longest chat identifier, counted in characters as the SDK does.
pub const MAX_ID_BYTES: usize = 512;
/// Events a turn holds before its acknowledgement.
pub const MAX_PENDING_EVENTS: usize = 64;
/// Text bytes a turn holds before its acknowledgement, and the cap on one reply's text.
pub const MAX_TEXT_BYTES: usize = 64 * 1024;
/// Assistant messages one request may produce.
pub const MAX_MESSAGES: usize = 32;
/// Distinct identifiers one dedicated-chat turn may observe.
pub const MAX_OBSERVED_IDS: usize = 256;
/// Messages remembered as foreign.
pub const MAX_IGNORED_MESSAGES: usize = 256;
/// Events the reader holds before the acknowledgement.
pub const MAX_HELD_EVENTS: usize = 64;
/// Text bytes the reader holds before the acknowledgement.
pub const MAX_HELD_TEXT_BYTES: usize = 64 * 1024;
/// Identifiers a [`ReplayScope`] remembers by default.
pub const DEFAULT_REPLAY_LIMIT: usize = 2048;

const ACTIVITY_CODES: [&str; 12] = [
    "working",
    "responding",
    "idle",
    "online",
    "thinking",
    "researching",
    "planning",
    "listening",
    "speaking",
    "processing",
    "generating",
    "executing",
];
const TERMINAL_TASK_STATUSES: [&str; 5] =
    ["completed", "failed", "errored", "cancelled", "canceled"];
const STATUS_EVENTS: [&str; 2] = ["agent.status", "task.status"];
const MESSAGE_EVENTS: [&str; 4] = [
    "delta.message_start",
    "delta.text_append",
    "delta.message_done",
    "message.assistant",
];
const TEXT_KEYS: [&str; 4] = ["text", "display_text", "content", "transcript"];

/// Where the Python raises `ValueError` (or `KeyError`).
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum TurnError {
    #[error("Muse returned an oversized chat identifier")]
    OversizedId,
    #[error("Muse returned an invalid chat acknowledgement")]
    InvalidAcknowledgement,
    #[error("Muse chat acknowledgement omitted the user message ID")]
    MissingUserMessageId,
    #[error("Muse did not acknowledge the gadget's dedicated side chat")]
    NotDedicatedChat,
    #[error("Muse returned too many activity identifiers for one turn")]
    TooManyIds,
    #[error("too many chat events before Muse acknowledged the turn")]
    TooManyPendingEvents,
    #[error("Muse returned more than 64 KiB of pending reply text")]
    PendingTextTooLarge,
    #[error("Muse returned more than 64 KiB of reply text")]
    ReplyTextTooLarge,
    #[error("Muse returned too many messages for one request")]
    TooManyMessages,
    /// [`MuseTurn::abandon_reply`] named a message the turn never saw (`KeyError`).
    #[error("no reply with message ID {0:?}")]
    UnknownReply(String),
    #[error("too many chat events before Muse acknowledged the message")]
    TooManyHeldEvents,
    #[error("more than 64 KiB of chat text before Muse acknowledged the message")]
    HeldTextTooLarge,
}

type Result<T> = std::result::Result<T, TurnError>;

// ---------------------------------------------------------------------------
// Clock
// ---------------------------------------------------------------------------

/// A source of monotonic time. Production uses [`SystemClock`].
pub trait Clock: Send + Sync {
    fn now(&self) -> Instant;
}

/// The real monotonic clock.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> Instant {
        Instant::now()
    }
}

/// A clock that moves only when told to, for tests and simulations.
#[derive(Debug)]
pub struct ManualClock {
    now: Mutex<Instant>,
}

impl ManualClock {
    pub fn new() -> Self {
        Self {
            now: Mutex::new(Instant::now()),
        }
    }

    pub fn set(&self, instant: Instant) {
        *lock(&self.now) = instant;
    }

    pub fn advance(&self, by: Duration) {
        *lock(&self.now) += by;
    }
}

impl Default for ManualClock {
    fn default() -> Self {
        Self::new()
    }
}

impl Clock for ManualClock {
    fn now(&self) -> Instant {
        *lock(&self.now)
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

fn quiet_for(now: Instant, since: Instant, seconds: f64) -> bool {
    now.saturating_duration_since(since) >= Duration::from_secs_f64(seconds)
}

// ---------------------------------------------------------------------------
// Value helpers (Python truthiness and `or` chains)
// ---------------------------------------------------------------------------

fn truthy(value: &Value) -> bool {
    match value {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::Number(n) => n.as_f64().is_none_or(|f| f != 0.0),
        Value::String(s) => !s.is_empty(),
        Value::Array(a) => !a.is_empty(),
        Value::Object(o) => !o.is_empty(),
    }
}

/// Python's `a or b or c` over optional lookups: the first truthy value.
fn first_truthy<'a>(values: &[Option<&'a Value>]) -> Option<&'a Value> {
    values.iter().flatten().copied().find(|v| truthy(v))
}

/// A parent reference: Python only ever compares it with strings.
#[derive(Debug, Clone, Copy)]
enum Parent<'a> {
    /// Absent or falsy.
    None,
    Id(&'a str),
    /// Truthy but not a string: it can never match an identifier.
    Other,
}

impl<'a> Parent<'a> {
    fn of(payload: &'a Map<String, Value>) -> Self {
        match first_truthy(&[
            payload.get("reply_to_message_id"),
            payload.get("parent_message_id"),
        ]) {
            None => Parent::None,
            Some(Value::String(s)) => Parent::Id(s),
            Some(_) => Parent::Other,
        }
    }

    fn is_some(self) -> bool {
        !matches!(self, Parent::None)
    }

    fn id(self) -> Option<&'a str> {
        match self {
            Parent::Id(s) => Some(s),
            _ => None,
        }
    }
}

fn strip_controls(text: &str) -> String {
    text.chars()
        .filter(|c| !matches!(*c as u32, 0..=8 | 0x0b..=0x1f | 0x7f..=0x9f))
        .collect()
}

fn too_long(id: &str) -> bool {
    id.chars().take(MAX_ID_BYTES + 1).count() > MAX_ID_BYTES
}

/// Bytes of reply text an event carries, which bounds what is held before the acknowledgement.
fn text_bytes(payload: &Map<String, Value>) -> usize {
    TEXT_KEYS
        .iter()
        .filter_map(|key| payload.get(*key).and_then(Value::as_str))
        .map(str::len)
        .sum()
}

/// The chat an event belongs to: `payload.session_id`, else `event.session_id`.
fn event_session<'a>(event: &'a Value, payload: &'a Map<String, Value>) -> Option<&'a Value> {
    first_truthy(&[payload.get("session_id"), event.get("session_id")])
}

fn is_session(value: Option<&Value>, session_id: &str) -> bool {
    value.and_then(Value::as_str) == Some(session_id)
}

// ---------------------------------------------------------------------------
// Events
// ---------------------------------------------------------------------------

/// Muse's public status for this request; either field is `None` when absent.
///
/// `activity_text` has its control characters removed, except tab and newline.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentStatus {
    pub activity_code: Option<String>,
    pub activity_text: Option<String>,
}

/// One assistant message answering the request, as it stands after the latest event.
///
/// `text` is the best current text: the streamed deltas, replaced by Muse's final
/// text when it sends one. `streamed` is the deltas alone, in arrival order.
/// `bound` is true once the message is proven to answer this request (it arrived
/// on the gadget's own chat, or its parent chain reaches the request) rather than
/// merely carrying no parent on a shared chat. Both texts have their control
/// characters removed, except tab and newline.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reply {
    pub message_id: String,
    pub text: String,
    pub streamed: String,
    pub done: bool,
    pub bound: bool,
}

impl Reply {
    pub fn new(message_id: impl Into<String>) -> Self {
        Self {
            message_id: message_id.into(),
            text: String::new(),
            streamed: String::new(),
            done: false,
            bound: false,
        }
    }
}

/// What a [`MuseTurn`] reports about one chat event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TurnEvent {
    AgentStatus(AgentStatus),
    Reply(Reply),
    /// Muse reported the request's task terminal.
    TaskFinished,
}

fn update_reply(reply: Reply, name: &str, payload: &Map<String, Value>) -> Result<Reply> {
    let Reply {
        message_id,
        mut text,
        mut streamed,
        mut done,
        bound,
    } = reply;
    if name == "delta.text_append"
        && !done
        && let Some(delta) = payload.get("text").and_then(Value::as_str)
        && !delta.is_empty()
    {
        let delta = strip_controls(delta);
        text.push_str(&delta);
        streamed.push_str(&delta);
    }
    if name == "delta.message_done" || name == "message.assistant" {
        let completed: Option<String> = match payload.get("display_text").and_then(Value::as_str) {
            Some(display) => Some(display.to_owned()),
            None => {
                let transcript = payload.get("transcript");
                match transcript.and_then(Value::as_str) {
                    Some(t) => Some(t.to_owned()),
                    None => {
                        let read = transcript
                            .map(|t| transcript_text(t, Some(&message_id)))
                            .unwrap_or_default();
                        if read.is_empty() {
                            payload
                                .get("content")
                                .and_then(Value::as_str)
                                .map(str::to_owned)
                        } else {
                            Some(read)
                        }
                    }
                }
            }
        };
        if let Some(completed) = completed {
            text = strip_controls(&completed);
        }
        if name == "delta.message_done" || display_text_ready(payload) {
            done = true;
        }
    }
    let reply = Reply {
        message_id,
        text,
        streamed,
        done,
        bound,
    };
    if reply.text.len() > MAX_TEXT_BYTES || reply.streamed.len() > MAX_TEXT_BYTES {
        return Err(TurnError::ReplyTextTooLarge);
    }
    Ok(reply)
}

/// `payload.get("display_text_ready") is not False`.
fn display_text_ready(payload: &Map<String, Value>) -> bool {
    payload.get("display_text_ready") != Some(&Value::Bool(false))
}

/// Read only assistant text content from Muse's structured transcript.
///
/// A string is returned as it is. With `message_id`, only the assistant message
/// with that id counts; the last matching assistant message wins.
pub fn transcript_text(value: &Value, message_id: Option<&str>) -> String {
    let Some(object) = value.as_object() else {
        return value.as_str().map(str::to_owned).unwrap_or_default();
    };
    let messages: &[Value] = match object.get("messages") {
        None => &[],
        Some(Value::Array(list)) => list,
        Some(_) => return String::new(),
    };
    let last = messages
        .iter()
        .filter_map(Value::as_object)
        .filter(|m| m.get("role").and_then(Value::as_str) == Some("assistant"))
        .rfind(|m| message_id.is_none_or(|id| m.get("id").and_then(Value::as_str) == Some(id)));
    let Some(last) = last else {
        return String::new();
    };
    let content: &[Value] = match last.get("content") {
        None => &[],
        Some(Value::Array(list)) => list,
        Some(_) => return String::new(),
    };
    content
        .iter()
        .filter_map(Value::as_object)
        .filter(|item| item.get("type").and_then(Value::as_str) == Some("text"))
        .filter_map(|item| item.get("text").and_then(Value::as_str))
        .collect::<Vec<_>>()
        .join("\n")
}

// ---------------------------------------------------------------------------
// ReplayScope
// ---------------------------------------------------------------------------

/// What a retired identifier names. `Message` sorts before `Task`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IdKind {
    Message,
    Task,
}

impl IdKind {
    pub fn as_str(self) -> &'static str {
        match self {
            IdKind::Message => "message",
            IdKind::Task => "task",
        }
    }
}

/// A chat identifier: its kind and its value.
pub type ChatId = (IdKind, String);

#[derive(Debug)]
struct ScopeState {
    limit: usize,
    ids: HashSet<ChatId>,
    order: VecDeque<ChatId>,
}

/// Chat IDs retired by earlier turns on one connection, bounded to `limit` entries.
///
/// Share one scope across the turns of a gadget that owns its chat: events
/// carrying a retired ID are replays and never reach a later turn. Clones share
/// the same set, like the Python object reference.
#[derive(Debug, Clone)]
pub struct ReplayScope(Arc<Mutex<ScopeState>>);

impl Default for ReplayScope {
    fn default() -> Self {
        Self::new(DEFAULT_REPLAY_LIMIT)
    }
}

impl ReplayScope {
    pub fn new(limit: usize) -> Self {
        Self(Arc::new(Mutex::new(ScopeState {
            limit,
            ids: HashSet::new(),
            order: VecDeque::new(),
        })))
    }

    /// The identifiers an event carries: its own message, id and task, plus
    /// (with `include_parents`) the messages it answers.
    pub fn event_ids(event: &Value, include_parents: bool) -> Result<BTreeSet<ChatId>> {
        let mut result = BTreeSet::new();
        let Some(payload) = event.get("payload").and_then(Value::as_object) else {
            return Ok(result);
        };
        let mut keys = vec!["message_id", "id", "task_id"];
        if include_parents {
            keys.extend(["reply_to_message_id", "parent_message_id"]);
        }
        for key in keys {
            if let Some(value) = payload.get(key).and_then(Value::as_str)
                && !value.is_empty()
            {
                if too_long(value) {
                    return Err(TurnError::OversizedId);
                }
                let kind = if key == "task_id" {
                    IdKind::Task
                } else {
                    IdKind::Message
                };
                result.insert((kind, value.to_owned()));
            }
        }
        if let Some(value) = event.get("message_id").and_then(Value::as_str)
            && !value.is_empty()
        {
            if too_long(value) {
                return Err(TurnError::OversizedId);
            }
            result.insert((IdKind::Message, value.to_owned()));
        }
        Ok(result)
    }

    /// Retire identifiers (in the order given), evicting the oldest past the limit.
    pub fn retire<I: IntoIterator<Item = ChatId>>(&self, ids: I) {
        let mut state = lock(&self.0);
        for identifier in ids {
            if state.ids.insert(identifier.clone()) {
                state.order.push_back(identifier);
            }
        }
        while state.order.len() > state.limit {
            if let Some(oldest) = state.order.pop_front() {
                state.ids.remove(&oldest);
            }
        }
    }

    /// Retire the user message of a request no turn will follow, such as a stop request.
    pub fn retire_request(&self, response: &Value) -> Result<()> {
        let ids = acknowledged_message_ids(response)?;
        self.retire(ids.into_iter().map(|id| (IdKind::Message, id)));
        Ok(())
    }

    /// Retire the IDs of an event seen on `session_id` while no turn was open.
    pub fn observe_idle(&self, event: &Value, session_id: Option<&str>) -> Result<()> {
        let Some(payload) = event.get("payload").and_then(Value::as_object) else {
            return Ok(());
        };
        let Some(session_id) = session_id.filter(|s| !s.is_empty()) else {
            return Ok(());
        };
        let tracked = event
            .get("event")
            .and_then(Value::as_str)
            .is_some_and(|name| STATUS_EVENTS.contains(&name) || MESSAGE_EVENTS.contains(&name));
        if event.get("type").and_then(Value::as_str) == Some("event")
            && is_session(event_session(event, payload), session_id)
            && tracked
        {
            self.retire(Self::event_ids(event, true)?);
        }
        Ok(())
    }

    pub fn contains(&self, id: &ChatId) -> bool {
        lock(&self.0).ids.contains(id)
    }

    pub fn len(&self) -> usize {
        lock(&self.0).ids.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// A sorted copy of the retired identifiers.
    pub fn ids(&self) -> BTreeSet<ChatId> {
        lock(&self.0).ids.iter().cloned().collect()
    }

    fn intersects<'a>(&self, ids: impl IntoIterator<Item = &'a ChatId>) -> bool {
        let state = lock(&self.0);
        ids.into_iter().any(|id| state.ids.contains(id))
    }
}

/// The user message IDs a chat acknowledgement names (`message_id`, `reply_to_message_id`).
fn acknowledged_message_ids(response: &Value) -> Result<BTreeSet<String>> {
    let result = response.get("result").unwrap_or(response);
    let Some(result) = result.as_object() else {
        return Err(TurnError::InvalidAcknowledgement);
    };
    let ids: BTreeSet<String> = ["message_id", "reply_to_message_id"]
        .iter()
        .filter_map(|key| result.get(*key).and_then(Value::as_str))
        .filter(|id| !id.is_empty())
        .map(str::to_owned)
        .collect();
    if ids.is_empty() {
        return Err(TurnError::MissingUserMessageId);
    }
    Ok(ids)
}

// ---------------------------------------------------------------------------
// MuseTurn
// ---------------------------------------------------------------------------

/// Options for [`MuseTurn::new`].
#[derive(Debug, Clone, Default)]
pub struct TurnOptions {
    /// The gadget owns the chat: every event on it belongs to the current turn,
    /// and the acknowledgement must confirm the chat as a thread.
    pub owns_chat: bool,
    /// Filters replays of earlier turns on an owned chat.
    pub replay_scope: Option<ReplayScope>,
    /// Assistant messages without a parent that first appear before this
    /// instant are ignored, for example answers to a stop request.
    pub ignore_parentless_until: Option<Instant>,
}

/// Muse's work on one request, bound to the request's acknowledged user message.
///
/// `session_id` is the chat the request goes to; `None` learns it from the
/// acknowledgement. Errors mean Muse's events exceed this turn's size bounds or
/// the acknowledgement is unusable; like the Python, a failed call may have
/// changed some of the turn's state before it failed.
#[derive(Debug)]
pub struct MuseTurn {
    session_id: Option<String>,
    owns_chat: bool,
    acknowledged: bool,
    busy: bool,
    task_finished: bool,
    activity_code: Option<String>,
    last_activity: Instant,
    replay_scope: Option<ReplayScope>,
    ignore_parentless_until: Option<Instant>,
    user_ids: BTreeSet<String>,
    replies: Vec<Reply>,
    pending: Vec<Value>,
    pending_text_bytes: usize,
    observed_ids: BTreeSet<ChatId>,
    running_task_ids: HashSet<String>,
    unanswered_follow_up_ids: HashSet<String>,
    follow_up_task_ids: HashSet<String>,
    ignored_messages: VecDeque<String>,
}

impl MuseTurn {
    /// `now` is the turn's first `last_activity`.
    pub fn new(session_id: Option<String>, options: TurnOptions, now: Instant) -> Self {
        Self {
            session_id,
            owns_chat: options.owns_chat,
            acknowledged: false,
            busy: false,
            task_finished: false,
            activity_code: None,
            last_activity: now,
            replay_scope: options.replay_scope,
            ignore_parentless_until: options.ignore_parentless_until,
            user_ids: BTreeSet::new(),
            replies: Vec::new(),
            pending: Vec::new(),
            pending_text_bytes: 0,
            observed_ids: BTreeSet::new(),
            running_task_ids: HashSet::new(),
            unanswered_follow_up_ids: HashSet::new(),
            follow_up_task_ids: HashSet::new(),
            ignored_messages: VecDeque::new(),
        }
    }

    /// The chat the request goes to, once known.
    pub fn session_id(&self) -> Option<&str> {
        self.session_id.as_deref()
    }

    pub fn owns_chat(&self) -> bool {
        self.owns_chat
    }

    /// The request's user message is known, so events bind as they arrive.
    pub fn acknowledged(&self) -> bool {
        self.acknowledged
    }

    /// Muse reports work in progress on the request.
    pub fn busy(&self) -> bool {
        self.busy
    }

    /// Muse reported the request's task terminal, and no other task of it runs.
    pub fn task_finished(&self) -> bool {
        self.task_finished
    }

    /// Muse's latest agent activity code, or `"other"` for an unknown code.
    pub fn activity_code(&self) -> Option<&str> {
        self.activity_code.as_deref()
    }

    /// The instant of the last event that changed this turn.
    pub fn last_activity(&self) -> Instant {
        self.last_activity
    }

    /// Every assistant message bound to the request, in arrival order.
    pub fn replies(&self) -> &[Reply] {
        &self.replies
    }

    pub fn reply(&self, message_id: &str) -> Option<&Reply> {
        self.replies.iter().find(|r| r.message_id == message_id)
    }

    fn reply_index(&self, message_id: &str) -> Option<usize> {
        self.replies.iter().position(|r| r.message_id == message_id)
    }

    /// Bind the turn to the user message in Muse's acknowledgement; returns the held events.
    ///
    /// With `follow_up`, the acknowledged message joins the earlier ones, and the
    /// turn stays open until a reply to it is done, a task started after it
    /// finishes, or [`DETAIL_REPLY_QUIET_S`] passes quietly.
    pub fn acknowledge(
        &mut self,
        response: &Value,
        follow_up: bool,
        now: Instant,
    ) -> Result<Vec<TurnEvent>> {
        let user_ids = acknowledged_message_ids(response)?;
        if self.owns_chat && user_ids.iter().any(|id| too_long(id)) {
            return Err(TurnError::OversizedId);
        }
        let result = response.get("result").unwrap_or(response);
        if follow_up {
            self.unanswered_follow_up_ids
                .extend(user_ids.iter().cloned());
            self.user_ids.extend(user_ids);
            self.task_finished = false;
            self.last_activity = now;
        } else {
            self.user_ids = user_ids;
        }
        let acknowledged_session = result.get("session_id");
        if self.owns_chat
            && (self.session_id.as_deref().is_none_or(str::is_empty)
                || !is_session(
                    acknowledged_session,
                    self.session_id.as_deref().unwrap_or(""),
                )
                || result.get("is_thread") != Some(&Value::Bool(true)))
        {
            return Err(TurnError::NotDedicatedChat);
        }
        if self.session_id.is_none()
            && let Some(session) = acknowledged_session.and_then(Value::as_str)
        {
            self.session_id = Some(session.to_owned());
        }
        self.acknowledged = true;
        let mut held = Vec::new();
        let pending = std::mem::take(&mut self.pending);
        self.pending_text_bytes = 0;
        for event in &pending {
            held.extend(self.feed(event, now)?);
        }
        Ok(held)
    }

    /// Hold events until [`acknowledge`](Self::acknowledge) binds one more user
    /// message to this request. Until then the turn is neither complete nor settled.
    pub fn expect_follow_up(&mut self) {
        self.acknowledged = false;
    }

    /// Read one raw chat event; returns what it means for this request, often nothing.
    pub fn feed(&mut self, event: &Value, now: Instant) -> Result<Vec<TurnEvent>> {
        if event.get("type").and_then(Value::as_str) != Some("event") {
            return Ok(Vec::new());
        }
        let Some(payload) = event.get("payload").and_then(Value::as_object) else {
            return Ok(Vec::new());
        };
        let session = event_session(event, payload);
        let own_session = self.session_id.clone().filter(|s| !s.is_empty());
        if self.owns_chat {
            let Some(own) = own_session.as_deref() else {
                return Ok(Vec::new());
            };
            if !is_session(session, own) {
                return Ok(Vec::new());
            }
            let identifiers = ReplayScope::event_ids(event, true)?;
            if let Some(scope) = &self.replay_scope {
                let own_ids = ReplayScope::event_ids(event, false)?;
                if scope.intersects(&own_ids) {
                    return Ok(Vec::new());
                }
                if self.acknowledged {
                    let foreign_parents = identifiers.iter().filter(|id| {
                        !own_ids.contains(*id)
                            && !(id.0 == IdKind::Message && self.user_ids.contains(&id.1))
                    });
                    if scope.intersects(foreign_parents) {
                        return Ok(Vec::new());
                    }
                }
            }
            self.observed_ids.extend(identifiers);
            if self.observed_ids.len() > MAX_OBSERVED_IDS {
                return Err(TurnError::TooManyIds);
            }
        }
        if let (Some(session), Some(own)) = (session, own_session.as_deref())
            && !is_session(Some(session), own)
        {
            return Ok(Vec::new());
        }
        if !self.acknowledged {
            if self.pending.len() >= MAX_PENDING_EVENTS {
                return Err(TurnError::TooManyPendingEvents);
            }
            self.pending_text_bytes += text_bytes(payload);
            if self.pending_text_bytes > MAX_TEXT_BYTES {
                return Err(TurnError::PendingTextTooLarge);
            }
            self.pending.push(event.clone());
            return Ok(Vec::new());
        }
        let scoped = self.owns_chat
            && own_session
                .as_deref()
                .is_some_and(|own| is_session(session, own));
        match event.get("event").and_then(Value::as_str) {
            Some(name) if STATUS_EVENTS.contains(&name) => {
                Ok(self.status(name, payload, scoped, now))
            }
            Some(name) if MESSAGE_EVENTS.contains(&name) => {
                self.message(name, event, payload, scoped, now)
            }
            _ => Ok(Vec::new()),
        }
    }

    /// Stop waiting for one reply, such as one the gadget cannot read: it counts as done.
    pub fn abandon_reply(&mut self, message_id: &str) -> Result<()> {
        match self.reply_index(message_id) {
            Some(index) => {
                self.replies[index].done = true;
                Ok(())
            }
            None => Err(TurnError::UnknownReply(message_id.to_owned())),
        }
    }

    /// Muse is done answering: every reply is done and Muse is idle, finished or quiet.
    ///
    /// Never true while an acknowledgement is outstanding.
    pub fn complete(&self, now: Instant) -> bool {
        self.acknowledged
            && !self.busy
            && (self.unanswered_follow_up_ids.is_empty()
                || quiet_for(now, self.last_activity, DETAIL_REPLY_QUIET_S))
            && self.replies.iter().all(|r| r.done)
            && (self.task_finished || quiet_for(now, self.last_activity, REPLY_QUIET_S))
    }

    /// Muse finished the task, every reply is done, and no late text arrived
    /// within the grace period.
    ///
    /// A settled turn whose replies hold nothing to present is an empty answer.
    /// Never true while an acknowledgement is outstanding.
    pub fn settled(&self, now: Instant) -> bool {
        self.acknowledged
            && self.task_finished
            && !self.busy
            && self.unanswered_follow_up_ids.is_empty()
            && self.replies.iter().all(|r| r.done)
            && quiet_for(
                now,
                self.last_activity,
                if self.replies.is_empty() {
                    REPLY_QUIET_S
                } else {
                    EMPTY_REPLY_GRACE_S
                },
            )
    }

    /// Retire every ID this turn saw into its replay scope, once the turn is over.
    pub fn retire(&self) {
        if !self.owns_chat {
            return;
        }
        let Some(scope) = &self.replay_scope else {
            return;
        };
        scope.retire(self.observed_ids.iter().cloned());
        scope.retire(self.user_ids.iter().map(|id| (IdKind::Message, id.clone())));
        for event in &self.pending {
            // Cannot fail: an owned-chat event is size-checked before it is held.
            if let Ok(ids) = ReplayScope::event_ids(event, true) {
                scope.retire(ids);
            }
        }
    }

    fn status(
        &mut self,
        name: &str,
        payload: &Map<String, Value>,
        scoped: bool,
        now: Instant,
    ) -> Vec<TurnEvent> {
        let activity = payload.get("activity_code").and_then(Value::as_str);
        let status = payload.get("status").and_then(Value::as_str);
        let parent = Parent::of(payload);
        let reply = payload
            .get("message_id")
            .and_then(Value::as_str)
            .and_then(|id| self.reply(id));
        let parent_reply = parent.id().and_then(|id| self.reply(id));
        let parent_linked = parent.id().is_some_and(|id| self.user_ids.contains(id))
            || parent_reply.is_some_and(|r| r.bound);
        // Shared chats also carry statuses for other requests. Reject an explicit
        // foreign parent before it can change completion, activity or follow-ups.
        // Parentless statuses retain the existing compatibility behavior.
        if !scoped && parent.is_some() && !parent_linked {
            return Vec::new();
        }
        let explicitly_linked = parent_linked || reply.is_some_and(|r| r.bound);
        let terminal = status.is_some_and(|s| TERMINAL_TASK_STATUSES.contains(&s));
        let was_finished = self.task_finished;
        let task_id = payload.get("task_id").and_then(Value::as_str);
        if self.owns_chat && name == "task.status" {
            if terminal
                && !task_id.is_some_and(|id| self.running_task_ids.contains(id))
                && !explicitly_linked
            {
                return Vec::new();
            }
            if status == Some("running")
                && let Some(id) = task_id.filter(|id| !id.is_empty())
            {
                if !self.unanswered_follow_up_ids.is_empty() && !self.running_task_ids.contains(id)
                {
                    self.follow_up_task_ids.insert(id.to_owned());
                }
                self.running_task_ids.insert(id.to_owned());
            }
            if terminal && let Some(id) = task_id {
                self.running_task_ids.remove(id);
            }
        }
        if terminal {
            let parent_unanswered = parent
                .id()
                .is_some_and(|id| self.unanswered_follow_up_ids.contains(id));
            let follow_up_task = task_id.is_some_and(|id| self.follow_up_task_ids.contains(id));
            if parent_unanswered || follow_up_task {
                if let Some(id) = parent.id() {
                    self.unanswered_follow_up_ids.remove(id);
                }
                if follow_up_task {
                    self.unanswered_follow_up_ids.clear();
                }
            }
        }
        if name == "task.status" && status.is_some() {
            self.task_finished = terminal && !(self.owns_chat && !self.running_task_ids.is_empty());
        }
        if let Some(activity) = activity {
            self.busy = !matches!(activity, "" | "online" | "idle")
                && !TERMINAL_TASK_STATUSES.contains(&activity);
            if name == "agent.status" {
                self.activity_code = Some(if ACTIVITY_CODES.contains(&activity) {
                    activity.to_owned()
                } else {
                    "other".to_owned()
                });
            }
        } else if let Some(status) = status {
            self.busy = !matches!(status, "" | "idle") && !terminal;
        }
        if self.owns_chat && !self.running_task_ids.is_empty() {
            self.task_finished = false;
            self.busy = true;
        } else if name == "task.status" && self.task_finished {
            self.busy = false;
        }
        self.last_activity = now;
        if name == "agent.status" && (scoped || explicitly_linked) && !self.task_finished {
            return vec![TurnEvent::AgentStatus(AgentStatus {
                activity_code: activity.map(str::to_owned),
                activity_text: payload
                    .get("activity_text")
                    .and_then(Value::as_str)
                    .map(strip_controls),
            })];
        }
        if self.task_finished && !was_finished {
            vec![TurnEvent::TaskFinished]
        } else {
            Vec::new()
        }
    }

    fn message(
        &mut self,
        name: &str,
        event: &Value,
        payload: &Map<String, Value>,
        scoped: bool,
        now: Instant,
    ) -> Result<Vec<TurnEvent>> {
        let message_id = match first_truthy(&[
            payload.get("message_id"),
            event.get("message_id"),
            payload.get("id"),
        ]) {
            Some(Value::String(id)) => id.as_str(),
            _ => return Ok(Vec::new()),
        };
        if payload.get("role").and_then(Value::as_str) == Some("user") {
            return Ok(Vec::new());
        }
        let parent = Parent::of(payload);
        let existing = self.reply_index(message_id);
        if parent.is_some() {
            let known = parent.id().is_some_and(|p| {
                self.user_ids.contains(p)
                    || self.reply_index(p).is_some()
                    || (scoped && p == message_id)
            });
            if !known {
                if existing.is_none() {
                    self.ignore(message_id);
                }
                return Ok(Vec::new());
            }
        }
        let mut reply = match existing {
            Some(index) => self.replies[index].clone(),
            None => {
                if self.ignored_messages.iter().any(|m| m == message_id)
                    || (!parent.is_some()
                        && self
                            .ignore_parentless_until
                            .is_some_and(|until| now < until))
                {
                    self.ignore(message_id);
                    return Ok(Vec::new());
                }
                if self.replies.len() >= MAX_MESSAGES {
                    return Err(TurnError::TooManyMessages);
                }
                Reply::new(message_id)
            }
        };
        let mut bound = reply.bound || scoped;
        if parent.is_some() {
            bound = scoped
                || parent.id().is_some_and(|p| self.user_ids.contains(p))
                || parent
                    .id()
                    .and_then(|p| self.reply(p))
                    .is_some_and(|r| r.bound);
        }
        self.last_activity = now;
        reply.bound = bound;
        let reply = update_reply(reply, name, payload)?;
        match existing {
            Some(index) => self.replies[index] = reply.clone(),
            None => self.replies.push(reply.clone()),
        }
        if (name == "delta.message_done"
            || (name == "message.assistant" && display_text_ready(payload)))
            && let Some(p) = parent.id()
        {
            self.unanswered_follow_up_ids.remove(p);
        }
        Ok(vec![TurnEvent::Reply(reply)])
    }

    /// Drop every later event of `message_id`, even one that names no parent.
    fn ignore(&mut self, message_id: &str) {
        self.ignored_messages.retain(|m| m != message_id);
        self.ignored_messages.push_back(message_id.to_owned());
        if self.ignored_messages.len() > MAX_IGNORED_MESSAGES {
            self.ignored_messages.pop_front();
        }
    }
}

// ---------------------------------------------------------------------------
// ReplyReader
// ---------------------------------------------------------------------------

/// Passes a [`MuseTurn`] the events that follow one request's own message.
///
/// Events repeating an earlier `seq` are dropped. Message rows (`message.user`,
/// `message.assistant`) are numbered apart from the live status and delta
/// events, so each kind keeps its own order. Until Muse acknowledges the
/// message, events wait here (bounded). Then a `message.user` event for the
/// acknowledged message opens the answer, and one for any other message on the
/// chat closes it again; events of a reply already taken, and events naming the
/// message or a taken reply as their parent, always count.
///
/// [`take`](Self::take) and [`acknowledge`](Self::acknowledge) return whether
/// the turn may have changed, which is where the Python sets its `changed` event.
#[derive(Debug)]
pub struct ReplyReader {
    turn: MuseTurn,
    user_ids: Option<BTreeSet<String>>,
    after_note: bool,
    last_seq: i128,
    last_row_seq: i128,
    held: Vec<Value>,
    held_text: usize,
}

impl ReplyReader {
    pub fn new(turn: MuseTurn) -> Self {
        Self {
            turn,
            user_ids: None,
            after_note: false,
            last_seq: 0,
            last_row_seq: 0,
            held: Vec::new(),
            held_text: 0,
        }
    }

    pub fn turn(&self) -> &MuseTurn {
        &self.turn
    }

    pub fn turn_mut(&mut self) -> &mut MuseTurn {
        &mut self.turn
    }

    pub fn into_turn(self) -> MuseTurn {
        self.turn
    }

    /// Muse acknowledged the message (events are no longer held).
    pub fn is_acknowledged(&self) -> bool {
        self.user_ids.is_some()
    }

    /// Whether events currently count as following the request's own message.
    pub fn after_note(&self) -> bool {
        self.after_note
    }

    /// Events held until the acknowledgement.
    pub fn held_len(&self) -> usize {
        self.held.len()
    }

    /// Read one chat event. Returns true when it was routed to the turn's
    /// logic, so the caller should look at the turn again.
    pub fn take(&mut self, event: &Value, now: Instant) -> Result<bool> {
        if let Some(seq) = event.get("seq").and_then(seq_value) {
            // Message rows carry the chat's own sequence, which can be lower
            // than that of live status/delta events already received here.
            // Comparing the two drops our own message and never opens the answer.
            let is_row = matches!(
                event.get("event").and_then(Value::as_str),
                Some("message.user" | "message.assistant")
            );
            let last = if is_row {
                &mut self.last_row_seq
            } else {
                &mut self.last_seq
            };
            if seq <= *last {
                return Ok(false);
            }
            *last = seq;
        }
        if self.user_ids.is_none() {
            if self.held.len() >= MAX_HELD_EVENTS {
                return Err(TurnError::TooManyHeldEvents);
            }
            if let Some(payload) = event.get("payload").and_then(Value::as_object) {
                self.held_text += text_bytes(payload);
            }
            if self.held_text > MAX_HELD_TEXT_BYTES {
                return Err(TurnError::HeldTextTooLarge);
            }
            self.held.push(event.clone());
            return Ok(false);
        }
        self.route(event, now)?;
        Ok(true)
    }

    /// Bind the reader and its turn to Muse's acknowledgement of the message.
    ///
    /// `fresh` means the message created the chat, so everything on it from
    /// the start belongs to the answer.
    pub fn acknowledge(&mut self, response: &Value, fresh: bool, now: Instant) -> Result<bool> {
        self.turn.acknowledge(response, false, now)?;
        self.user_ids = Some(acknowledged_message_ids(response)?);
        self.after_note = fresh;
        for event in std::mem::take(&mut self.held) {
            self.route(&event, now)?;
        }
        Ok(true)
    }

    /// The text of the answer: replies joined by blank lines, each trimmed, blanks skipped.
    pub fn reply_text(&self) -> String {
        reply_text(&self.turn)
    }

    fn route(&mut self, event: &Value, now: Instant) -> Result<()> {
        if event.get("type").and_then(Value::as_str) != Some("event") {
            return Ok(());
        }
        let Some(payload) = event.get("payload").and_then(Value::as_object) else {
            return Ok(());
        };
        let chat = event_session(event, payload);
        if let (Some(chat), Some(own)) = (
            chat,
            self.turn.session_id().filter(|session| !session.is_empty()),
        ) && !is_session(Some(chat), own)
        {
            return Ok(()); // another chat's events neither open nor close this answer
        }
        let message_id = first_truthy(&[
            payload.get("message_id"),
            event.get("message_id"),
            payload.get("id"),
        ])
        .and_then(Value::as_str);
        let user_ids = self.user_ids.as_ref();
        let is_user_id =
            |id: Option<&str>| id.is_some_and(|id| user_ids.is_some_and(|u| u.contains(id)));
        if event.get("event").and_then(Value::as_str) == Some("message.user") {
            self.after_note = is_user_id(message_id);
            return Ok(());
        }
        let parent = Parent::of(payload).id();
        if self.after_note
            || is_user_id(parent)
            || message_id.is_some_and(|id| self.turn.reply(id).is_some())
            || parent.is_some_and(|id| self.turn.reply(id).is_some())
        {
            self.turn.feed(event, now)?;
        }
        Ok(())
    }
}

/// A JSON integer (not a float, not a boolean) as the SDK's `isinstance(seq, int)` sees it.
fn seq_value(value: &Value) -> Option<i128> {
    let number = value.as_number()?;
    number
        .as_i64()
        .map(i128::from)
        .or_else(|| number.as_u64().map(i128::from))
}

/// The answer's text: replies joined by blank lines, each trimmed, blanks skipped.
pub fn reply_text(turn: &MuseTurn) -> String {
    turn.replies()
        .iter()
        .map(|reply| reply.text.trim())
        .filter(|text| !text.is_empty())
        .collect::<Vec<_>>()
        .join("\n\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use sha2::{Digest, Sha256};

    // ----- helpers ---------------------------------------------------------

    fn base() -> Instant {
        // Any fixed point works; all times below are offsets from it.
        static BASE: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
        *BASE.get_or_init(Instant::now)
    }

    fn at(seconds: f64) -> Instant {
        base() + Duration::from_secs_f64(seconds)
    }

    /// An SDK-shaped chat event.
    fn event(
        name: &str,
        message_id: Option<&str>,
        parent: Option<&str>,
        session: &str,
        extra: Value,
    ) -> Value {
        let mut payload = json!({ "session_id": session });
        if let Some(id) = message_id {
            payload["message_id"] = json!(id);
        }
        if let Some(p) = parent {
            payload["reply_to_message_id"] = json!(p);
        }
        for (k, v) in extra.as_object().unwrap() {
            payload[k] = v.clone();
        }
        json!({ "type": "event", "event": name, "payload": payload })
    }

    fn ev(name: &str, id: Option<&str>, parent: Option<&str>, extra: Value) -> Value {
        event(name, id, parent, "chat", extra)
    }

    fn side_ev(name: &str, id: Option<&str>, parent: Option<&str>, extra: Value) -> Value {
        event(name, id, parent, "side", extra)
    }

    fn side_ack(user_id: &str) -> Value {
        json!({"result": {"message_id": user_id, "session_id": "side", "is_thread": true}})
    }

    fn shared_turn() -> MuseTurn {
        let mut turn = MuseTurn::new(Some("chat".into()), TurnOptions::default(), at(0.0));
        let held = turn
            .acknowledge(
                &json!({"result": {"message_id": "u1", "session_id": "chat"}}),
                false,
                at(0.0),
            )
            .unwrap();
        assert!(held.is_empty());
        turn
    }

    fn side_turn(scope: Option<&ReplayScope>, user_id: &str) -> MuseTurn {
        let options = TurnOptions {
            owns_chat: true,
            replay_scope: scope.cloned(),
            ..TurnOptions::default()
        };
        let mut turn = MuseTurn::new(Some("side".into()), options, at(0.0));
        assert!(
            turn.acknowledge(&side_ack(user_id), false, at(0.0))
                .unwrap()
                .is_empty()
        );
        turn
    }

    fn reply(id: &str, text: &str, streamed: &str, done: bool, bound: bool) -> TurnEvent {
        TurnEvent::Reply(Reply {
            message_id: id.into(),
            text: text.into(),
            streamed: streamed.into(),
            done,
            bound,
        })
    }

    fn status(code: &str, text: Option<&str>) -> TurnEvent {
        TurnEvent::AgentStatus(AgentStatus {
            activity_code: Some(code.into()),
            activity_text: text.map(Into::into),
        })
    }

    fn feed(turn: &mut MuseTurn, event: &Value, t: f64) -> Vec<TurnEvent> {
        turn.feed(event, at(t)).unwrap()
    }

    // ----- ported from tests/test_muse_turn.py -----------------------------

    #[test]
    fn events_before_the_acknowledgement_are_held_and_returned_in_order() {
        let mut turn = MuseTurn::new(Some("chat".into()), TurnOptions::default(), at(0.0));
        assert!(
            feed(
                &mut turn,
                &ev(
                    "delta.text_append",
                    Some("r1"),
                    Some("u1"),
                    json!({"text": "Hel"})
                ),
                1.0
            )
            .is_empty()
        );
        assert!(
            feed(
                &mut turn,
                &ev(
                    "delta.text_append",
                    Some("r1"),
                    Some("u1"),
                    json!({"text": "lo"})
                ),
                2.0
            )
            .is_empty()
        );
        assert!(
            feed(
                &mut turn,
                &ev(
                    "delta.message_done",
                    Some("r1"),
                    Some("u1"),
                    json!({"content": "Hello."})
                ),
                3.0
            )
            .is_empty()
        );
        let held = turn
            .acknowledge(&json!({"result": {"message_id": "u1"}}), false, at(4.0))
            .unwrap();
        assert_eq!(
            held,
            vec![
                reply("r1", "Hel", "Hel", false, true),
                reply("r1", "Hello", "Hello", false, true),
                reply("r1", "Hello.", "Hello", true, true),
            ]
        );
        assert_eq!(
            turn.replies(),
            [Reply {
                message_id: "r1".into(),
                text: "Hello.".into(),
                streamed: "Hello".into(),
                done: true,
                bound: true
            }]
        );
    }

    #[test]
    fn acknowledgement_teaches_an_unknown_session() {
        let mut turn = MuseTurn::new(None, TurnOptions::default(), at(0.0));
        turn.acknowledge(
            &json!({"message_id": "u1", "session_id": "learned"}),
            false,
            at(0.0),
        )
        .unwrap();
        assert_eq!(turn.session_id(), Some("learned"));
        let other = ev(
            "delta.message_done",
            Some("r1"),
            Some("u1"),
            json!({"content": "No"}),
        );
        let mut other = other;
        other["payload"]["session_id"] = json!("other");
        assert!(feed(&mut turn, &other, 1.0).is_empty());
        let good = event(
            "delta.message_done",
            Some("r1"),
            Some("u1"),
            "learned",
            json!({"content": "Yes"}),
        );
        assert_eq!(
            feed(&mut turn, &good, 2.0),
            vec![reply("r1", "Yes", "", true, true)]
        );
    }

    #[test]
    fn other_chats_requests_and_event_kinds_are_dropped() {
        let mut turn = shared_turn();
        for raw in [
            event(
                "delta.message_done",
                Some("r1"),
                Some("u1"),
                "phone-chat",
                json!({"content": "Other chat"}),
            ),
            ev(
                "delta.message_done",
                Some("r2"),
                Some("someone-else"),
                json!({"content": "Other request"}),
            ),
            ev(
                "message.assistant",
                Some("u1"),
                Some("u1"),
                json!({"role": "user", "content": "My own question"}),
            ),
            ev(
                "message.tool",
                Some("t1"),
                Some("u1"),
                json!({"content": "Tool output"}),
            ),
            json!({"type": "ack", "payload": {"message_id": "r3"}}),
            json!({"type": "event", "event": "delta.message_done", "payload": null}),
        ] {
            assert!(feed(&mut turn, &raw, 1.0).is_empty(), "{raw}");
        }
        assert!(turn.replies().is_empty());
    }

    #[test]
    fn parentless_reply_on_a_shared_chat_is_read_but_not_bound() {
        let mut turn = shared_turn();
        let hi = ev(
            "delta.message_done",
            Some("r1"),
            None,
            json!({"content": "Hi"}),
        );
        assert_eq!(
            feed(&mut turn, &hi, 1.0),
            vec![reply("r1", "Hi", "", true, false)]
        );
        let more = ev(
            "delta.message_done",
            Some("r2"),
            Some("r1"),
            json!({"content": "More"}),
        );
        assert_eq!(
            feed(&mut turn, &more, 2.0),
            vec![reply("r2", "More", "", true, false)]
        );
    }

    #[test]
    fn parentless_replies_inside_the_ignore_window_stay_ignored() {
        let options = TurnOptions {
            ignore_parentless_until: Some(at(60.0)),
            ..TurnOptions::default()
        };
        let mut turn = MuseTurn::new(Some("chat".into()), options, at(0.0));
        turn.acknowledge(
            &json!({"result": {"message_id": "u1", "session_id": "chat"}}),
            false,
            at(0.0),
        )
        .unwrap();
        let stop = ev(
            "delta.message_done",
            Some("stop-answer"),
            None,
            json!({"content": "Stopped."}),
        );
        assert!(feed(&mut turn, &stop, 1.0).is_empty());
        let named = ev(
            "delta.message_done",
            Some("stop-answer"),
            Some("u1"),
            json!({"content": "Stopped."}),
        );
        assert!(feed(&mut turn, &named, 2.0).is_empty());
        let answer = ev(
            "delta.message_done",
            Some("r1"),
            Some("u1"),
            json!({"content": "Answer"}),
        );
        assert_eq!(
            feed(&mut turn, &answer, 3.0),
            vec![reply("r1", "Answer", "", true, true)]
        );
        assert_eq!(turn.replies().len(), 1);
    }

    #[test]
    fn reply_first_seen_answering_another_request_stays_dropped() {
        let mut turn = shared_turn();
        assert!(
            feed(
                &mut turn,
                &ev(
                    "delta.text_append",
                    Some("r2"),
                    Some("someone-else"),
                    json!({"text": "Other "})
                ),
                1.0
            )
            .is_empty()
        );
        assert!(
            feed(
                &mut turn,
                &ev(
                    "delta.text_append",
                    Some("r2"),
                    None,
                    json!({"text": "answer"})
                ),
                2.0
            )
            .is_empty()
        );
        assert!(
            feed(
                &mut turn,
                &ev(
                    "delta.message_done",
                    Some("r2"),
                    Some("r2"),
                    json!({"content": "Other answer"})
                ),
                3.0
            )
            .is_empty()
        );
        let mine = ev(
            "delta.message_done",
            Some("r1"),
            Some("u1"),
            json!({"content": "Mine"}),
        );
        assert_eq!(
            feed(&mut turn, &mine, 4.0),
            vec![reply("r1", "Mine", "", true, true)]
        );
        assert_eq!(turn.replies().len(), 1);
    }

    #[test]
    fn reply_and_status_text_lose_control_characters() {
        let mut turn = shared_turn();
        let st = ev(
            "agent.status",
            None,
            Some("u1"),
            json!({"activity_code": "working", "activity_text": "Look\u{1b}[2Jing\r"}),
        );
        assert_eq!(
            feed(&mut turn, &st, 1.0),
            vec![status("working", Some("Look[2Jing"))]
        );
        let delta = ev(
            "delta.text_append",
            Some("r1"),
            Some("u1"),
            json!({"text": "Red \u{1b}[31malert\u{7}\n"}),
        );
        assert_eq!(
            feed(&mut turn, &delta, 2.0),
            vec![reply(
                "r1",
                "Red [31malert\n",
                "Red [31malert\n",
                false,
                true
            )]
        );
        let done = ev(
            "delta.message_done",
            Some("r1"),
            Some("u1"),
            json!({"content": "Done\u{9b}\u{0}.\tOK\n"}),
        );
        assert_eq!(
            feed(&mut turn, &done, 3.0),
            vec![reply("r1", "Done.\tOK\n", "Red [31malert\n", true, true)]
        );
    }

    #[test]
    fn replays_of_an_earlier_turn_never_reach_the_next_one() {
        let scope = ReplayScope::default();
        let mut first = side_turn(Some(&scope), "u1");
        feed(
            &mut first,
            &side_ev(
                "task.status",
                None,
                None,
                json!({"task_id": "t1", "status": "running"}),
            ),
            1.0,
        );
        feed(
            &mut first,
            &side_ev(
                "delta.message_done",
                Some("r1"),
                None,
                json!({"content": "First answer"}),
            ),
            2.0,
        );
        first.retire();
        let mut second = side_turn(Some(&scope), "u2");
        assert!(
            feed(
                &mut second,
                &side_ev(
                    "delta.message_done",
                    Some("r1"),
                    None,
                    json!({"content": "First answer"})
                ),
                5.0
            )
            .is_empty()
        );
        assert!(
            feed(
                &mut second,
                &side_ev(
                    "task.status",
                    None,
                    None,
                    json!({"task_id": "t1", "status": "completed"})
                ),
                6.0
            )
            .is_empty()
        );
        assert!(
            feed(
                &mut second,
                &side_ev(
                    "delta.message_done",
                    Some("r9"),
                    Some("u1"),
                    json!({"content": "Late"})
                ),
                7.0
            )
            .is_empty()
        );
        let fresh = side_ev(
            "delta.message_done",
            Some("r2"),
            None,
            json!({"content": "Second answer"}),
        );
        assert_eq!(
            feed(&mut second, &fresh, 8.0),
            vec![reply("r2", "Second answer", "", true, true)]
        );
        assert!(!second.task_finished());
    }

    #[test]
    fn retired_stop_request_and_idle_events_are_replays() {
        let scope = ReplayScope::default();
        scope
            .retire_request(&json!({"result": {"message_id": "stop-1"}}))
            .unwrap();
        scope
            .observe_idle(
                &side_ev(
                    "agent.status",
                    Some("w1"),
                    None,
                    json!({"activity_code": "working"}),
                ),
                Some("side"),
            )
            .unwrap();
        let mut turn = side_turn(Some(&scope), "u2");
        assert!(
            feed(
                &mut turn,
                &side_ev(
                    "delta.message_done",
                    Some("r1"),
                    Some("stop-1"),
                    json!({"content": "Stopped"})
                ),
                1.0
            )
            .is_empty()
        );
        assert!(
            feed(
                &mut turn,
                &side_ev(
                    "agent.status",
                    Some("w1"),
                    None,
                    json!({"activity_code": "working"})
                ),
                2.0
            )
            .is_empty()
        );
        assert!(!turn.busy());
    }

    #[test]
    fn linked_status_is_reported_as_sent_and_unlinked_status_only_marks_busy() {
        let mut turn = shared_turn();
        let unlinked = ev(
            "agent.status",
            None,
            None,
            json!({"activity_code": "working", "activity_text": "Searching web"}),
        );
        assert!(feed(&mut turn, &unlinked, 1.0).is_empty());
        assert!(turn.busy());
        let linked = ev(
            "agent.status",
            None,
            Some("u1"),
            json!({"activity_code": "dancing", "activity_text": "Searching web"}),
        );
        assert_eq!(
            feed(&mut turn, &linked, 2.0),
            vec![status("dancing", Some("Searching web"))]
        );
        assert_eq!(turn.activity_code(), Some("other"));
        let idle = ev(
            "agent.status",
            None,
            Some("u1"),
            json!({"activity_code": "idle", "activity_text": 7}),
        );
        assert_eq!(feed(&mut turn, &idle, 3.0), vec![status("idle", None)]);
        assert!(!turn.busy());
        assert_eq!(turn.activity_code(), Some("idle"));
    }

    #[test]
    fn side_chat_status_needs_no_parent() {
        let mut turn = side_turn(None, "u1");
        let st = side_ev(
            "agent.status",
            None,
            None,
            json!({"activity_code": "researching", "activity_text": "Comparing options"}),
        );
        assert_eq!(
            feed(&mut turn, &st, 1.0),
            vec![status("researching", Some("Comparing options"))]
        );
    }

    #[test]
    fn task_finished_after_the_reply_completes_at_once() {
        let mut turn = shared_turn();
        assert_eq!(
            feed(
                &mut turn,
                &ev("delta.message_start", Some("r1"), Some("u1"), json!({})),
                1.0
            ),
            vec![reply("r1", "", "", false, true)]
        );
        assert!(!turn.complete(at(11.0)));
        feed(
            &mut turn,
            &ev(
                "delta.message_done",
                Some("r1"),
                Some("u1"),
                json!({"content": "Answer"}),
            ),
            12.0,
        );
        assert!(!turn.complete(at(14.9)));
        assert!(turn.complete(at(15.01)));
        let done = ev(
            "task.status",
            None,
            Some("u1"),
            json!({"status": "completed"}),
        );
        assert_eq!(feed(&mut turn, &done, 20.0), vec![TurnEvent::TaskFinished]);
        assert!(turn.complete(at(20.0)));
    }

    #[test]
    fn task_finished_before_the_reply_waits_for_late_text() {
        let mut turn = shared_turn();
        let done = ev(
            "task.status",
            None,
            Some("u1"),
            json!({"status": "completed"}),
        );
        assert_eq!(feed(&mut turn, &done, 1.0), vec![TurnEvent::TaskFinished]);
        assert!(!turn.settled(at(3.9)));
        assert!(turn.settled(at(4.01)));
        assert_eq!(
            feed(
                &mut turn,
                &ev("delta.message_start", Some("r1"), Some("u1"), json!({})),
                10.0
            ),
            vec![reply("r1", "", "", false, true)]
        );
        assert!(!turn.settled(at(20.0)) && !turn.complete(at(20.0)));
        feed(
            &mut turn,
            &ev(
                "delta.message_done",
                Some("r1"),
                Some("u1"),
                json!({"content": " "}),
            ),
            21.0,
        );
        assert!(!turn.settled(at(21.9)));
        assert!(turn.settled(at(22.01)));
        assert!(feed(&mut turn, &done, 30.0).is_empty());
    }

    #[test]
    fn busy_agent_holds_the_turn_open_past_the_quiet_period() {
        let mut turn = shared_turn();
        feed(
            &mut turn,
            &ev(
                "delta.message_done",
                Some("r1"),
                Some("u1"),
                json!({"content": "Answer"}),
            ),
            1.0,
        );
        feed(
            &mut turn,
            &ev(
                "agent.status",
                None,
                Some("u1"),
                json!({"activity_code": "working"}),
            ),
            2.0,
        );
        assert!(!turn.complete(at(62.0)));
        feed(
            &mut turn,
            &ev(
                "agent.status",
                None,
                Some("u1"),
                json!({"activity_code": "idle"}),
            ),
            63.0,
        );
        assert!(turn.complete(at(66.01)));
    }

    #[test]
    fn side_chat_turn_finishes_when_its_last_running_task_does() {
        let mut turn = side_turn(None, "u1");
        let task = |id: &str, status: &str| {
            side_ev(
                "task.status",
                None,
                None,
                json!({"task_id": id, "status": status}),
            )
        };
        assert!(feed(&mut turn, &task("startup", "completed"), 1.0).is_empty());
        feed(&mut turn, &task("root", "running"), 2.0);
        feed(&mut turn, &task("sub", "running"), 3.0);
        assert!(feed(&mut turn, &task("sub", "cancelled"), 4.0).is_empty());
        assert!(turn.busy() && !turn.task_finished());
        assert_eq!(
            feed(&mut turn, &task("root", "completed"), 5.0),
            vec![TurnEvent::TaskFinished]
        );
        assert!(!turn.busy() && turn.complete(at(5.0)));
    }

    #[test]
    fn follow_up_without_its_own_reply_stays_open_until_a_later_task_or_long_quiet() {
        let mut turn = side_turn(None, "u1");
        let task = |id: &str, status: &str| {
            side_ev(
                "task.status",
                None,
                None,
                json!({"task_id": id, "status": status}),
            )
        };
        feed(&mut turn, &task("t1", "running"), 1.0);
        turn.expect_follow_up();
        turn.acknowledge(&side_ack("u2"), true, at(3.0)).unwrap();
        feed(
            &mut turn,
            &side_ev(
                "delta.message_done",
                Some("r1"),
                Some("u1"),
                json!({"content": "Answer one"}),
            ),
            4.0,
        );
        feed(&mut turn, &task("t1", "completed"), 5.0);
        assert!(!turn.complete(at(34.9)));
        assert!(turn.complete(at(35.01)));
        feed(&mut turn, &task("t2", "running"), 40.0);
        assert!(!turn.complete(at(100.0)));
        assert_eq!(
            feed(&mut turn, &task("t2", "completed"), 101.0),
            vec![TurnEvent::TaskFinished]
        );
        assert!(turn.complete(at(101.0)));
    }

    #[test]
    fn display_text_waits_for_readiness_and_text_after_done_is_ignored() {
        let mut turn = shared_turn();
        let draft = ev(
            "message.assistant",
            Some("r1"),
            Some("u1"),
            json!({"content": "Draft", "display_text_ready": false}),
        );
        assert_eq!(
            feed(&mut turn, &draft, 1.0),
            vec![reply("r1", "Draft", "", false, true)]
        );
        let fin = ev(
            "message.assistant",
            Some("r1"),
            Some("u1"),
            json!({"display_text": "Final"}),
        );
        assert_eq!(
            feed(&mut turn, &fin, 2.0),
            vec![reply("r1", "Final", "", true, true)]
        );
        let extra = ev(
            "delta.text_append",
            Some("r1"),
            Some("u1"),
            json!({"text": " extra"}),
        );
        assert_eq!(
            feed(&mut turn, &extra, 3.0),
            vec![reply("r1", "Final", "", true, true)]
        );
    }

    #[test]
    fn completed_message_reads_its_own_text_from_a_structured_transcript() {
        let transcript = json!({"messages": [
            {"id": "r0", "role": "assistant", "content": [{"type": "text", "text": "Prior answer"}]},
            {"id": "r1", "role": "assistant", "content": [{"type": "text", "text": "Current answer"}]},
        ]});
        let mut turn = shared_turn();
        let done = ev(
            "delta.message_done",
            Some("r1"),
            Some("u1"),
            json!({"transcript": transcript}),
        );
        assert_eq!(
            feed(&mut turn, &done, 1.0),
            vec![reply("r1", "Current answer", "", true, true)]
        );
    }

    #[test]
    fn abandoned_reply_counts_as_done() {
        let mut turn = shared_turn();
        feed(
            &mut turn,
            &ev(
                "delta.text_append",
                Some("r1"),
                Some("u1"),
                json!({"text": "{broken"}),
            ),
            1.0,
        );
        feed(
            &mut turn,
            &ev(
                "task.status",
                None,
                Some("u1"),
                json!({"status": "completed"}),
            ),
            2.0,
        );
        assert!(!turn.complete(at(12.0)));
        turn.abandon_reply("r1").unwrap();
        assert_eq!(
            turn.replies(),
            [Reply {
                message_id: "r1".into(),
                text: "{broken".into(),
                streamed: "{broken".into(),
                done: true,
                bound: true
            }]
        );
        assert!(turn.complete(at(2.0)));
        assert_eq!(
            turn.abandon_reply("nope"),
            Err(TurnError::UnknownReply("nope".into()))
        );
    }

    #[test]
    fn unusable_acknowledgements_are_rejected() {
        let cases: [(Option<&str>, bool, Value, TurnError); 3] = [
            (
                Some("side"),
                true,
                json!({"result": {"message_id": "u1", "session_id": "chat", "is_thread": true}}),
                TurnError::NotDedicatedChat,
            ),
            (
                Some("side"),
                true,
                json!({"result": {"message_id": "u1", "session_id": "side", "is_thread": false}}),
                TurnError::NotDedicatedChat,
            ),
            (
                Some("chat"),
                false,
                json!({"message_id": ""}),
                TurnError::MissingUserMessageId,
            ),
        ];
        for (session, owns_chat, response, expected) in cases {
            let options = TurnOptions {
                owns_chat,
                ..TurnOptions::default()
            };
            let mut turn = MuseTurn::new(session.map(Into::into), options, at(0.0));
            assert_eq!(
                turn.acknowledge(&response, false, at(0.0)),
                Err(expected),
                "{response}"
            );
        }
        let mut turn = MuseTurn::new(Some("chat".into()), TurnOptions::default(), at(0.0));
        assert_eq!(
            turn.acknowledge(&json!({"result": 5}), false, at(0.0)),
            Err(TurnError::InvalidAcknowledgement)
        );
    }

    #[test]
    fn held_events_and_reply_text_are_bounded() {
        let mut turn = MuseTurn::new(Some("chat".into()), TurnOptions::default(), at(0.0));
        for _ in 0..64 {
            feed(
                &mut turn,
                &ev("delta.message_start", Some("r1"), Some("u1"), json!({})),
                1.0,
            );
        }
        let one_more = ev("delta.message_start", Some("r1"), Some("u1"), json!({}));
        assert_eq!(
            turn.feed(&one_more, at(1.0)),
            Err(TurnError::TooManyPendingEvents)
        );
        let big = ev(
            "delta.text_append",
            Some("r1"),
            Some("u1"),
            json!({"text": "é".repeat(33000)}),
        );
        assert_eq!(
            shared_turn().feed(&big, at(1.0)),
            Err(TurnError::ReplyTextTooLarge)
        );
        let mut unacknowledged =
            MuseTurn::new(Some("chat".into()), TurnOptions::default(), at(0.0));
        assert_eq!(
            unacknowledged.feed(&big, at(1.0)),
            Err(TurnError::PendingTextTooLarge)
        );
    }

    #[test]
    fn transcript_reads_only_assistant_text() {
        let transcript = json!({"messages": [
            {"role": "user", "content": [{"type": "text", "text": "Question"}]},
            {"role": "tool", "content": [{"type": "text", "text": "Private tool data"}]},
            {"role": "assistant", "content": [
                {"type": "text", "text": "Hello."},
                {"type": "image", "text": "Do not read this"},
                {"type": "text", "text": "Goodbye."},
            ]},
        ]});
        assert_eq!(transcript_text(&transcript, None), "Hello.\nGoodbye.");
        assert_eq!(transcript_text(&json!("plain"), None), "plain");
        for odd in [
            json!(null),
            json!(5),
            json!([]),
            json!({}),
            json!({"messages": null}),
            json!({"messages": "x"}),
        ] {
            assert_eq!(transcript_text(&odd, None), "", "{odd}");
        }
    }

    #[test]
    fn shared_chat_unrelated_status_does_not_change_turn() {
        for parent_key in ["reply_to_message_id", "parent_message_id"] {
            for (name, payload) in [
                ("task.status", json!({"status": "completed"})),
                ("task.status", json!({"status": "running"})),
                ("agent.status", json!({"activity_code": "idle"})),
                ("agent.status", json!({"activity_code": "working"})),
            ] {
                for finished in [false, true] {
                    let mut turn = shared_turn();
                    let own = if finished { "completed" } else { "running" };
                    feed(
                        &mut turn,
                        &ev("task.status", None, Some("u1"), json!({"status": own})),
                        1.0,
                    );
                    let before = (
                        turn.busy(),
                        turn.task_finished(),
                        turn.activity_code().map(str::to_owned),
                        turn.last_activity(),
                    );
                    let mut foreign = ev(name, None, None, payload.clone());
                    foreign["payload"][parent_key] = json!("another-request");
                    assert!(feed(&mut turn, &foreign, 2.0).is_empty());
                    let after = (
                        turn.busy(),
                        turn.task_finished(),
                        turn.activity_code().map(str::to_owned),
                        turn.last_activity(),
                    );
                    assert_eq!(before, after);
                    assert_eq!(turn.complete(turn.last_activity()), finished);
                }
            }
        }
    }

    #[test]
    fn shared_chat_unrelated_status_held_before_ack_is_ignored() {
        let mut turn = MuseTurn::new(Some("chat".into()), TurnOptions::default(), at(0.0));
        feed(
            &mut turn,
            &ev(
                "task.status",
                None,
                Some("u1"),
                json!({"status": "running"}),
            ),
            1.0,
        );
        feed(
            &mut turn,
            &ev(
                "task.status",
                None,
                Some("another-request"),
                json!({"status": "completed"}),
            ),
            2.0,
        );
        assert!(
            turn.acknowledge(&json!({"message_id": "u1"}), false, at(3.0))
                .unwrap()
                .is_empty()
        );
        assert!(turn.busy() && !turn.task_finished());
    }

    #[test]
    fn shared_chat_parentless_status_keeps_legacy_behaviour() {
        let mut turn = shared_turn();
        feed(
            &mut turn,
            &ev("task.status", None, None, json!({"status": "running"})),
            1.0,
        );
        assert!(turn.busy());
        let done = ev("task.status", None, None, json!({"status": "completed"}));
        assert_eq!(feed(&mut turn, &done, 2.0), vec![TurnEvent::TaskFinished]);
        assert!(turn.complete(turn.last_activity()));
    }

    #[test]
    fn shared_chat_status_can_reference_a_bound_reply() {
        let mut turn = shared_turn();
        feed(
            &mut turn,
            &ev(
                "delta.message_done",
                Some("r1"),
                Some("u1"),
                json!({"content": "Answer"}),
            ),
            1.0,
        );
        let working = ev(
            "agent.status",
            None,
            Some("r1"),
            json!({"activity_code": "working"}),
        );
        assert_eq!(
            feed(&mut turn, &working, 2.0),
            vec![status("working", None)]
        );
        let done = ev(
            "task.status",
            None,
            Some("r1"),
            json!({"status": "completed"}),
        );
        assert_eq!(feed(&mut turn, &done, 3.0), vec![TurnEvent::TaskFinished]);
        assert!(turn.complete(turn.last_activity()));
    }

    #[test]
    fn shared_chat_foreign_parent_overrides_a_known_reply_id() {
        let mut turn = shared_turn();
        feed(
            &mut turn,
            &ev(
                "delta.message_done",
                Some("r1"),
                Some("u1"),
                json!({"content": "Answer"}),
            ),
            1.0,
        );
        feed(
            &mut turn,
            &ev(
                "task.status",
                None,
                Some("u1"),
                json!({"status": "running"}),
            ),
            2.0,
        );
        let foreign = ev(
            "task.status",
            Some("r1"),
            Some("another-request"),
            json!({"status": "completed"}),
        );
        assert!(feed(&mut turn, &foreign, 3.0).is_empty());
        assert!(turn.busy() && !turn.task_finished());
    }

    #[test]
    fn shared_chat_unrelated_status_does_not_release_follow_up() {
        let mut turn = shared_turn();
        turn.expect_follow_up();
        turn.acknowledge(&json!({"message_id": "u2"}), true, at(2.0))
            .unwrap();
        feed(
            &mut turn,
            &ev(
                "task.status",
                None,
                Some("another-request"),
                json!({"status": "completed"}),
            ),
            3.0,
        );
        assert!(!turn.complete(at(13.0)));
        let done = ev(
            "task.status",
            None,
            Some("u2"),
            json!({"status": "completed"}),
        );
        assert_eq!(feed(&mut turn, &done, 14.0), vec![TurnEvent::TaskFinished]);
        assert!(turn.complete(turn.last_activity()));
    }

    #[test]
    fn turn_is_not_complete_before_its_first_acknowledgement() {
        let mut turn = MuseTurn::new(Some("chat".into()), TurnOptions::default(), at(0.0));
        feed(
            &mut turn,
            &ev(
                "delta.message_done",
                Some("r1"),
                Some("u1"),
                json!({"content": "Answer"}),
            ),
            1.0,
        );
        feed(
            &mut turn,
            &ev(
                "task.status",
                None,
                Some("u1"),
                json!({"status": "completed"}),
            ),
            2.0,
        );
        assert!(!turn.complete(at(62.0)) && !turn.settled(at(62.0)));
        let held = turn
            .acknowledge(&json!({"message_id": "u1"}), false, at(63.0))
            .unwrap();
        assert_eq!(
            held,
            vec![
                reply("r1", "Answer", "", true, true),
                TurnEvent::TaskFinished
            ]
        );
        assert!(turn.complete(turn.last_activity()) && turn.settled(at(64.01)));
    }

    #[test]
    fn pending_follow_up_holds_a_finished_turn_open_until_its_own_answer() {
        let mut turn = shared_turn();
        feed(
            &mut turn,
            &ev(
                "delta.message_done",
                Some("r1"),
                Some("u1"),
                json!({"content": "Answer one"}),
            ),
            1.0,
        );
        feed(
            &mut turn,
            &ev(
                "task.status",
                None,
                Some("u1"),
                json!({"status": "completed"}),
            ),
            2.0,
        );
        assert!(turn.complete(at(2.0)) && turn.settled(at(3.01)));
        turn.expect_follow_up();
        assert!(!turn.complete(at(70.0)) && !turn.settled(at(70.0)));
        assert!(
            feed(
                &mut turn,
                &ev(
                    "delta.text_append",
                    Some("r2"),
                    Some("u2"),
                    json!({"text": "Answer"})
                ),
                71.0
            )
            .is_empty()
        );
        assert!(
            feed(
                &mut turn,
                &ev(
                    "delta.message_done",
                    Some("r2"),
                    Some("u2"),
                    json!({"content": "Answer two"})
                ),
                72.0
            )
            .is_empty()
        );
        assert!(
            feed(
                &mut turn,
                &ev(
                    "task.status",
                    None,
                    Some("u2"),
                    json!({"status": "completed"})
                ),
                73.0
            )
            .is_empty()
        );
        assert!(!turn.complete(at(133.0)) && !turn.settled(at(133.0)));
        let held = turn
            .acknowledge(&json!({"message_id": "u2"}), true, at(134.0))
            .unwrap();
        assert_eq!(
            held,
            vec![
                reply("r2", "Answer", "Answer", false, true),
                reply("r2", "Answer two", "Answer", true, true),
                TurnEvent::TaskFinished,
            ]
        );
        assert!(turn.complete(turn.last_activity()));
        assert!(!turn.settled(at(134.9)) && turn.settled(at(135.01)));
    }

    #[test]
    fn acknowledged_follow_up_completes_on_its_own_replies_not_the_earlier_ones() {
        let mut turn = shared_turn();
        feed(
            &mut turn,
            &ev(
                "delta.message_done",
                Some("r1"),
                Some("u1"),
                json!({"content": "Answer one"}),
            ),
            1.0,
        );
        feed(
            &mut turn,
            &ev(
                "task.status",
                None,
                Some("u1"),
                json!({"status": "completed"}),
            ),
            2.0,
        );
        turn.expect_follow_up();
        assert!(
            turn.acknowledge(&json!({"message_id": "u2"}), true, at(4.0))
                .unwrap()
                .is_empty()
        );
        assert!(!turn.task_finished());
        assert!(!turn.complete(at(33.9)) && !turn.settled(at(64.0)));
        feed(
            &mut turn,
            &ev(
                "delta.text_append",
                Some("r2"),
                Some("u2"),
                json!({"text": "Answer"}),
            ),
            65.0,
        );
        assert!(!turn.complete(at(125.0)) && !turn.settled(at(125.0)));
        feed(
            &mut turn,
            &ev(
                "delta.message_done",
                Some("r2"),
                Some("u2"),
                json!({"content": "Answer two"}),
            ),
            126.0,
        );
        assert!(!turn.complete(at(128.9)) && turn.complete(at(129.01)));
        assert!(!turn.settled(at(186.0)));
        let done = ev(
            "task.status",
            None,
            Some("u2"),
            json!({"status": "completed"}),
        );
        assert_eq!(feed(&mut turn, &done, 130.0), vec![TurnEvent::TaskFinished]);
        assert!(turn.complete(turn.last_activity()) && turn.settled(at(131.01)));
    }

    #[test]
    fn side_chat_pending_follow_up_waits_for_the_follow_up_task() {
        let mut turn = side_turn(None, "u1");
        let task = |id: &str, status: &str| {
            side_ev(
                "task.status",
                None,
                None,
                json!({"task_id": id, "status": status}),
            )
        };
        feed(&mut turn, &task("t1", "running"), 1.0);
        feed(
            &mut turn,
            &side_ev(
                "delta.message_done",
                Some("r1"),
                None,
                json!({"content": "Answer one"}),
            ),
            2.0,
        );
        feed(&mut turn, &task("t1", "completed"), 3.0);
        assert!(turn.complete(at(3.0)));
        turn.expect_follow_up();
        for raw in [
            task("t2", "running"),
            side_ev(
                "delta.message_done",
                Some("r2"),
                None,
                json!({"content": "Answer two"}),
            ),
            task("t2", "completed"),
        ] {
            assert!(turn.feed(&raw, at(5.0)).unwrap().is_empty());
        }
        assert!(!turn.complete(at(65.0)) && !turn.settled(at(65.0)));
        let held = turn.acknowledge(&side_ack("u2"), true, at(68.0)).unwrap();
        assert_eq!(
            held,
            vec![
                reply("r2", "Answer two", "", true, true),
                TurnEvent::TaskFinished
            ]
        );
        assert!(turn.complete(turn.last_activity()) && turn.settled(at(69.01)));
    }

    #[test]
    fn an_unready_row_for_a_done_reply_does_not_answer_a_follow_up() {
        let mut turn = side_turn(None, "u1");
        turn.expect_follow_up();
        turn.acknowledge(&side_ack("u2"), true, at(2.0)).unwrap();
        feed(
            &mut turn,
            &side_ev(
                "delta.message_done",
                Some("r2"),
                None,
                json!({"content": "Answer"}),
            ),
            3.0,
        );
        assert!(turn.unanswered_follow_up_ids.contains("u2"));
        // Not ready yet: this answers nothing.
        let unready = side_ev(
            "message.assistant",
            Some("r2"),
            Some("u2"),
            json!({"content": "Answer", "display_text_ready": false}),
        );
        feed(&mut turn, &unready, 4.0);
        assert!(turn.unanswered_follow_up_ids.contains("u2"));
        feed(
            &mut turn,
            &side_ev(
                "message.assistant",
                Some("r2"),
                Some("u2"),
                json!({"display_text": "Answer"}),
            ),
            5.0,
        );
        assert!(!turn.unanswered_follow_up_ids.contains("u2"));
    }

    // ----- additional behaviour ---------------------------------------------

    #[test]
    fn control_characters_are_removed_except_tab_and_newline() {
        assert_eq!(
            strip_controls("a\tb\nc\rd\u{0}e\u{b}f\u{1f}g\u{7f}h\u{80}i\u{9f}j\u{a0}k"),
            "a\tb\ncdefghij\u{a0}k"
        );
    }

    #[test]
    fn identifier_length_counts_characters_not_bytes() {
        let ok = side_ev(
            "delta.message_done",
            Some(&"é".repeat(512)),
            None,
            json!({"content": "x"}),
        );
        let long = side_ev(
            "delta.message_done",
            Some(&"x".repeat(513)),
            None,
            json!({"content": "x"}),
        );
        let mut turn = side_turn(None, "u1");
        assert_eq!(feed(&mut turn, &ok, 1.0).len(), 1);
        assert_eq!(turn.feed(&long, at(2.0)), Err(TurnError::OversizedId));
        // A shared chat does not inspect identifiers.
        let mut shared = shared_turn();
        let long_shared = ev(
            "delta.message_done",
            Some(&"x".repeat(513)),
            Some("u1"),
            json!({"content": "x"}),
        );
        assert_eq!(feed(&mut shared, &long_shared, 1.0).len(), 1);
    }

    #[test]
    fn observed_identifiers_and_messages_are_bounded() {
        let mut turn = side_turn(None, "u1");
        for i in 0..256 {
            let raw = side_ev(
                "task.status",
                None,
                None,
                json!({"task_id": format!("t{i}"), "status": "running"}),
            );
            turn.feed(&raw, at(1.0)).unwrap();
        }
        let raw = side_ev(
            "task.status",
            None,
            None,
            json!({"task_id": "t256", "status": "running"}),
        );
        assert_eq!(turn.feed(&raw, at(2.0)), Err(TurnError::TooManyIds));

        let mut turn = shared_turn();
        for i in 0..32 {
            feed(
                &mut turn,
                &ev(
                    "delta.message_done",
                    Some(&format!("r{i}")),
                    Some("u1"),
                    json!({"content": "m"}),
                ),
                1.0,
            );
        }
        let more = ev(
            "delta.message_done",
            Some("r32"),
            Some("u1"),
            json!({"content": "m"}),
        );
        assert_eq!(turn.feed(&more, at(2.0)), Err(TurnError::TooManyMessages));
        let existing = ev(
            "delta.message_done",
            Some("r0"),
            Some("u1"),
            json!({"content": "again"}),
        );
        assert_eq!(feed(&mut turn, &existing, 3.0).len(), 1);
    }

    #[test]
    fn ignored_messages_are_remembered_in_bounded_order() {
        let mut turn = shared_turn();
        let foreign = |id: &str| ev("delta.message_start", Some(id), Some("foreign"), json!({}));
        let parentless = |id: &str| {
            ev(
                "delta.message_done",
                Some(id),
                None,
                json!({"content": "x"}),
            )
        };
        feed(&mut turn, &foreign("first"), 1.0);
        for i in 0..255 {
            feed(&mut turn, &foreign(&format!("ig{i}")), 2.0);
        }
        // 256 remembered: the first is still ignored even without a parent.
        assert!(feed(&mut turn, &parentless("first"), 3.0).is_empty());
        // One more evicts the oldest ("first" was moved to the end by being ignored again,
        // so "ig0" goes).
        feed(&mut turn, &foreign("extra"), 4.0);
        assert_eq!(feed(&mut turn, &parentless("ig0"), 5.0).len(), 1);
        assert!(feed(&mut turn, &parentless("first"), 6.0).is_empty());
    }

    #[test]
    fn a_later_parent_can_unbind_a_reply() {
        // The SDK recomputes `bound` from the parent whenever one is named.
        let mut turn = shared_turn();
        feed(
            &mut turn,
            &ev("delta.message_start", Some("r1"), None, json!({})),
            1.0,
        );
        assert!(!turn.reply("r1").unwrap().bound);
        feed(
            &mut turn,
            &ev(
                "delta.text_append",
                Some("r1"),
                Some("u1"),
                json!({"text": "a"}),
            ),
            2.0,
        );
        assert!(turn.reply("r1").unwrap().bound);
        feed(
            &mut turn,
            &ev(
                "delta.text_append",
                Some("r1"),
                Some("r1"),
                json!({"text": "b"}),
            ),
            3.0,
        );
        assert!(turn.reply("r1").unwrap().bound);
    }

    #[test]
    fn terminal_statuses_finish_a_shared_turn() {
        for terminal in ["completed", "failed", "errored", "cancelled", "canceled"] {
            let mut turn = shared_turn();
            feed(
                &mut turn,
                &ev(
                    "task.status",
                    None,
                    Some("u1"),
                    json!({"status": "running"}),
                ),
                1.0,
            );
            assert!(turn.busy());
            let done = ev("task.status", None, Some("u1"), json!({"status": terminal}));
            assert_eq!(
                feed(&mut turn, &done, 2.0),
                vec![TurnEvent::TaskFinished],
                "{terminal}"
            );
            assert!(!turn.busy());
        }
        for other in ["done", "success", "COMPLETED", "queued"] {
            let mut turn = shared_turn();
            let raw = ev("task.status", None, Some("u1"), json!({"status": other}));
            assert!(feed(&mut turn, &raw, 1.0).is_empty(), "{other}");
            assert!(!turn.task_finished());
            assert!(turn.busy());
        }
    }

    #[test]
    fn complete_and_settled_use_inclusive_thresholds() {
        let mut turn = shared_turn();
        feed(
            &mut turn,
            &ev(
                "delta.message_done",
                Some("r1"),
                Some("u1"),
                json!({"content": "A"}),
            ),
            10.0,
        );
        assert!(!turn.complete(at(12.0)) && turn.complete(at(13.0)));
        feed(
            &mut turn,
            &ev(
                "task.status",
                None,
                Some("u1"),
                json!({"status": "completed"}),
            ),
            20.0,
        );
        assert!(!turn.settled(at(20.0)) && turn.settled(at(21.0)));
        assert!(turn.complete(at(20.0)));

        let mut empty = shared_turn();
        feed(
            &mut empty,
            &ev(
                "task.status",
                None,
                Some("u1"),
                json!({"status": "completed"}),
            ),
            10.0,
        );
        assert!(!empty.settled(at(12.0)) && empty.settled(at(13.0)));
    }

    #[test]
    fn replay_scope_evicts_the_oldest_past_its_limit() {
        let scope = ReplayScope::new(2);
        for id in ["m1", "m2", "m3", "m2", "m4"] {
            scope
                .retire_request(&json!({"result": {"message_id": id}}))
                .unwrap();
        }
        let ids: Vec<_> = scope.ids().into_iter().map(|(_, id)| id).collect();
        assert_eq!(ids, ["m3", "m4"]);
        assert_eq!(scope.len(), 2);
    }

    #[test]
    fn replay_scope_event_ids() {
        let event = json!({"type": "event", "message_id": "top", "payload": {
            "message_id": "m1", "id": "i1", "task_id": "t1",
            "reply_to_message_id": "p1", "parent_message_id": "p2", "role": "x"}});
        let with: Vec<_> = ReplayScope::event_ids(&event, true)
            .unwrap()
            .into_iter()
            .map(|(k, v)| (k.as_str(), v))
            .collect();
        assert_eq!(
            with,
            [
                ("message", "i1".to_owned()),
                ("message", "m1".into()),
                ("message", "p1".into()),
                ("message", "p2".into()),
                ("message", "top".into()),
                ("task", "t1".into())
            ]
        );
        assert_eq!(ReplayScope::event_ids(&event, false).unwrap().len(), 4);
        let oversized = json!({"payload": {"task_id": "x".repeat(513)}});
        assert_eq!(
            ReplayScope::event_ids(&oversized, true),
            Err(TurnError::OversizedId)
        );
        assert!(
            ReplayScope::event_ids(&json!({"payload": "x"}), true)
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn observe_idle_only_retires_tracked_events_of_its_chat() {
        let scope = ReplayScope::default();
        let idle = |e: Value, session: Option<&str>| scope.observe_idle(&e, session).unwrap();
        idle(
            side_ev("message.user", Some("user-row"), None, json!({})),
            Some("side"),
        );
        idle(
            ev("delta.message_done", Some("other-chat"), None, json!({})),
            Some("side"),
        );
        idle(
            side_ev("delta.message_done", Some("no-session"), None, json!({})),
            None,
        );
        idle(
            side_ev(
                "delta.message_done",
                Some("tracked"),
                Some("parent"),
                json!({}),
            ),
            Some("side"),
        );
        idle(
            side_ev(
                "task.status",
                None,
                None,
                json!({"task_id": "tk", "status": "running"}),
            ),
            Some("side"),
        );
        let ids: Vec<_> = scope
            .ids()
            .into_iter()
            .map(|(k, v)| (k.as_str(), v))
            .collect();
        assert_eq!(
            ids,
            [
                ("message", "parent".to_owned()),
                ("message", "tracked".into()),
                ("task", "tk".into())
            ]
        );
    }

    #[test]
    fn side_chat_turn_retires_everything_it_saw_including_held_events() {
        let scope = ReplayScope::default();
        let options = TurnOptions {
            owns_chat: true,
            replay_scope: Some(scope.clone()),
            ..TurnOptions::default()
        };
        let mut turn = MuseTurn::new(Some("side".into()), options, at(0.0));
        feed(
            &mut turn,
            &side_ev("delta.message_done", Some("held1"), Some("uX"), json!({})),
            1.0,
        );
        turn.retire();
        let ids: Vec<_> = scope.ids().into_iter().map(|(_, v)| v).collect();
        assert_eq!(ids, ["held1", "uX"]);
    }

    #[test]
    fn manual_clock_moves_only_when_told() {
        let clock = ManualClock::new();
        let t0 = clock.now();
        assert_eq!(clock.now(), t0);
        clock.advance(Duration::from_secs(5));
        assert_eq!(clock.now() - t0, Duration::from_secs(5));
        clock.set(t0);
        assert_eq!(clock.now(), t0);
        let _real: Instant = SystemClock.now();
    }

    // ----- ReplyReader (tests/test_send_and_wait.py, without sockets) ---------

    fn mev(name: &str, id: Option<&str>, parent: Option<&str>, extra: Value) -> Value {
        let mut e = event(name, id, None, "main", extra);
        if let Some(p) = parent {
            e["payload"]["parent_message_id"] = json!(p);
        }
        e
    }

    fn note() -> Value {
        json!({"type": "event", "event": "message.user",
               "payload": {"session_id": "main", "message_id": "u1", "role": "user", "text": "what is 2 + 2?"}})
    }

    fn answer() -> Vec<Value> {
        vec![
            note(),
            mev(
                "agent.status",
                None,
                None,
                json!({"activity_code": "thinking"}),
            ),
            mev("delta.message_start", Some("r1"), None, json!({})),
            mev(
                "delta.text_append",
                Some("r1"),
                Some("r1"),
                json!({"text": "Four"}),
            ),
            mev(
                "delta.text_append",
                Some("r1"),
                Some("r1"),
                json!({"text": "."}),
            ),
            mev(
                "delta.message_done",
                Some("r1"),
                None,
                json!({"display_text": "Four."}),
            ),
            mev("task.status", None, None, json!({"status": "completed"})),
            mev("agent.status", None, None, json!({"activity_code": "idle"})),
        ]
    }

    fn ack() -> Value {
        json!({"message_id": "u1", "session_id": "main"})
    }

    fn reader() -> ReplyReader {
        ReplyReader::new(MuseTurn::new(
            Some("main".into()),
            TurnOptions::default(),
            at(0.0),
        ))
    }

    fn with_seq(mut e: Value, seq: i64) -> Value {
        e["seq"] = json!(seq);
        e
    }

    fn take_all(reader: &mut ReplyReader, events: &[Value]) {
        for (i, e) in events.iter().enumerate() {
            reader.take(e, at(1.0 + i as f64)).unwrap();
        }
    }

    #[test]
    fn reader_returns_the_answer_on_the_main_chat() {
        for ack_first in [true, false] {
            let mut r = reader();
            if ack_first {
                r.acknowledge(&ack(), false, at(0.0)).unwrap();
            }
            take_all(&mut r, &answer());
            if !ack_first {
                assert_eq!(r.held_len(), 8);
                r.acknowledge(&ack(), false, at(9.0)).unwrap();
            }
            assert_eq!(r.reply_text(), "Four.");
            assert!(r.turn().complete(at(20.0)) && r.turn().settled(at(20.0)));
        }
    }

    #[test]
    fn reader_ignores_replies_to_other_messages_and_earlier_answers() {
        let mut r = reader();
        r.acknowledge(&ack(), false, at(0.0)).unwrap();
        let mut events = vec![
            mev(
                "message.assistant",
                Some("old"),
                None,
                json!({"display_text": "Yesterday's answer"}),
            ),
            note(),
            mev(
                "delta.message_start",
                Some("other"),
                Some("someone-else"),
                json!({}),
            ),
            mev(
                "delta.text_append",
                Some("other"),
                Some("other"),
                json!({"text": "Not yours"}),
            ),
            mev(
                "delta.message_done",
                Some("other"),
                None,
                json!({"display_text": "Not yours"}),
            ),
        ];
        events.push(event(
            "message.assistant",
            Some("elsewhere"),
            None,
            "side",
            json!({"display_text": "Wrong chat"}),
        ));
        events.extend(answer().into_iter().skip(1));
        take_all(&mut r, &events);
        assert_eq!(r.reply_text(), "Four.");
    }

    #[test]
    fn reader_takes_a_reply_naming_the_message_and_chained_replies() {
        let mut r = reader();
        r.acknowledge(&ack(), false, at(0.0)).unwrap();
        take_all(
            &mut r,
            &[
                mev(
                    "message.assistant",
                    Some("r1"),
                    Some("u1"),
                    json!({"display_text": "Let me check."}),
                ),
                mev(
                    "message.assistant",
                    Some("r2"),
                    Some("r1"),
                    json!({"display_text": "It is four."}),
                ),
                mev(
                    "task.status",
                    None,
                    Some("u1"),
                    json!({"status": "completed"}),
                ),
            ],
        );
        assert_eq!(r.reply_text(), "Let me check.\n\nIt is four.");
    }

    #[test]
    fn reader_message_in_another_chat_does_not_end_the_answer() {
        let mut r = reader();
        r.acknowledge(&ack(), false, at(0.0)).unwrap();
        let other = json!({"type": "event", "event": "message.user",
                           "payload": {"session_id": "side", "message_id": "s1", "role": "user"}});
        let mut events = vec![note(), other];
        events.extend(answer().into_iter().skip(1));
        take_all(&mut r, &events);
        assert_eq!(r.reply_text(), "Four.");
    }

    #[test]
    fn reader_message_from_elsewhere_ends_the_answer_but_not_a_reply_under_way() {
        let mut r = reader();
        r.acknowledge(&ack(), false, at(0.0)).unwrap();
        take_all(
            &mut r,
            &[
                note(),
                mev("delta.message_start", Some("r1"), None, json!({})),
                mev(
                    "delta.text_append",
                    Some("r1"),
                    Some("r1"),
                    json!({"text": "Fo"}),
                ),
                json!({"type": "event", "event": "message.user",
                   "payload": {"session_id": "main", "message_id": "app-1", "role": "user"}}),
                mev("delta.message_start", Some("app-answer"), None, json!({})),
                mev(
                    "delta.message_done",
                    Some("app-answer"),
                    None,
                    json!({"display_text": "For the app"}),
                ),
                mev(
                    "delta.text_append",
                    Some("r1"),
                    Some("r1"),
                    json!({"text": "ur."}),
                ),
                mev(
                    "delta.message_done",
                    Some("r1"),
                    None,
                    json!({"display_text": "Four."}),
                ),
            ],
        );
        assert_eq!(r.reply_text(), "Four.");
        assert!(!r.after_note());
    }

    #[test]
    fn reader_blank_reply_waits_for_late_text() {
        let mut r = reader();
        r.acknowledge(&ack(), false, at(0.0)).unwrap();
        take_all(
            &mut r,
            &[
                note(),
                mev("delta.message_start", Some("r1"), None, json!({})),
                mev(
                    "delta.message_done",
                    Some("r1"),
                    None,
                    json!({"display_text": ""}),
                ),
                mev("task.status", None, None, json!({"status": "completed"})),
            ],
        );
        assert_eq!(r.reply_text(), "");
        r.take(
            &mev(
                "message.assistant",
                Some("r1"),
                None,
                json!({"display_text": "Late text."}),
            ),
            at(10.0),
        )
        .unwrap();
        assert_eq!(r.reply_text(), "Late text.");
    }

    #[test]
    fn reader_drops_a_repeated_seq_and_numbers_rows_apart() {
        let mut r = reader();
        r.acknowledge(&ack(), false, at(0.0)).unwrap();
        let rows: Vec<Value> = [
            note(),
            mev("delta.message_start", Some("r1"), None, json!({})),
            mev(
                "delta.text_append",
                Some("r1"),
                Some("r1"),
                json!({"text": "Four"}),
            ),
            mev(
                "delta.text_append",
                Some("r1"),
                Some("r1"),
                json!({"text": "."}),
            ),
            mev("delta.message_done", Some("r1"), None, json!({})),
        ]
        .into_iter()
        .enumerate()
        .map(|(i, e)| with_seq(e, i as i64 + 1))
        .collect();
        let mut sent = rows[..3].to_vec();
        sent.push(rows[2].clone()); // a delta sent twice
        sent.extend_from_slice(&rows[3..]);
        take_all(&mut r, &sent);
        assert_eq!(r.reply_text(), "Four.");
        assert!(!r.take(&rows[3], at(30.0)).unwrap());
    }

    #[test]
    fn reader_user_sequence_below_live_sequence_opens_the_answer() {
        for ack_first in [false, true] {
            let mut r = reader();
            if ack_first {
                r.acknowledge(&ack(), false, at(0.0)).unwrap();
            }
            let delta = with_seq(
                mev(
                    "delta.text_append",
                    Some("r1"),
                    Some("r1"),
                    json!({"text": "Four."}),
                ),
                102,
            );
            take_all(
                &mut r,
                &[
                    with_seq(
                        mev("task.status", None, None, json!({"status": "running"})),
                        100,
                    ),
                    with_seq(note(), 90),
                    with_seq(mev("delta.message_start", Some("r1"), None, json!({})), 101),
                    delta.clone(),
                    delta, // duplicate suppression must still protect streamed text
                    with_seq(mev("delta.message_done", Some("r1"), None, json!({})), 103),
                ],
            );
            if !ack_first {
                r.acknowledge(&ack(), false, at(9.0)).unwrap();
            }
            let reply = r.turn().reply("r1").unwrap();
            assert_eq!(reply.text, "Four.");
            assert!(reply.done);
        }
    }

    #[test]
    fn reader_replayed_user_event_does_not_reopen_an_answer_closed_by_another_user() {
        let mut r = reader();
        r.acknowledge(&ack(), false, at(0.0)).unwrap();
        let own = with_seq(note(), 90);
        take_all(
            &mut r,
            &[
                own.clone(),
                with_seq(
                    mev(
                        "agent.status",
                        None,
                        None,
                        json!({"activity_code": "thinking"}),
                    ),
                    100,
                ),
                with_seq(
                    mev("message.user", Some("app-1"), None, json!({"role": "user"})),
                    91,
                ),
                own,
                with_seq(
                    mev(
                        "message.assistant",
                        Some("app-answer"),
                        None,
                        json!({"display_text": "For the app"}),
                    ),
                    101,
                ),
            ],
        );
        assert!(r.turn().replies().is_empty());
    }

    #[test]
    fn reader_new_side_chat_is_followed_from_its_start() {
        let mut r = ReplyReader::new(MuseTurn::new(
            Some("new-chat".into()),
            TurnOptions::default(),
            at(0.0),
        ));
        let events: Vec<Value> = answer()
            .into_iter()
            .skip(2)
            .map(|mut e| {
                e["payload"]["session_id"] = json!("new-chat");
                e
            })
            .collect();
        take_all(&mut r, &events);
        assert_eq!(r.held_len(), events.len());
        r.acknowledge(
            &json!({"message_id": "u1", "session_id": "new-chat", "is_thread": true}),
            true,
            at(9.0),
        )
        .unwrap();
        assert_eq!(r.reply_text(), "Four.");
    }

    #[test]
    fn reader_several_messages_are_joined_and_controls_removed() {
        let mut r = reader();
        r.acknowledge(&ack(), false, at(0.0)).unwrap();
        take_all(
            &mut r,
            &[
                note(),
                mev("delta.message_start", Some("r1"), None, json!({})),
                mev(
                    "delta.message_done",
                    Some("r1"),
                    None,
                    json!({"display_text": "Let me check.\u{1b}[2J"}),
                ),
                mev("delta.message_start", Some("r2"), Some("r1"), json!({})),
                mev(
                    "delta.message_done",
                    Some("r2"),
                    Some("r1"),
                    json!({"display_text": "It is 4.\n"}),
                ),
                mev("task.status", None, None, json!({"status": "completed"})),
            ],
        );
        assert_eq!(r.reply_text(), "Let me check.[2J\n\nIt is 4.");
    }

    #[test]
    fn reader_unfinished_message_is_not_an_answer_yet() {
        let mut r = reader();
        r.acknowledge(&ack(), false, at(0.0)).unwrap();
        take_all(
            &mut r,
            &[
                note(),
                mev(
                    "agent.status",
                    None,
                    None,
                    json!({"activity_code": "working"}),
                ),
                mev(
                    "message.assistant",
                    Some("r1"),
                    None,
                    json!({"display_text": "", "display_text_ready": false}),
                ),
            ],
        );
        assert!(!r.turn().complete(at(100.0)));
        take_all(
            &mut r,
            &[
                mev(
                    "message.assistant",
                    Some("r1"),
                    None,
                    json!({"display_text": "Done.", "display_text_ready": true}),
                ),
                mev("task.status", None, None, json!({"status": "completed"})),
            ],
        );
        assert_eq!(r.reply_text(), "Done.");
    }

    #[test]
    fn reader_holds_are_bounded() {
        let mut r = reader();
        for _ in 0..64 {
            r.take(
                &mev(
                    "agent.status",
                    None,
                    None,
                    json!({"activity_code": "thinking"}),
                ),
                at(1.0),
            )
            .unwrap();
        }
        let one_more = mev(
            "agent.status",
            None,
            None,
            json!({"activity_code": "thinking"}),
        );
        assert_eq!(
            r.take(&one_more, at(2.0)),
            Err(TurnError::TooManyHeldEvents)
        );

        let mut r = reader();
        let big = mev(
            "delta.text_append",
            Some("r1"),
            Some("u1"),
            json!({"text": "é".repeat(20000)}),
        );
        r.take(&big, at(1.0)).unwrap();
        assert_eq!(r.take(&big, at(2.0)), Err(TurnError::HeldTextTooLarge));
    }

    #[test]
    fn reader_acknowledgement_errors_leave_it_unacknowledged() {
        let mut r = reader();
        r.take(
            &mev(
                "delta.message_done",
                Some("r1"),
                Some("u1"),
                json!({"display_text": "held"}),
            ),
            at(1.0),
        )
        .unwrap();
        assert_eq!(
            r.acknowledge(&json!({"message_id": ""}), false, at(2.0)),
            Err(TurnError::MissingUserMessageId)
        );
        assert!(!r.is_acknowledged());
        assert_eq!(r.held_len(), 1);
        r.acknowledge(&ack(), false, at(3.0)).unwrap();
        assert_eq!(r.reply_text(), "held");
    }

    #[test]
    fn reader_seq_that_is_not_an_integer_is_not_deduplicated() {
        let mut r = reader();
        r.acknowledge(&ack(), false, at(0.0)).unwrap();
        r.take(&note(), at(1.0)).unwrap();
        r.take(
            &mev("delta.message_start", Some("r1"), None, json!({})),
            at(1.5),
        )
        .unwrap();
        for (i, seq) in [
            json!(true),
            json!(true),
            json!(1.5),
            json!(1.5),
            json!("7"),
            json!("7"),
        ]
        .iter()
        .enumerate()
        {
            let mut e = mev(
                "delta.text_append",
                Some("r1"),
                Some("r1"),
                json!({"text": "x"}),
            );
            e["seq"] = seq.clone();
            assert!(r.take(&e, at(2.0 + i as f64)).unwrap());
        }
        assert_eq!(r.turn().reply("r1").unwrap().text, "xxxxxx");
    }

    #[test]
    fn reply_text_trims_and_skips_blank_replies() {
        let mut turn = shared_turn();
        feed(
            &mut turn,
            &ev(
                "delta.message_done",
                Some("r1"),
                Some("u1"),
                json!({"content": "  \n "}),
            ),
            1.0,
        );
        feed(
            &mut turn,
            &ev(
                "delta.message_done",
                Some("r2"),
                Some("r1"),
                json!({"content": "  padded  "}),
            ),
            2.0,
        );
        feed(
            &mut turn,
            &ev(
                "delta.message_done",
                Some("r3"),
                Some("r2"),
                json!({"content": "Next"}),
            ),
            3.0,
        );
        assert_eq!(reply_text(&turn), "padded\n\nNext");
    }

    // ----- golden vectors -----------------------------------------------------

    fn vectors() -> Value {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/vectors/muse/turn_v1.json"
        );
        let v: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        assert_eq!(v["sdk_commit"], crate::muse::MUSE_SDK_COMMIT);
        v
    }

    /// Expand `{"$repeat": [text, count]}` markers, as the generator does.
    fn expand(value: &Value) -> Value {
        match value {
            Value::Object(map) if map.len() == 1 && map.contains_key("$repeat") => {
                let spec = map["$repeat"].as_array().unwrap();
                json!(
                    spec[0]
                        .as_str()
                        .unwrap()
                        .repeat(spec[1].as_u64().unwrap() as usize)
                )
            }
            Value::Object(map) => {
                Value::Object(map.iter().map(|(k, v)| (k.clone(), expand(v))).collect())
            }
            Value::Array(items) => Value::Array(items.iter().map(expand).collect()),
            other => other.clone(),
        }
    }

    /// Texts over 256 characters are recorded as length and digest.
    fn long_text(text: &str) -> Value {
        if text.chars().count() <= 256 {
            return json!(text);
        }
        let digest = Sha256::digest(text.as_bytes());
        let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
        json!({"len": text.chars().count(), "sha256": hex})
    }

    fn reply_json(r: &Reply) -> Value {
        json!({"message_id": r.message_id, "text": long_text(&r.text), "streamed": long_text(&r.streamed),
               "done": r.done, "bound": r.bound})
    }

    fn event_json(e: &TurnEvent) -> Value {
        match e {
            TurnEvent::AgentStatus(s) => json!({"type": "agent_status",
                "activity_code": s.activity_code, "activity_text": s.activity_text}),
            TurnEvent::Reply(r) => {
                let mut v = reply_json(r);
                v["type"] = json!("reply");
                v
            }
            TurnEvent::TaskFinished => json!({"type": "task_finished"}),
        }
    }

    fn error_json(e: &TurnError) -> Value {
        match e {
            TurnError::UnknownReply(id) => {
                json!({"kind": "KeyError", "message": format!("'{id}'")})
            }
            other => json!({"kind": "ValueError", "message": other.to_string()}),
        }
    }

    fn micros(since_base: Instant, origin: Instant) -> f64 {
        let d = since_base.saturating_duration_since(origin);
        (d.as_secs_f64() * 1e6).round() / 1e6
    }

    fn turn_state(turn: &MuseTurn, now: Instant, origin: Instant) -> Value {
        json!({
            "acknowledged": turn.acknowledged(),
            "busy": turn.busy(),
            "task_finished": turn.task_finished(),
            "activity_code": turn.activity_code(),
            "session_id": turn.session_id(),
            "complete": turn.complete(now),
            "settled": turn.settled(now),
            "last_activity": micros(turn.last_activity(), origin),
            "replies": turn.replies().iter().map(reply_json).collect::<Vec<_>>(),
        })
    }

    fn id_list(ids: &BTreeSet<ChatId>) -> Value {
        json!(
            ids.iter()
                .map(|(k, v)| json!([k.as_str(), v]))
                .collect::<Vec<_>>()
        )
    }

    fn put<T>(
        result: &mut Map<String, Value>,
        outcome: Result<T>,
        ok: impl FnOnce(T) -> Vec<(&'static str, Value)>,
    ) {
        match outcome {
            Ok(value) => {
                for (k, v) in ok(value) {
                    result.insert(k.into(), v);
                }
            }
            Err(e) => {
                result.insert("error".into(), error_json(&e));
            }
        }
    }

    fn events_of(events: Vec<TurnEvent>) -> Vec<(&'static str, Value)> {
        vec![(
            "events",
            Value::Array(events.iter().map(event_json).collect()),
        )]
    }

    fn replay(scenario: &Value) {
        let name = scenario["name"].as_str().unwrap();
        let kind = scenario["kind"].as_str().unwrap();
        // The generator's clock starts at 1000.0; offsets from `origin` are what is recorded.
        let origin = base();
        let scope = scenario["scope"].as_object().map(|options| {
            options
                .get("limit")
                .and_then(Value::as_u64)
                .map_or_else(ReplayScope::default, |limit| {
                    ReplayScope::new(limit as usize)
                })
        });
        let mut turns: std::collections::HashMap<String, MuseTurn> = Default::default();
        let mut rdr: Option<ReplyReader> = None;

        for (index, step) in scenario["steps"].as_array().unwrap().iter().enumerate() {
            let ctx = format!("{name} step {index} ({})", step["op"]);
            let now = at(step["t"].as_f64().unwrap());
            let op = step["op"].as_str().unwrap();
            let turn_name = step
                .get("turn")
                .and_then(Value::as_str)
                .unwrap_or("main")
                .to_owned();
            let input = |key: &str| expand(&step[key]);
            let mut result = Map::new();

            match op {
                "new_turn" => {
                    let options = TurnOptions {
                        owns_chat: step["owns_chat"].as_bool().unwrap(),
                        replay_scope: if step["scope"].as_bool().unwrap() {
                            scope.clone()
                        } else {
                            None
                        },
                        ignore_parentless_until: step["ignore_parentless_until"].as_f64().map(at),
                    };
                    let session = step["session_id"].as_str().map(str::to_owned);
                    turns.insert(turn_name.clone(), MuseTurn::new(session, options, now));
                }
                "feed" => {
                    let outcome = turns
                        .get_mut(&turn_name)
                        .unwrap()
                        .feed(&input("event"), now);
                    put(&mut result, outcome, events_of);
                }
                "acknowledge" => {
                    let follow_up = step["follow_up"].as_bool().unwrap();
                    let outcome = turns.get_mut(&turn_name).unwrap().acknowledge(
                        &input("response"),
                        follow_up,
                        now,
                    );
                    put(&mut result, outcome, events_of);
                }
                "expect_follow_up" => turns.get_mut(&turn_name).unwrap().expect_follow_up(),
                "abandon_reply" => {
                    let outcome = turns
                        .get_mut(&turn_name)
                        .unwrap()
                        .abandon_reply(step["message_id"].as_str().unwrap());
                    put(&mut result, outcome, |()| vec![]);
                }
                "retire" => turns.get(&turn_name).unwrap().retire(),
                "query" => {}
                "scope_retire_request" => {
                    let outcome = scope.as_ref().unwrap().retire_request(&input("response"));
                    put(&mut result, outcome, |()| vec![]);
                }
                "scope_observe_idle" => {
                    let outcome = scope
                        .as_ref()
                        .unwrap()
                        .observe_idle(&input("event"), step["session_id"].as_str());
                    put(&mut result, outcome, |()| vec![]);
                }
                "event_ids" => {
                    let outcome = ReplayScope::event_ids(
                        &input("event"),
                        step["include_parents"].as_bool().unwrap(),
                    );
                    put(&mut result, outcome, |ids| vec![("result", id_list(&ids))]);
                }
                "transcript_text" => {
                    let text = transcript_text(&input("value"), step["message_id"].as_str());
                    result.insert("result".into(), json!(text));
                }
                "new_reader" => {
                    let session = step["session_id"].as_str().map(str::to_owned);
                    rdr = Some(ReplyReader::new(MuseTurn::new(
                        session,
                        TurnOptions::default(),
                        now,
                    )));
                }
                "take" => {
                    let outcome = rdr.as_mut().unwrap().take(&input("event"), now);
                    put(&mut result, outcome, |changed| {
                        vec![("changed", json!(changed))]
                    });
                    result.entry("changed").or_insert(json!(false));
                }
                "reader_acknowledge" => {
                    let fresh = step["fresh"].as_bool().unwrap();
                    let outcome = rdr
                        .as_mut()
                        .unwrap()
                        .acknowledge(&input("response"), fresh, now);
                    put(&mut result, outcome, |changed| {
                        vec![("changed", json!(changed))]
                    });
                    result.entry("changed").or_insert(json!(false));
                }
                other => panic!("{ctx}: unknown op {other}"),
            }
            let mut state = Map::new();
            if kind == "turn" {
                let own_turn = !matches!(
                    op,
                    "event_ids" | "transcript_text" | "scope_retire_request" | "scope_observe_idle"
                );
                if own_turn && let Some(turn) = turns.get(&turn_name) {
                    state = turn_state(turn, now, origin).as_object().unwrap().clone();
                }
                if let Some(scope) = &scope {
                    state.insert("scope_ids".into(), id_list(&scope.ids()));
                }
            } else {
                let r = rdr.as_ref().unwrap();
                state = turn_state(r.turn(), now, origin)
                    .as_object()
                    .unwrap()
                    .clone();
                state.insert("after_note".into(), json!(r.after_note()));
                state.insert("held".into(), json!(r.held_len()));
                state.insert("reader_acknowledged".into(), json!(r.is_acknowledged()));
                state.insert("reply_text".into(), long_text(&r.reply_text()));
            }
            result.insert("state".into(), Value::Object(state));

            assert_eq!(Value::Object(result), step["result"], "{ctx}");
        }
    }

    #[test]
    fn golden_vectors() {
        let v = vectors();
        let scenarios = v["scenarios"].as_array().unwrap();
        assert!(scenarios.len() > 150, "{} scenarios", scenarios.len());
        assert_eq!(v["constants"]["reply_quiet_s"], REPLY_QUIET_S);
        assert_eq!(v["constants"]["detail_reply_quiet_s"], DETAIL_REPLY_QUIET_S);
        assert_eq!(v["constants"]["empty_reply_grace_s"], EMPTY_REPLY_GRACE_S);
        let mut steps = 0;
        for scenario in scenarios {
            replay(scenario);
            steps += scenario["steps"].as_array().unwrap().len();
        }
        assert!(steps > 2000, "{steps} steps");
    }
}
